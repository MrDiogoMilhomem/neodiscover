package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ScanOptions configura o comportamento do scanner.
type ScanOptions struct {
	IfaceName       string
	CIDR            string
	Passive         bool
	Fast            bool
	Repeat          int
	SleepMS         int
	Suppress        bool
	Parsable        bool
	NoHeader        bool
	Continue        bool // -L: continuar ouvindo após o scan ativo
	AssumeRoot      bool
	PresenceTimeout int // segundos sem resposta para marcar um host como offline (0 = desativado)
}

// Scanner executa a varredura ARP em uma interface.
type Scanner struct {
	opts            ScanOptions
	iface           InterfaceInfo
	table           *HostTable
	fd              int
	selfIPs         map[string]bool
	phase           atomic.Value // string: fase atual do scan (ex.: rede ou "Finished!")
	onNewHost       func()
	presenceTimeout time.Duration
}

// NewScanner cria um scanner, validando privilégios e abrindo o socket.
func NewScanner(opts ScanOptions) (*Scanner, error) {
	if !opts.AssumeRoot {
		if err := checkPrivileges(); err != nil {
			return nil, err
		}
	}

	iface, err := pickInterface(opts.IfaceName)
	if err != nil {
		return nil, err
	}

	fd, err := openRawSocket(iface.Index)
	if err != nil {
		return nil, fmt.Errorf("não foi possível abrir socket raw (precisa de root ou CAP_NET_RAW): %w", err)
	}

	selfIPs, err := SelfIPs()
	if err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("não foi possível listar IPs locais: %w", err)
	}

	s := &Scanner{
		opts:            opts,
		iface:           iface,
		table:           NewHostTable(selfIPs),
		fd:              fd,
		selfIPs:         selfIPs,
		presenceTimeout: time.Duration(opts.PresenceTimeout) * time.Second,
	}
	s.SetPhase(iface.CIDR)
	return s, nil
}

// SetPhase atualiza a fase atual do scan (exibida no cabeçalho da tela).
func (s *Scanner) SetPhase(p string) { s.phase.Store(p) }

// Phase retorna a fase atual do scan.
func (s *Scanner) Phase() string {
	if v, ok := s.phase.Load().(string); ok {
		return v
	}
	return ""
}

// Close libera recursos.
func (s *Scanner) Close() {
	syscall.Close(s.fd)
}

// Run executa o scan ativo (envia ARP requests e coleta respostas).
//
// Se keepAlive for true, após o scan ativo (marcado como "Finished!") o
// listener permanece ativo capturando novos hosts e incrementando count/len,
// até o contexto ser cancelado — exatamente como o netdiscover original, cujo
// sniffer roda até o usuário sair (Ctrl+C). Use keepAlive=false para encerrar
// ao fim do scan (ex.: saída parsable -P).
func (s *Scanner) Run(ctx context.Context, keepAlive bool) error {
	targets, err := s.targets()
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("nenhum IP alvo para escanear")
	}

	listenCtx, cancelListen := context.WithCancel(ctx)
	defer cancelListen()

	replies := make(chan *ARPReply, 4096)
	go listenARP(listenCtx, s.fd, replies)

	// Consome pacotes e atualiza a tabela.
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		s.drain(listenCtx, replies)
	}()

	// Registra o próprio IP e resolve seu hostname/vendor.
	// Usa o tamanho de um frame ARP (60) para consistência visual com os demais.
	if h, _ := s.table.AddOrUpdate(s.iface.IP.String(), s.iface.MAC.String(), 60); h != nil {
		s.table.ResolveHost(h)
	}

	if !s.opts.Passive {
		s.sendAll(ctx, targets, false)
		// Aguarda respostas remanescentes.
	}

	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
	}

	s.SetPhase("Finished!")

	// Após o scan ativo, continua capturando até o usuário interromper.
	if keepAlive {
		s.keepAliveLoop(ctx, listenCtx, cancelListen, &drainWG, replies, targets)
		return nil
	}

	cancelListen()
	drainWG.Wait()
	close(replies)
	return nil
}

// keepAliveLoop mantém a captura ativa e, se a detecção de presença estiver
// habilitada, re-escaneia periodicamente e marca hosts offline somente após
// várias tentativas consecutivas sem resposta (evitando falsos positivos).
// Roda até o contexto ser cancelado.
func (s *Scanner) keepAliveLoop(ctx, listenCtx context.Context, cancelListen context.CancelFunc, drainWG *sync.WaitGroup, replies chan *ARPReply, targets []net.IP) {
	defer func() {
		cancelListen()
		drainWG.Wait()
		close(replies)
	}()

	// Intervalo de re-scan: tempo para re-perguntar aos hosts.
	rescanInterval := s.presenceTimeout / 3
	if rescanInterval < time.Second {
		rescanInterval = time.Second
	}
	rescanTicker := time.NewTicker(rescanInterval)
	defer rescanTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-rescanTicker.C:
			if s.presenceTimeout <= 0 {
				continue
			}
			if !s.opts.Passive {
				s.sendAll(ctx, targets, true) // re-pergunta (sem espera)
			}
			// Pequena pausa para coletar as respostas do re-scan.
			select {
			case <-ctx.Done():
				return
			case <-time.After(600 * time.Millisecond):
			}
			// A marcação de offline usa o tempo desde a última resposta; um
			// host presente (que responde a cada re-scan) nunca é marcado
			// offline mesmo que algum ARP individual se atrase ou se perca.
			s.table.FinishScanCycle(s.presenceTimeout)
		}
	}
}

// SetOnNewHost define o callback chamado quando um host novo é descoberto.
func (s *Scanner) SetOnNewHost(fn func()) { s.onNewHost = fn }

// drain consome o canal de pacotes e atualiza a tabela. Para hosts novos,
// dispara a resolução de hostname/vendor e notifica via onNewHost.
func (s *Scanner) drain(ctx context.Context, replies <-chan *ARPReply) {
	for {
		select {
		case <-ctx.Done():
			return
		case reply, ok := <-replies:
			if !ok {
				return
			}
			ip := reply.SenderIP.String()
			if ip == "" {
				continue
			}
			// Não contabiliza pacotes emitidos por nós mesmos.
			if reply.SenderMAC.String() == s.iface.MAC.String() {
				continue
			}
			h, isNew := s.table.AddOrUpdate(ip, reply.SenderMAC.String(), reply.Length)
			if isNew {
				// Resolve hostname/vendor do host novo (uma única vez).
				s.table.ResolveHost(h)
				if s.onNewHost != nil {
					s.onNewHost()
				}
			}
		}
	}
}

// targets determina a lista de IPs a escanear.
func (s *Scanner) targets() ([]net.IP, error) {
	cidr := s.opts.CIDR
	if cidr == "" && !s.opts.Fast {
		cidr = s.iface.CIDR
	}

	if s.opts.Fast {
		return s.fastTargets(), nil
	}
	if cidr == "" {
		return nil, fmt.Errorf("nenhum CIDR fornecido")
	}

	r, err := cidrRange(cidr)
	if err != nil {
		return nil, err
	}

	// Limite defensivo contra ranges gigantes que esgotariam a memória.
	const maxTargets = 1 << 16 // /16
	if r.count > maxTargets {
		return nil, fmt.Errorf("range %s possui %d hosts (limite %d); use uma rede menor", cidr, r.count, maxTargets)
	}

	targets := make([]net.IP, 0, r.count)
	r.forEach(func(ip net.IP) bool {
		targets = append(targets, ip)
		return true
	})
	return targets, nil
}

// sendAll envia os ARP requests para todos os alvos, repetindo conforme -c.
// Se rapid for true, envia sem esperar entre pacotes (usado no re-scan).
func (s *Scanner) sendAll(ctx context.Context, targets []net.IP, rapid bool) {
	srcMAC := s.iface.MAC
	srcIP := s.iface.IP
	sleepTime := time.Duration(s.opts.SleepMS) * time.Millisecond

	repeats := s.opts.Repeat
	if rapid {
		repeats = 1
	}

	for rep := 0; rep < repeats; rep++ {
		for _, ip := range targets {
			if ctx.Err() != nil {
				return
			}
			if err := sendARP(s.fd, s.iface.Index, srcMAC, srcIP, ip); err != nil {
				if !s.opts.Parsable {
					fmt.Fprintf(os.Stderr, "[neodiscover] aviso: %v (alvo %s)\n", err, ip)
				}
				continue
			}
			if !rapid && !s.opts.Suppress {
				time.Sleep(sleepTime)
			}
		}
		if !rapid && !s.opts.Suppress && rep < repeats-1 {
			time.Sleep(sleepTime)
		}
	}
}

// fastTargets gera alvos para o modo fast (apenas IPs comuns).
func (s *Scanner) fastTargets() []net.IP {
	base := s.iface.IP.To4()
	if base == nil {
		return nil
	}
	lasts := []byte{1, 2, 100, 200, 254}
	var targets []net.IP
	for _, last := range lasts {
		ip := make(net.IP, 4)
		copy(ip, base)
		ip[3] = last
		if ip.Equal(s.iface.IP) {
			continue
		}
		targets = append(targets, ip)
	}
	return targets
}

// Resolve enriquece a tabela com hostnames e vendors.
func (s *Scanner) Resolve() { s.table.Resolve() }

// InterfaceInfo expõe a interface usada (usado pela saída).
func (s *Scanner) Interface() InterfaceInfo { return s.iface }

// Table devolve a tabela de hosts.
func (s *Scanner) Table() *HostTable { return s.table }

// checkPrivileges verifica privilégios de root/CAP_NET_RAW.
func checkPrivileges() error {
	if syscall.Getuid() == 0 || syscall.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("requer privilégios de root (ou CAP_NET_RAW) para ARP bruto; use sudo ou -R para ignorar")
}

// setupSignalCtx retorna um contexto cancelado por SIGINT/SIGTERM.
func setupSignalCtx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// humanMAC formata um MAC para exibição (defensivo).
func humanMAC(s string) string {
	if strings.Count(s, ":") == 5 {
		return s
	}
	return "??:??:??:??:??:??"
}
