// Package scanner — varredura ARP com suporte a múltiplas interfaces.
package scanner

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

	"neodiscover/src/arp"
	"neodiscover/src/host"
	"neodiscover/src/netif"
)

// ScanOptions configura o comportamento do scanner.
type ScanOptions struct {
	Ifaces          string // "", "all", "eth0" ou "eth0,wlan0"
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
	PresenceTimeout int      // segundos sem resposta para marcar um host como offline (0 = desativado)
	VLAN            int      // VLAN ID (802.1Q) para o scan (0 = sem tag)
	Output          string   // formato de saída: "", "json", "csv", "yaml"
	Filters         []string // filtros de saída (ex.: vendor=Apple)
}

// multiIfaceScan reúne os recursos de um socket/interface individual.
type multiIfaceScan struct {
	iface   netif.InterfaceInfo
	fd      int
	targets []net.IP
	vlan    uint16
}

// Scanner executa a varredura ARP em uma ou mais interfaces.
type Scanner struct {
	opts            ScanOptions
	ifaces          []multiIfaceScan
	table           *host.HostTable
	selfIPs         map[string]bool
	phase           atomic.Value // string: fase atual do scan (ex.: rede ou "Finished!")
	onNewHost       func()
	presenceTimeout time.Duration
	mu              sync.Mutex // protege alterações na lista de interfaces ativas
}

// NewScanner cria um scanner, validando privilégios e abrindo o socket em
// cada interface selecionada (uma ou várias com "-i all").
func NewScanner(opts ScanOptions) (*Scanner, error) {
	if !opts.AssumeRoot {
		if err := checkPrivileges(); err != nil {
			return nil, err
		}
	}

	selfIPs, err := netif.SelfIPs()
	if err != nil {
		return nil, fmt.Errorf("não foi possível listar IPs locais: %w", err)
	}

	s := &Scanner{
		opts:            opts,
		table:           host.NewHostTable(selfIPs),
		selfIPs:         selfIPs,
		presenceTimeout: time.Duration(opts.PresenceTimeout) * time.Second,
	}

	if err := s.openIfaces(); err != nil {
		return nil, err
	}

	s.SetPhase(s.phaseLabel())
	return s, nil
}

// phaseLabel descreve a(s) interface(s) atual(is) na fase do scan.
func (s *Scanner) phaseLabel() string {
	var names []string
	for _, sc := range s.ifaces {
		names = append(names, sc.iface.Name)
	}
	if len(names) == 1 {
		return s.ifaces[0].iface.CIDR
	}
	return strings.Join(names, ",")
}

// openIfaces abre o socket para cada interface selecionada.
func (s *Scanner) openIfaces() error {
	ifaces, err := netif.PickInterfaces(s.opts.Ifaces)
	if err != nil {
		return err
	}

	for _, ifc := range ifaces {
		fd, err := arp.OpenRawSocket(ifc.Index, uint16(s.opts.VLAN))
		if err != nil {
			s.Close()
			return fmt.Errorf("não foi possível abrir socket raw em %s: %w", ifc.Name, err)
		}

		targets, err := s.targetsFor(ifc)
		if err != nil {
			s.Close()
			return err
		}

		s.ifaces = append(s.ifaces, multiIfaceScan{
			iface:   ifc,
			fd:      fd,
			targets: targets,
			vlan:    uint16(s.opts.VLAN),
		})
	}

	if len(s.ifaces) == 0 {
		return fmt.Errorf("nenhuma interface selecionada")
	}
	return nil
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

// Close libera recursos (sockets de todas as interfaces).
func (s *Scanner) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.ifaces {
		syscall.Close(sc.fd)
	}
	s.ifaces = nil
}

// NetworkLabel retorna a(s) rede(s) escaneada(s) para exibição.
func (s *Scanner) NetworkLabel() string {
	var labels []string
	for _, sc := range s.ifaces {
		labels = append(labels, fmt.Sprintf("%s (%s)", sc.iface.Name, sc.iface.CIDR))
	}
	return strings.Join(labels, ", ")
}

// IfacesCount retorna quantas interfaces estão ativas.
func (s *Scanner) IfacesCount() int { return len(s.ifaces) }

// Run executa o scan ativo (envia ARP requests e coleta respostas).
//
// Se keepAlive for true, após o scan ativo (marcado como "Finished!") o
// listener permanece ativo capturando novos hosts e incrementando count/len,
// até o contexto ser cancelado — exatamente como o netdiscover original, cujo
// sniffer roda até o usuário sair (Ctrl+C). Use keepAlive=false para encerrar
// ao fim do scan (ex.: saída parsable -P).
func (s *Scanner) Run(ctx context.Context, keepAlive bool) error {
	listenCtx, cancelListen := context.WithCancel(ctx)
	defer cancelListen()

	replies := make(chan *arp.ARPReply, 4096)

	// Um listener por interface.
	for _, sc := range s.ifaces {
		go arp.Listen(listenCtx, sc.fd, replies)
	}

	// Consome pacotes e atualiza a tabela.
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		s.drain(listenCtx, replies)
	}()

	// Registra os IPs locais (própria máquina) e resolve seus nomes.
	for _, sc := range s.ifaces {
		if h, _ := s.table.AddOrUpdate(sc.iface.IP.String(), sc.iface.MAC.String(), sc.iface.Name, int(sc.vlan), 60); h != nil {
			s.table.ResolveHost(h)
		}
	}

	// Registra também IPs de outras interfaces locais (self) para marcá-los.
	s.table.Resolve()

	if !s.opts.Passive {
		s.sendAll(ctx, false)
	}

	select {
	case <-time.After(3 * time.Second):
	case <-ctx.Done():
	}

	s.SetPhase("Finished!")

	// Após o scan ativo, continua capturando até o usuário interromper.
	if keepAlive {
		s.keepAliveLoop(ctx, listenCtx, cancelListen, &drainWG, replies)
		return nil
	}

	cancelListen()
	drainWG.Wait()
	close(replies)
	return nil
}

// keepAliveLoop mantém a captura ativa e, se a detecção de presença estiver
// habilitada, re-escaneia periodicamente e marca hosts offline somente após o
// tempo sem resposta (evitando falsos positivos). Roda até o contexto ser cancelado.
func (s *Scanner) keepAliveLoop(ctx, listenCtx context.Context, cancelListen context.CancelFunc, drainWG *sync.WaitGroup, replies chan *arp.ARPReply) {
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
				s.sendAll(ctx, true) // re-pergunta (sem espera)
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
func (s *Scanner) drain(ctx context.Context, replies <-chan *arp.ARPReply) {
	// Mapa de MACs locais (por interface) para ignorar pacotes próprios.
	localMACs := make(map[string]bool)
	for _, sc := range s.ifaces {
		localMACs[sc.iface.MAC.String()] = true
	}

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
			if localMACs[reply.SenderMAC.String()] {
				continue
			}
			iface := s.ifaceForReply(reply)
			h, isNew := s.table.AddOrUpdate(ip, reply.SenderMAC.String(), iface, reply.VLAN, reply.Length)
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

// ifaceForReply tenta mapear o remetente do frame para a interface local que
// compartilha o mesmo segmento; sem informação explícita, usa a primeira.
func (s *Scanner) ifaceForReply(reply *arp.ARPReply) string {
	for _, sc := range s.ifaces {
		network := &net.IPNet{IP: sc.iface.Network, Mask: sc.iface.Mask}
		if network.Contains(reply.SenderIP) {
			return sc.iface.Name
		}
	}
	return ""
}

// targetsFor determina a lista de IPs a escanear em uma interface.
func (s *Scanner) targetsFor(ifc netif.InterfaceInfo) ([]net.IP, error) {
	cidr := s.opts.CIDR
	if cidr == "" && !s.opts.Fast {
		cidr = ifc.CIDR
	}

	if s.opts.Fast {
		return s.fastTargets(ifc), nil
	}
	if cidr == "" {
		return nil, fmt.Errorf("nenhum CIDR fornecido")
	}

	start, end, count, err := netif.CIDRRange(cidr)
	if err != nil {
		return nil, err
	}

	// Limite defensivo contra ranges gigantes que esgotariam a memória.
	const maxTargets = 1 << 16 // /16
	if count > maxTargets {
		return nil, fmt.Errorf("range %s possui %d hosts (limite %d); use uma rede menor", cidr, count, maxTargets)
	}

	targets := make([]net.IP, 0, count)
	netif.ForEachRange(start, end, func(ip net.IP) bool {
		targets = append(targets, ip)
		return true
	})
	return targets, nil
}

// sendAll envia os ARP requests para todos os alvos de todas as interfaces,
// repetindo conforme -c. Se rapid for true, envia sem esperar entre pacotes.
func (s *Scanner) sendAll(ctx context.Context, rapid bool) {
	sleepTime := time.Duration(s.opts.SleepMS) * time.Millisecond
	repeats := s.opts.Repeat
	if rapid {
		repeats = 1
	}

	for rep := 0; rep < repeats; rep++ {
		for _, sc := range s.ifaces {
			srcMAC := sc.iface.MAC
			srcIP := sc.iface.IP
			for _, ip := range sc.targets {
				if ctx.Err() != nil {
					return
				}
				if err := arp.Send(sc.fd, sc.iface.Index, srcMAC, srcIP, ip, sc.vlan); err != nil {
					if !s.opts.Parsable {
						fmt.Fprintf(os.Stderr, "[neodiscover] aviso: %v (alvo %s)\n", err, ip)
					}
					continue
				}
				if !rapid && !s.opts.Suppress {
					time.Sleep(sleepTime)
				}
			}
		}
		if !rapid && !s.opts.Suppress && rep < repeats-1 {
			time.Sleep(sleepTime)
		}
	}
}

// fastTargets gera alvos para o modo fast (apenas IPs comuns).
func (s *Scanner) fastTargets(ifc netif.InterfaceInfo) []net.IP {
	base := ifc.IP.To4()
	if base == nil {
		return nil
	}
	lasts := []byte{1, 2, 100, 200, 254}
	var targets []net.IP
	for _, last := range lasts {
		ip := make(net.IP, 4)
		copy(ip, base)
		ip[3] = last
		if ip.Equal(ifc.IP) {
			continue
		}
		targets = append(targets, ip)
	}
	return targets
}

// Resolve enriquece a tabela com hostnames, vendors e fingerprints.
func (s *Scanner) Resolve() { s.table.Resolve() }

// Options expõe as opções ativas do scan (útil para a saída).
func (s *Scanner) Options() ScanOptions { return s.opts }

// Table devolve a tabela de hosts.
func (s *Scanner) Table() *host.HostTable { return s.table }

// checkPrivileges verifica privilégios de root/CAP_NET_RAW.
func checkPrivileges() error {
	if syscall.Getuid() == 0 || syscall.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("requer privilégios de root (ou CAP_NET_RAW) para ARP bruto; use sudo ou -R para ignorar")
}

// SetupSignalCtx retorna um contexto cancelado por SIGINT/SIGTERM.
func SetupSignalCtx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
