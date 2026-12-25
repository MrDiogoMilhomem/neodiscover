package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

// Metadados de versão. Os valores reais vêm do arquivo .version da raiz do
// projeto e são incorporados ao binário em tempo de build via ldflags
// (ver build-deb.sh e Makefile):
//
//	-X main.version=... -X main.release=... -X main.buildDate=... -X main.commit=...
var (
	version   = "0.3.0-dev" // definido no .version (chave VERSION)
	release   = "1"         // definido no .version (chave RELEASE)
	buildDate = "unknown"   // data de compilação (UTC)
	commit    = "unknown"   // hash do git (se disponível)
)

func main() {
	// -v / --version / version: mostra a versão e sai.
	for _, arg := range os.Args[1:] {
		switch arg {
		case "-v", "--version", "version":
			printVersion()
			os.Exit(0)
		}
	}

	cfg := parseFlags()

	ctx, stop := setupSignalCtx()
	defer stop()

	scanner, err := NewScanner(cfg.options)
	if err != nil {
		fatal(err)
	}
	defer scanner.Close()

	if cfg.options.Parsable {
		runParsable(ctx, scanner)
		return
	}
	runInteractive(ctx, scanner)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "neodiscover: %v\n", err)
	os.Exit(1)
}

// printVersion imprime a versão e metadados do build (incorporados do .version).
func printVersion() {
	fmt.Printf("neodiscover %s-%s\n", version, release)
	fmt.Printf("build: %s (commit %s)\n", buildDate, commit)
	fmt.Printf("licença: GPL-3.0-or-later — fork Go do netdiscover\n")
}

// runParsable executa em modo parsable (sem tela, formato tabular p/ scripts).
func runParsable(ctx context.Context, scanner *Scanner) {
	if scanner.opts.Continue {
		// -L: continua capturando e reimprime a cada host novo.
		scanner.SetOnNewHost(func() {
			printParsable(scanner, false)
		})
		if err := scanner.Run(ctx, true); err != nil {
			fatal(err)
		}
		return
	}

	if err := scanner.Run(ctx, false); err != nil {
		fatal(err)
	}
	scanner.Resolve()
	printParsable(scanner, !scanner.opts.NoHeader)
}

// runInteractive executa o scan e mantém uma tela dinâmica (estilo netdiscover)
// atualizada em tempo real. O scanner continua capturando após "Finished!"
// (assim como o original) até o usuário interromper (Ctrl+C).
func runInteractive(ctx context.Context, scanner *Scanner) {
	go func() {
		if err := scanner.Run(ctx, true); err != nil {
			fmt.Fprintf(os.Stderr, "\r[neodiscover] %v\n", err)
			return
		}
	}()

	for {
		renderScreen(os.Stderr, scanner)
		select {
		case <-ctx.Done():
			fmt.Fprint(os.Stderr, "\033[0m\n") // garante reset de cor e nova linha
			return
		case <-time.After(1 * time.Second):
		}
	}
}

// printParsable imprime os hosts em formato tabular simples.
func printParsable(scanner *Scanner, withHeader bool) {
	iface := scanner.Interface()
	hosts := scanner.Table().List()

	if withHeader {
		fmt.Printf("# neodiscover %s — scan em %s (%s)\n", version, iface.Name, iface.CIDR)
		fmt.Println("# IP            MAC Address       Hostname             Vendor      Count Self")
	}
	
	for _, h := range hosts {
		self := ""
		if h.IsSelf {
			self = "SELF"
		}

		hostname := h.Hostname
		if hostname == "" {
			hostname = "-"
		}

		vendor := h.Vendor
		if vendor == "" {
			vendor = "-"
		}

		fmt.Printf("%-15s %-18s %-20s %-12s %-6d %s\n", h.IP, h.MAC, hostname, vendor, h.Count, self)
	}
}

type config struct {
	options ScanOptions
}

func parseFlags() config {
	var c config

	o := &c.options
	flag.StringVar(&o.IfaceName, "i", "", "interface de rede (ex: eth0, wlan0)")
	flag.StringVar(&o.CIDR, "r", "", "rede/CIDR para escanear (ex: 192.168.1.0/24)")
	flag.BoolVar(&o.Passive, "p", false, "modo passivo: apenas ouve, não envia ARP")
	flag.IntVar(&o.Repeat, "c", 1, "número de repetições do envio de cada ARP request")
	flag.IntVar(&o.SleepMS, "s", 1, "tempo de espera entre pacotes ARP (ms)")
	flag.BoolVar(&o.Suppress, "S", false, "suprime o tempo de espera entre requisições")
	flag.BoolVar(&o.Fast, "f", false, "modo fast: escaneia apenas IPs comuns (1,2,100,200,254)")
	flag.BoolVar(&o.Parsable, "P", false, "saída em formato parsable")
	flag.BoolVar(&o.Continue, "L", false, "como -P, mas continua ouvindo após o scan ativo")
	flag.BoolVar(&o.NoHeader, "N", false, "não imprime cabeçalho no modo parsable")
	flag.BoolVar(&o.AssumeRoot, "R", false, "assume privilégios de root sem verificar")
	flag.IntVar(&o.PresenceTimeout, "t", 15, "segundos sem resposta p/ marcar host como offline (0 desativa)")

	flag.Usage = usage
	flag.Parse()

	if o.Repeat < 1 {
		o.Repeat = 1
	}
	if o.SleepMS < 0 {
		o.SleepMS = 0
	}
	if o.Passive && o.Continue {
		o.Continue = false
	}
	return c
}

func usage() {
	fmt.Fprintf(os.Stderr, `neodiscover %s — descoberta de hosts na rede via ARP

Uso: neodiscover [opções]

Opções:
  -i interface   Interface de rede (padrão: primeira Ethernet/WiFi não-virtual)
  -r CIDR        Rede para escanear (padrão: rede da interface escolhida)
  -p             Modo passivo: apenas ouve, não envia requisições
  -f             Modo fast: escaneia apenas IPs comuns (1, 2, 100, 200, 254)
  -c count       Número de repetições do envio de cada ARP request (padrão: 1)
  -s ms          Tempo de espera entre pacotes ARP em milissegundos (padrão: 1)
  -S             Suprime o tempo de espera entre requisições
  -P             Saída parsable (formato tabular para scripts)
  -L             Como -P, mas continua ouvindo após o scan ativo
  -N             Não imprime cabeçalho no modo parsable (com -P/-L)
  -R             Assume privilégios de root (não verifica)
  -t segundos    Tempo sem resposta para marcar um host como offline (padrão: 15; 0 desativa)
  -v, --version  Mostra a versão e sai
  -h             Mostra esta ajuda

Exemplos:
  sudo neodiscover                    # escaneia a rede da interface local (tela dinâmica)
  sudo neodiscover -i wlan0           # usa uma interface específica
  sudo neodiscover -r 192.168.1.0/24  # escaneia um range específico
  sudo neodiscover -p                 # modo passivo
  sudo neodiscover -P -L              # saída parsable contínua

A linha do próprio IP (deste equipamento) é exibida em vermelho.
`, version)
}
