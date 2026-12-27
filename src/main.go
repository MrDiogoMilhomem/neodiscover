// Package main — ponto de entrada do neodiscover.
//
// Parsing de flags, orquestração do scanner e escolha da apresentação
// (tela dinâmica, saída parsable ou exportação JSON/CSV/YAML).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"neodiscover/src/host"
	"neodiscover/src/output"
	"neodiscover/src/scanner"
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

// filterList coleta flags -F/--filter repetíveis ("campo=valor").
type filterList []string

func (f *filterList) String() string { return fmt.Sprint([]string(*f)) }
func (f *filterList) Set(v string) error {
	*f = append(*f, v)
	return nil
}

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

	sc, err := scanner.NewScanner(cfg.options)
	if err != nil {
		fatal(err)
	}
	defer sc.Close()

	// Compila os filtros de saída uma única vez.
	filters, err := output.ParseFilterSpecs(cfg.options.Filters)
	if err != nil {
		fatal(err)
	}

	if cfg.options.Output != "" {
		runExport(ctx, sc, filters)
		return
	}
	if cfg.options.Parsable {
		runParsable(ctx, sc, filters)
		return
	}
	runInteractive(ctx, sc, filters)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "neodiscover: %v\n", err)
	os.Exit(1)
}

// printVersion imprime a versão e metadados do build (incorporados do .version).
func printVersion() {
	fmt.Printf("neodiscover %s-%s\n", version, release)
	fmt.Printf("build: %s (commit %s)\n", buildDate, commit)
	fmt.Printf("licença: GPL-3.0\n")
}

// filteredHosts aplica os filtros à tabela atual do scanner.
func filteredHosts(sc *scanner.Scanner, filters []output.Filter) []host.Host {
	hosts := sc.Table().Snapshot()
	return output.ApplyFilters(hosts, filters)
}

// runExport executa o scan e exporta em JSON/CSV/YAML.
func runExport(ctx context.Context, sc *scanner.Scanner, filters []output.Filter) {
	if err := sc.Run(ctx, false); err != nil {
		fatal(err)
	}
	sc.Resolve()
	hosts := filteredHosts(sc, filters)
	if err := output.Export(os.Stdout, sc.Options().Output, hosts); err != nil {
		fatal(err)
	}
}

// runParsable executa em modo parsable (sem tela, formato tabular p/ scripts).
func runParsable(ctx context.Context, sc *scanner.Scanner, filters []output.Filter) {
	if sc.Options().Continue {
		// -L: continua capturando e reimprime a cada host novo.
		sc.SetOnNewHost(func() {
			printParsable(sc, filters, false)
		})
		if err := sc.Run(ctx, true); err != nil {
			fatal(err)
		}
		return
	}

	if err := sc.Run(ctx, false); err != nil {
		fatal(err)
	}
	sc.Resolve()
	printParsable(sc, filters, !sc.Options().NoHeader)
}

// runInteractive executa o scan e mantém uma tela dinâmica (estilo netdiscover)
// atualizada em tempo real. O scanner continua capturando após "Finished!"
// (assim como o original) até o usuário interromper (Ctrl+C).
func runInteractive(ctx context.Context, sc *scanner.Scanner, filters []output.Filter) {
	var renderer output.Renderer
	go func() {
		if err := sc.Run(ctx, true); err != nil {
			fmt.Fprintf(os.Stderr, "\r[neodiscover] %v\n", err)
			return
		}
	}()

	for {
		phase := sc.Phase()
		if phase == "" {
			phase = "..."
		}
		renderer.Render(os.Stderr, phase, sc.NetworkLabel(), filteredHosts(sc, filters))
		select {
		case <-ctx.Done():
			fmt.Fprint(os.Stderr, "\033[0m\n") // garante reset de cor e nova linha
			return
		case <-time.After(1 * time.Second):
		}
	}
}

// printParsable imprime os hosts em formato tabular (com opção de filtro).
func printParsable(sc *scanner.Scanner, filters []output.Filter, withHeader bool) {
	hosts := filteredHosts(sc, filters)
	output.PrintParsable(os.Stdout, version, sc.NetworkLabel(), hosts, withHeader)
}

type config struct {
	options scanner.ScanOptions
}

func parseFlags() config {
	var c config

	o := &c.options
	var filters filterList

	flag.StringVar(&o.Ifaces, "i", "", "interface(s): nome, 'all' ou lista separada por vírgula")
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
	flag.IntVar(&o.VLAN, "Q", 0, "VLAN ID (802.1Q) para o scan (0 = sem tag)")
	flag.StringVar(&o.Output, "o", "", "formato de exportação: json, csv ou yaml")
	flag.Var(&filters, "F", "filtro de saída campo=valor (repetível); ex.: -F vendor=Apple")
	flag.Var(&filters, "filter", "filtro de saída campo=valor (repetível)")

	flag.Usage = usage
	flag.Parse()
	o.Filters = []string(filters)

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
  -i interface   Interface(s): nome, 'all' ou lista separada por vírgula
                 (padrão: melhor interface não-virtual)
  -r CIDR        Rede para escanear (padrão: rede da interface escolhida)
  -p             Modo passivo: apenas ouve, não envia requisições
  -f             Modo fast: escaneia apenas IPs comuns (1, 2, 100, 200, 254)
  -c count       Número de repetições do envio de cada ARP request (padrão: 1)
  -s ms          Tempo de espera entre pacotes ARP em milissegundos (padrão: 1)
  -S             Suprime o tempo de espera entre requisições
  -Q vlan        VLAN ID (802.1Q) para o scan (padrão: 0 = sem tag)
  -o formato     Exporta em json, csv ou yaml (desativa a tela e o parsable)
  -F campo=valor Filtra a saída (repetível). Campos: ip, mac, hostname, vendor,
                 fingerprint, online, self, iface, vlan. Ex.: -F vendor=Apple
  -P             Saída parsable (formato tabular para scripts)
  -L             Como -P, mas continua ouvindo após o scan ativo
  -N             Não imprime cabeçalho no modo parsable (com -P/-L)
  -R             Assume privilégios de root (não verifica)
  -t segundos    Tempo sem resposta para marcar um host como offline (padrão: 15; 0 desativa)
  -v, --version  Mostra a versão e sai
  -h             Mostra esta ajuda

Exemplos:
  sudo neodiscover                        # escaneia a rede da interface local (tela dinâmica)
  sudo neodiscover -i wlan0               # usa uma interface específica
  sudo neodiscover -i all                 # escaneia todas as interfaces não-virtuais
  sudo neodiscover -r 192.168.1.0/24      # escaneia um range específico
  sudo neodiscover -p                     # modo passivo
  sudo neodiscover -Q 45                  # escaneia a VLAN 45
  sudo neodiscover -o json                # exporta os hosts em JSON
  sudo neodiscover -o csv -F vendor=Apple # CSV apenas de dispositivos Apple
  sudo neodiscover -P -L                  # saída parsable contínua

A linha do próprio IP (deste equipamento) é exibida em vermelho.
`, version)
}

// setupSignalCtx retorna um contexto cancelado por SIGINT/SIGTERM.
func setupSignalCtx() (context.Context, context.CancelFunc) {
	return scanner.SetupSignalCtx()
}
