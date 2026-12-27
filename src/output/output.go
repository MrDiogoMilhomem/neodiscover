// Package output — apresentação dos resultados: tela dinâmica, cores,
// saída parsable, exportação (JSON/CSV/YAML) e filtros de saída.
package output

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"neodiscover/src/host"
)

// Largura padrão da tela (o netdiscover assume 80 colunas).
const screenWidth = 80

// padRight completa uma string com espaços à direita até a largura dada.
func padRight(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

// Renderer desenha a tela completa no estilo do netdiscover original.
type Renderer struct{}

// Render exibe a tela usando os dados fornecidos (fase, resumo e hosts).
func (Renderer) Render(w io.Writer, phase string, netLabel string, hosts []host.Host) {
	fmt.Fprint(w, "\033[1;1H")

	if phase == "" {
		phase = "..."
	}
	netLabel = strings.TrimSpace(netLabel)

	// Linha de status.
	header := fmt.Sprintf(" Currently scanning: %s   |   Screen View: %s",
		phase, "Unique Hosts")
	fmt.Fprintln(w, padRight(header, screenWidth))
	if netLabel != "" {
		fmt.Fprintln(w, padRight(" Interfaces: "+netLabel, screenWidth))
	} else {
		fmt.Fprintln(w, padRight("", screenWidth))
	}

	// Resumo de pacotes.
	totalPackets := 0
	totalSize := 0
	for i := range hosts {
		totalPackets += hosts[i].Count
		totalSize += hosts[i].TotalLen
	}
	summary := fmt.Sprintf(" %d Captured ARP Req/Rep packets, from %d hosts.   Total size: %d",
		totalPackets, len(hosts), totalSize)
	fmt.Fprintln(w, padRight(summary, screenWidth))

	// Cabeçalho de colunas.
	fmt.Fprintln(w, " _____________________________________________________________________________")
	fmt.Fprintln(w, "   IP            At MAC Address     Count     Len  MAC Vendor / Hostname      ")
	fmt.Fprintln(w, " -----------------------------------------------------------------------------")

	// Linhas de dados.
	for i := range hosts {
		line := BuildHostLine(&hosts[i])
		switch {
		case hosts[i].IsSelf:
			fmt.Fprintln(w, Red(line))
		case !hosts[i].Online:
			fmt.Fprintln(w, Dim(line)) // host aparentemente desconectado
		default:
			fmt.Fprintln(w, line)
		}
	}

	fmt.Fprint(w, "\033[J") // limpa o restante da tela
}

// DisplayName escolhe o que mostrar na coluna "MAC Vendor / Hostname":
// prioriza o hostname real, caso contrário o fabricante (OUI), senão fica "Unknown vendor".
func DisplayName(h *host.Host) string {
	if h.Hostname != "" {
		return h.Hostname
	}
	if h.Vendor != "" {
		return h.Vendor
	}
	return "Unknown vendor"
}

// BuildHostLine monta a linha de um host no formato do netdiscover,
// preenchendo com espaços até a largura da tela. Esse preenchimento é o que
// evita resíduo de caracteres ao redesenhar.
func BuildHostLine(h *host.Host) string {
	line := fmt.Sprintf("%s ", h.IP)
	for len(line) < 17 {
		line += " "
	}
	line += h.MAC + "  "
	name := DisplayName(h)
	if !h.Online {
		name += " (offline)"
	}
	if h.Fingerprint != "" && h.Fingerprint != "Desconhecido" {
		name += " [" + h.Fingerprint + "]"
	}
	line += fmt.Sprintf("%5d %7d  %s", h.Count, h.TotalLen, name)
	return padRight(line, screenWidth)
}

// --- Cores ANSI ---

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
)

var (
	colorOnce sync.Once
	useColor  bool
)

// initColors decide se cores devem ser usadas: desligadas se NO_COLOR estiver
// definido ou se a saída não for um terminal.
func initColors() {
	useColor = os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// ColorEnabled informa se as cores estão ativas (para testes).
func ColorEnabled() bool {
	colorOnce.Do(initColors)
	return useColor
}

// ForceColor liga/desliga as cores manualmente (usado em testes e -C).
func ForceColor(v bool) {
	colorOnce.Do(func() {})
	useColor = v
}

func paint(code, s string) string {
	if !ColorEnabled() {
		return s
	}
	return code + s + colorReset
}

// Red colore em vermelho (usado na linha do próprio IP).
func Red(s string) string { return paint(colorRed, s) }

// Bold colore em negrito.
func Bold(s string) string { return paint(colorBold, s) }

// Dim colore em tom apagado.
func Dim(s string) string { return paint(colorDim, s) }

// Green colore em verde.
func Green(s string) string { return paint(colorGreen, s) }

// Yellow colore em amarelo.
func Yellow(s string) string { return paint(colorYellow, s) }

// --- Saída parsable ---

// PrintParsable imprime os hosts em formato tabular simples.
func PrintParsable(w io.Writer, version, netLabel string, hosts []host.Host, withHeader bool) {
	if withHeader {
		fmt.Fprintf(w, "# neodiscover %s — scan em %s\n", version, strings.TrimSpace(netLabel))
		fmt.Fprintln(w, "# IP            MAC Address       Hostname             Vendor      Count Self VLAN Fingerprint")
	}

	for i := range hosts {
		h := &hosts[i]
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
		fp := h.Fingerprint
		if fp == "" {
			fp = "-"
		}
		vlan := ""
		if h.VLAN != 0 {
			vlan = fmt.Sprintf("%d", h.VLAN)
		}
		fmt.Fprintf(w, "%-15s %-18s %-20s %-12s %-6d %-4s %-4s %s\n",
			h.IP, h.MAC, hostname, vendor, h.Count, self, vlan, fp)
	}
}
