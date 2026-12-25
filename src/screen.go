package main

import (
	"fmt"
	"io"
	"strings"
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

// renderScreen desenha a tela completa no estilo do netdiscover original:
//
//	Currently scanning: Finished!   |   Screen View: Unique Hosts
//
//	20 Captured ARP Req/Rep packets, from 6 hosts.   Total size: 1200
//	_____________________________________________________________________________
//	  IP            At MAC Address     Count     Len  MAC Vendor / Hostname
//	-----------------------------------------------------------------------------
//	192.168.1.1     7c:16:89:33:24:e7     13     780  Sagemcom Broadband SAS
//
// A linha do próprio IP é exibida inteira em vermelho.
func renderScreen(w io.Writer, s *Scanner) {
	// Reposiciona o cursor para o canto superior e limpa o que está abaixo.
	fmt.Fprint(w, "\033[1;1H")

	phase := s.Phase()
	if phase == "" {
		phase = "..."
	}

	// Linha de status.
	header := fmt.Sprintf(" Currently scanning: %s   |   Screen View: %s",
		phase, "Unique Hosts")
	fmt.Fprintln(w, padRight(header, screenWidth))
	fmt.Fprintln(w, padRight("", screenWidth))

	// Resumo de pacotes.
	hosts := s.Table().List()
	totalPackets := 0
	totalSize := 0
	for _, h := range hosts {
		totalPackets += h.Count
		totalSize += h.TotalLen
	}
	summary := fmt.Sprintf(" %d Captured ARP Req/Rep packets, from %d hosts.   Total size: %d",
		totalPackets, len(hosts), totalSize)
	fmt.Fprintln(w, padRight(summary, screenWidth))

	// Cabeçalho de colunas.
	fmt.Fprintln(w, " _____________________________________________________________________________")
	fmt.Fprintln(w, "   IP            At MAC Address     Count     Len  MAC Vendor / Hostname      ")
	fmt.Fprintln(w, " -----------------------------------------------------------------------------")

	// Linhas de dados.
	for _, h := range hosts {
		line := buildHostLine(h)
		switch {
		case h.IsSelf:
			fmt.Fprintln(w, red(line))
		case !h.Online:
			fmt.Fprintln(w, dim(line)) // host aparentemente desconectado
		default:
			fmt.Fprintln(w, line)
		}
	}

	fmt.Fprint(w, "\033[J") // limpa o restante da tela
}

// buildHostLine monta a linha de um host no formato do netdiscover,
// preenchendo com espaços até a largura da tela. Esse preenchimento é o que
// evita resíduo de caracteres ao redesenhar: se o nome (hostname/vendor) de
// uma linha for mais curto que o da linha anterior, os espaços sobrescrevem o
// restante (ex.: "Unknown vendor" vira "LiveHack      " e não "LiveHackvendor").
func buildHostLine(h *Host) string {
	line := fmt.Sprintf("%s ", h.IP)
	for len(line) < 17 {
		line += " "
	}
	line += h.MAC + "  "
	name := displayName(h)
	if !h.Online {
		name += " (offline)"
	}
	line += fmt.Sprintf("%5d %7d  %s", h.Count, h.TotalLen, name)
	return padRight(line, screenWidth)
}

// displayName escolhe o que mostrar na coluna "MAC Vendor / Hostname":
// prioriza o hostname real, caso contrário o fabricante (OUI).
func displayName(h *Host) string {
	if h.Hostname != "" {
		return h.Hostname
	}
	if h.Vendor != "" {
		return h.Vendor
	}
	return "Unknown vendor"
}
