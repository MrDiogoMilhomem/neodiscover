package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

// newTestScanner monta um Scanner com uma tabela populada (sem abrir socket).
func newTestScanner() *Scanner {
	self := map[string]bool{"192.168.1.12": true}
	s := &Scanner{
		iface: InterfaceInfo{
			Name: "eth0",
			IP:   net.ParseIP("192.168.1.12"),
			MAC:  mustMAC("08:00:27:72:04:70"),
			CIDR: "192.168.1.0/24",
		},
		table: NewHostTable(self),
	}
	s.SetPhase("Finished!")

	s.table.AddOrUpdate("192.168.1.12", "08:00:27:72:04:70", 60) // self
	s.table.AddOrUpdate("192.168.1.1", "7c:16:89:33:24:e7", 60)
	s.table.AddOrUpdate("192.168.1.2", "1c:5a:6b:8a:99:2a", 60)

	// Enriquece com hostnames/vendors.
	for _, h := range s.table.List() {
		h.Online = true
		if h.IsSelf {
			h.Hostname = "LiveHack"
		}
		h.Vendor = "Sagemcom Broadband SAS"
	}
	return s
}

func mustMAC(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func TestRenderScreenLayout(t *testing.T) {
	_ = colorEnabled() // dispara a inicialização lazy uma única vez
	useColor = true    // depois força cores (em teste o stdout não é TTY)

	s := newTestScanner()
	var buf bytes.Buffer
	renderScreen(&buf, s)
	out := buf.String()

	// Elementos do design do netdiscover original.
	for _, want := range []string{
		"Currently scanning: Finished!",
		"Screen View: Unique Hosts",
		"Captured ARP Req/Rep packets, from 3 hosts.",
		"Total size:",
		"IP            At MAC Address     Count     Len  MAC Vendor / Hostname",
		"7c:16:89:33:24:e7",
		"08:00:27:72:04:70",
		"Sagemcom Broadband SAS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tela não contém %q\n--- tela ---\n%s", want, out)
		}
	}

	// O próprio IP deve estar com escape de cor vermelha.
	selfLine := strings.Contains(out, colorRed) && strings.Contains(out, "192.168.1.12")
	if !selfLine {
		t.Errorf("linha do próprio IP deveria estar em vermelho (\\033[31m)\n--- tela ---\n%s", out)
	}

	// Não deve conter o rodapé antigo nem a coluna "Obs".
	if strings.Contains(out, "Total:") || strings.Contains(out, "Obs") {
		t.Errorf("tela não deveria conter rodapé 'Total:' nem coluna 'Obs'\n--- tela ---\n%s", out)
	}
}

// TestBuildHostLine verifica o alinhamento das colunas de uma linha.
func TestBuildHostLine(t *testing.T) {
	h := &Host{IP: "192.168.1.1", MAC: "7c:16:89:33:24:e7", Count: 13, TotalLen: 780, Vendor: "Sagemcom Broadband SAS"}
	line := buildHostLine(h)
	if !strings.HasPrefix(line, "192.168.1.1 ") {
		t.Errorf("linha não começa com o IP: %q", line)
	}
	if !strings.Contains(line, "13") || !strings.Contains(line, "780") {
		t.Errorf("Count/Len ausentes na linha: %q", line)
	}
}

// TestBuildHostLinePadding garante que toda linha tem exatamente screenWidth
// caracteres, evitando resíduo de caracteres ao redesenhar a tela.
func TestBuildHostLinePadding(t *testing.T) {
	// Nome curto (hostname) que substituiria um nome longo anterior ("Unknown vendor").
	h := &Host{IP: "192.168.1.12", MAC: "08:00:27:72:04:70", Count: 1, TotalLen: 60, Hostname: "LiveHack", Vendor: "Unknown vendor"}
	line := buildHostLine(h)
	if len(line) != screenWidth {
		t.Errorf("linha tem %d caracteres, esperado %d (preenchimento): %q", len(line), screenWidth, line)
	}
	// Não pode sobrar "vendor" anexado ao nome.
	if strings.Contains(line, "LiveHackvendor") || strings.Contains(line, "vendor") {
		t.Errorf("linha contém resíduo 'vendor': %q", line)
	}
	// O nome deve estar presente.
	if !strings.Contains(line, "LiveHack") {
		t.Errorf("hostname não presente: %q", line)
	}
}
