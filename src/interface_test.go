package main

import (
	"net"
	"testing"
	"time"
)

func TestCIDRRange24(t *testing.T) {
	r, err := cidrRange("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if r.count != 254 {
		t.Fatalf("count = %d, esperado 254", r.count)
	}
	first := uint32ToIP(r.start).String()
	if first != "192.168.1.1" {
		t.Errorf("primeiro host = %s, esperado 192.168.1.1", first)
	}
	last := uint32ToIP(r.end).String()
	if last != "192.168.1.254" {
		t.Errorf("último host = %s, esperado 192.168.1.254", last)
	}
}

func TestCIDRRange30(t *testing.T) {
	r, err := cidrRange("10.0.0.4/30")
	if err != nil {
		t.Fatal(err)
	}
	if r.count != 2 {
		t.Fatalf("count = %d, esperado 2", r.count)
	}
	if uint32ToIP(r.start).String() != "10.0.0.5" || uint32ToIP(r.end).String() != "10.0.0.6" {
		t.Errorf("hosts errados: %s..%s", uint32ToIP(r.start), uint32ToIP(r.end))
	}
}

func TestCIDRRangeInvalid(t *testing.T) {
	if _, err := cidrRange("not-a-cidr"); err == nil {
		t.Fatal("esperava erro para CIDR inválido")
	}
	if _, err := cidrRange("192.168.1.1/32"); err == nil {
		t.Fatal("esperava erro para /32 (sem hosts)")
	}
	if _, err := cidrRange("192.168.1.1/0"); err == nil {
		t.Fatal("esperava erro para /0")
	}
}

func TestIsVirtualInterface(t *testing.T) {
	if !isVirtualInterface("docker0") {
		t.Error("docker0 deveria ser virtual")
	}
	if !isVirtualInterface("br-abc123") {
		t.Error("br- deveria ser virtual")
	}
	if !isVirtualInterface("veth0") {
		t.Error("veth0 deveria ser virtual")
	}
	if isVirtualInterface("eth0") {
		t.Error("eth0 não deveria ser virtual")
	}
	if isVirtualInterface("wlan0") {
		t.Error("wlan0 não deveria ser virtual")
	}
}

func TestIsPrivateIP(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":     true,
		"172.16.0.1":   true,
		"172.31.255.1": true,
		"192.168.0.1":  true,
		"8.8.8.8":      false,
		"169.254.1.1":  false,
		"172.15.0.1":   false,
		"172.32.0.1":   false,
	}
	for ipStr, want := range cases {
		if got := isPrivateIP(net.ParseIP(ipStr)); got != want {
			t.Errorf("isPrivateIP(%s) = %v, esperado %v", ipStr, got, want)
		}
	}
}

func TestHostTableSelf(t *testing.T) {
	table := NewHostTable(map[string]bool{"192.168.1.10": true})
	h, isNew := table.AddOrUpdate("192.168.1.10", "aa:bb:cc:dd:ee:ff", 60)
	if !h.IsSelf {
		t.Error("host deveria ser marcado como self")
	}
	if !isNew {
		t.Error("primeira inserção deveria marcar como novo")
	}
	other, _ := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", 60)
	if other.IsSelf {
		t.Error("host alheio não deveria ser self")
	}
	if table.Count() != 2 {
		t.Errorf("Count = %d, esperado 2", table.Count())
	}
	// Acumulação de pacotes/tamanho (host existente não é "novo").
	h2, isNew2 := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", 60)
	if h2.Count != 2 || h2.TotalLen != 120 {
		t.Errorf("Count=%d TotalLen=%d, esperado 2 e 120", h2.Count, h2.TotalLen)
	}
	if isNew2 {
		t.Error("host já existente não deveria ser marcado como novo")
	}
}

// TestPresenceCycle verifica a detecção de desconexão com múltiplas falhas
// consecutivas (evita falsos positivos de hosts que não respondem a um único ARP).
func TestPresenceCycle(t *testing.T) {
	table := NewHostTable(map[string]bool{"192.168.1.10": true})
	h1, _ := table.AddOrUpdate("192.168.1.10", "aa:bb:cc:dd:ee:ff", 60) // self
	h2, _ := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", 60)

	const maxMisses = 3

	// 1º ciclo sem resposta: ainda online (apenas 1 falha).
	table.BeginScanCycle()
	time.Sleep(time.Millisecond)
	table.FinishScanCycle(maxMisses)
	if h2.Misses != 1 || !h2.Online {
		t.Fatalf("após 1 falha: Misses=%d Online=%v, esperado 1 e true", h2.Misses, h2.Online)
	}

	// 2º ciclo: ainda online.
	table.BeginScanCycle()
	time.Sleep(time.Millisecond)
	table.FinishScanCycle(maxMisses)
	if h2.Misses != 2 || !h2.Online {
		t.Fatalf("após 2 falhas: Misses=%d Online=%v, esperado 2 e true", h2.Misses, h2.Online)
	}

	// 3º ciclo: atinge o limite -> offline.
	table.BeginScanCycle()
	time.Sleep(time.Millisecond)
	table.FinishScanCycle(maxMisses)
	if h2.Online {
		t.Fatal("esperado offline após 3 falhas consecutivas")
	}

	// O próprio IP nunca fica offline.
	if !h1.Online {
		t.Error("o próprio IP nunca deveria ficar offline")
	}

	// Host volta a responder: zera misses e fica online.
	table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", 60)
	if h2.Misses != 0 || !h2.Online {
		t.Errorf("após responder: Misses=%d Online=%v, esperado 0 e true", h2.Misses, h2.Online)
	}

	// Uma resposta interrompe a contagem: nova sequência reinicia.
	table.BeginScanCycle()
	time.Sleep(time.Millisecond)
	table.FinishScanCycle(maxMisses)
	if h2.Misses != 1 {
		t.Errorf("sequência deveria reiniciar: Misses=%d, esperado 1", h2.Misses)
	}
}
