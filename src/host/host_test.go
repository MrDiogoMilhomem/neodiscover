package host

import (
	"testing"
	"time"
)

func TestHostTableSelf(t *testing.T) {
	table := NewHostTable(map[string]bool{"192.168.1.10": true})
	h, isNew := table.AddOrUpdate("192.168.1.10", "aa:bb:cc:dd:ee:ff", "eth0", 0, 60)
	if !h.IsSelf {
		t.Error("host deveria ser marcado como self")
	}
	if !isNew {
		t.Error("primeira inserção deveria marcar como novo")
	}
	other, _ := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", "eth0", 0, 60)
	if other.IsSelf {
		t.Error("host alheio não deveria ser self")
	}
	if table.Count() != 2 {
		t.Errorf("Count = %d, esperado 2", table.Count())
	}
	h2, isNew2 := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", "eth0", 0, 60)
	if h2.Count != 2 || h2.TotalLen != 120 {
		t.Errorf("Count=%d TotalLen=%d, esperado 2 e 120", h2.Count, h2.TotalLen)
	}
	if isNew2 {
		t.Error("host já existente não deveria ser marcado como novo")
	}
}

// TestVLANField verifica que a VLAN do primeiro contato é gravada.
func TestVLANField(t *testing.T) {
	table := NewHostTable(nil)
	h, _ := table.AddOrUpdate("10.0.0.5", "aa:bb:cc:dd:ee:ff", "eth0", 45, 60)
	if h.VLAN != 45 {
		t.Errorf("VLAN = %d, esperado 45", h.VLAN)
	}
	if h.Iface != "eth0" {
		t.Errorf("Iface = %q, esperado eth0", h.Iface)
	}
}

// TestPresenceCycle verifica a detecção de desconexão baseada no tempo.
func TestPresenceCycle(t *testing.T) {
	table := NewHostTable(map[string]bool{"192.168.1.10": true})
	h1, _ := table.AddOrUpdate("192.168.1.10", "aa:bb:cc:dd:ee:ff", "eth0", 0, 60) // self
	h2, _ := table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", "eth0", 0, 60)

	const timeout = 15 * time.Second

	// Host com resposta recente permanece online (mesmo sem resposta no ciclo).
	table.FinishScanCycle(timeout)
	if !h2.Online {
		t.Fatal("host com resposta recente deveria estar online")
	}
	if h2.Misses != 0 {
		t.Fatalf("Misses=%d, esperado 0 para host online", h2.Misses)
	}

	// Simula um host que não responde há mais que o timeout.
	table.mu.Lock()
	h2.LastSeen = time.Now().Add(-1 * time.Minute)
	table.mu.Unlock()
	table.FinishScanCycle(timeout)
	if h2.Online {
		t.Fatal("host sem resposta por mais que o timeout deveria ficar offline")
	}
	if h2.Misses == 0 {
		t.Fatal("Misses deveria ter incrementado para host offline")
	}

	// O próprio IP nunca fica offline.
	if !h1.Online {
		t.Error("o próprio IP nunca deveria ficar offline")
	}

	// Host volta a responder: zera misses e fica online novamente.
	table.AddOrUpdate("192.168.1.11", "11:22:33:44:55:66", "eth0", 0, 60)
	if !h2.Online {
		t.Error("após responder, host deveria ficar online")
	}
	if h2.Misses != 0 {
		t.Errorf("após responder: Misses=%d, esperado 0", h2.Misses)
	}
}
