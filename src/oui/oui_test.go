package oui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFillFromOUIFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oui.txt")

	// Gera 150 entradas para superar o mínimo (>100) exigido pelo loader.
	var sb strings.Builder
	for i := 0; i < 150; i++ {
		sb.WriteString(fmt.Sprintf("%06X   (base 16)\t\tVendor %d\n", i, i))
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	m := make(map[string]string)
	if n := fillFromOUIFile(m, path); n < 100 {
		t.Fatalf("fillFromOUIFile carregou %d entradas, esperado >= 100", n)
	}
	if m["000000"] != "Vendor 0" {
		t.Errorf("000000 = %q, esperado %q", m["000000"], "Vendor 0")
	}
	if m["000095"] != "Vendor 149" {
		t.Errorf("000095 = %q, esperado %q", m["000095"], "Vendor 149")
	}
}

func TestLookupBuiltin(t *testing.T) {
	// Força a tabela embutida (independe de bases OUI do sistema).
	// Marca o Once como executado para que loadOUI não sobrescreva a tabela.
	ouiOnce.Do(func() {})
	ouiTable = make(map[string]string, len(builtinOUI))
	for k, v := range builtinOUI {
		ouiTable[k] = v
	}

	for _, tc := range []struct {
		mac  string
		want string
	}{
		{"b8:27:eb:12:34:56", "Raspberry Pi"},
		{"00:1e:33:aa:bb:cc", "Apple"},
		{"", "Unknown"},
		{"zz:zz", "Unknown"},
	} {
		if got := Lookup(tc.mac); got != tc.want {
			t.Errorf("Lookup(%q) = %q, esperado %q", tc.mac, got, tc.want)
		}
	}
}
