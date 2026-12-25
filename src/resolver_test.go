package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncodeNBName(t *testing.T) {
	enc := encodeNBName("*")
	if len(enc) != 32 {
		t.Fatalf("encodeNBName retornou %d bytes, esperado 32", len(enc))
	}
	// '*' = 0x2A -> nibble 0x2 ('C') e 0xA ('K'): "CK"
	if enc[0] != 'C' || enc[1] != 'K' {
		t.Errorf("codificação de '*' incorreta: %c%c", enc[0], enc[1])
	}
}

func TestParseNBStat(t *testing.T) {
	// Cabeçalho (12) + questão NBSTAT (32+4).
	buf := make([]byte, 12+36)
	// Answer record header: NAME(32) TYPE(2) CLASS(2) TTL(4) RDLEN(2).
	// O RDLEN fica no fim dos 42 bytes (offsets 40..42).
	rec := make([]byte, 42)
	rdlen := uint16(19) // NUM_NAMES(1) + nome(15) + tipo(1) + flags(2)
	rec[40], rec[41] = byte(rdlen>>8), byte(rdlen&0xFF)
	buf = append(buf, rec...)
	// RDATA.
	rdata := make([]byte, 19)
	rdata[0] = 1
	copy(rdata[1:8], "MEUPAC")
	for i := 8; i < 16; i++ {
		rdata[i] = ' '
	}
	buf = append(buf, rdata...)

	if got := parseNBStat(buf); got != "MEUPAC" {
		t.Errorf("parseNBStat = %q, esperado %q", got, "MEUPAC")
	}
}

func TestLoadOUIFile(t *testing.T) {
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
