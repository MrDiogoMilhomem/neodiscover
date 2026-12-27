package resolver

import (
	"encoding/binary"
	"net"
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

// buildName constrói um nome DNS (labels) usado nos testes.
func buildName(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// buildPTRResponse monta uma resposta mDNS sintética com um registro PTR.
func buildPTRResponse(hostname string) []byte {
	var msg []byte
	msg = append(msg, 0x00, 0x00)             // ID
	msg = append(msg, 0x84, 0x00)             // flags (resposta, AA)
	msg = append(msg, 0x00, 0x01)             // QDCOUNT = 1
	msg = append(msg, 0x00, 0x01)             // ANCOUNT = 1
	msg = append(msg, 0x00, 0x00, 0x00, 0x00) // NS/AR

	msg = append(msg, buildName("6", "1", "168", "192", "in-addr", "arpa")...)
	msg = append(msg, 0x00, dnsTypePTR)
	msg = append(msg, 0x00, dnsClassIN)

	msg = append(msg, 0xC0, 0x0C)
	msg = append(msg, 0x00, dnsTypePTR)
	msg = append(msg, 0x00, dnsClassIN)
	msg = append(msg, 0x00, 0x00, 0x00, 0x3C) // TTL = 60

	target := buildName(hostname, "local")
	msg = append(msg, 0x00, byte(len(target))) // RDLENGTH
	msg = append(msg, target...)
	return msg
}

func TestBuildMDNSQuery(t *testing.T) {
	q := buildMDNSQuery(net.ParseIP("192.168.1.6"))
	if len(q) < 12 {
		t.Fatalf("query muito curta: %d bytes", len(q))
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Errorf("QDCOUNT != 1")
	}
	if got := string(q[12 : 12+len("6")+1]); got != "\x016" {
		t.Errorf("QNAME inesperado: %q", got)
	}
	off := 12 + len(mdnsReverseName(net.ParseIP("192.168.1.6")))
	if binary.BigEndian.Uint16(q[off:off+2]) != dnsTypePTR {
		t.Errorf("QTYPE não é PTR")
	}
	cl := binary.BigEndian.Uint16(q[off+2 : off+4])
	if cl != (dnsClassIN | dnsClassQU) {
		t.Errorf("QCLASS = 0x%04x, esperado 0x%04x (IN|QU)", cl, dnsClassIN|dnsClassQU)
	}
}

func TestMDNSReverseName(t *testing.T) {
	got := string(mdnsReverseName(net.ParseIP("192.168.1.6")))
	want := "\x016\x011\x03168\x03192\x07in-addr\x04arpa\x00"
	if got != want {
		t.Errorf("reverse name = %q, esperado %q", got, want)
	}
}

func TestParseMDNSName(t *testing.T) {
	resp := buildPTRResponse("POCO-X5-5G")
	if got := parseMDNSName(resp); got != "POCO-X5-5G" {
		t.Errorf("parseMDNSName = %q, esperado %q", got, "POCO-X5-5G")
	}
}

func TestParseMDNSNameIgnoresService(t *testing.T) {
	resp := buildPTRResponse("_device-info._tcp")
	if got := parseMDNSName(resp); got != "" {
		t.Errorf("parseMDNSName deveria ignorar serviço, mas retornou %q", got)
	}
}

func TestParseMDNSNameEmpty(t *testing.T) {
	if got := parseMDNSName([]byte{}); got != "" {
		t.Errorf("pacote vazio deveria retornar \"\", retornou %q", got)
	}
}
