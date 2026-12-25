package main

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildName constrói um nome DNS (labels) usado nos testes.
func buildName(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// buildPTRResponse monta uma resposta mDNS sintética com um registro PTR
// apontando para o hostname alvo.
func buildPTRResponse(hostname string) []byte {
	var msg []byte
	// Cabeçalho.
	msg = append(msg, 0x00, 0x00)             // ID
	msg = append(msg, 0x84, 0x00)             // flags (resposta, AA)
	msg = append(msg, 0x00, 0x01)             // QDCOUNT = 1
	msg = append(msg, 0x00, 0x01)             // ANCOUNT = 1
	msg = append(msg, 0x00, 0x00, 0x00, 0x00) // NS/AR

	// Pergunta ecoada: 6.1.168.192.in-addr.arpa  PTR  IN
	msg = append(msg, buildName("6", "1", "168", "192", "in-addr", "arpa")...)
	msg = append(msg, 0x00, dnsTypePTR)
	msg = append(msg, 0x00, dnsClassIN)

	// Resposta: NAME aponta para a pergunta (0xC00C).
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
	// QDCOUNT = 1.
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Errorf("QDCOUNT != 1")
	}
	// A pergunta deve começar após o cabeçalho e ser o nome reverso.
	if got := string(q[12 : 12+len("6")+1]); got != "\x016" {
		t.Errorf("QNAME inesperado: %q", got)
	}
	// QTYPE deve ser PTR (12).
	off := 12 + len(mdnsReverseName(net.ParseIP("192.168.1.6")))
	if binary.BigEndian.Uint16(q[off:off+2]) != dnsTypePTR {
		t.Errorf("QTYPE não é PTR")
	}
	// QCLASS deve ter o bit QU (unicast response) setado.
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
	got := parseMDNSName(resp)
	if got != "POCO-X5-5G" {
		t.Errorf("parseMDNSName = %q, esperado %q", got, "POCO-X5-5G")
	}
}

func TestParseMDNSNameIgnoresService(t *testing.T) {
	// Uma resposta cujo único PTR é um serviço deve ser ignorada (nome vazio).
	resp := buildPTRResponse("_device-info._tcp")
	got := parseMDNSName(resp)
	if got != "" {
		t.Errorf("parseMDNSName deveria ignorar serviço, mas retornou %q", got)
	}
}

func TestParseMDNSNameEmpty(t *testing.T) {
	if got := parseMDNSName([]byte{}); got != "" {
		t.Errorf("pacote vazio deveria retornar \"\", retornou %q", got)
	}
}
