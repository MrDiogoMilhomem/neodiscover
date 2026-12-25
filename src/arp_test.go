package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildARPRequestEndianness(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	srcIP := net.ParseIP("192.168.1.10").To4()
	dstIP := net.ParseIP("192.168.1.20").To4()

	pkt := buildARPRequest(srcMAC, srcIP, dstIP)

	if got := binary.BigEndian.Uint16(pkt[12:14]); got != ETH_P_ARP {
		t.Fatalf("ethertype = 0x%04x, esperado 0x%04x", got, ETH_P_ARP)
	}

	o := ETH_HLEN
	if got := binary.BigEndian.Uint16(pkt[o : o+2]); got != 1 {
		t.Errorf("htype = %d, esperado 1", got)
	}
	if got := binary.BigEndian.Uint16(pkt[o+2 : o+4]); got != 0x0800 {
		t.Errorf("ptype = 0x%04x, esperado 0x0800", got)
	}
	if got := binary.BigEndian.Uint16(pkt[o+6 : o+8]); got != ARPOP_REQUEST {
		t.Errorf("oper = %d, esperado ARPOP_REQUEST", got)
	}
	if string(pkt[o+14:o+18]) != string(srcIP) {
		t.Errorf("spa não corresponde ao IP de origem")
	}
	if string(pkt[o+24:o+28]) != string(dstIP) {
		t.Errorf("tpa não corresponde ao IP de destino")
	}
	// MAC de origem no Ethernet e no ARP.
	if string(pkt[6:12]) != string(srcMAC) || string(pkt[o+8:o+14]) != string(srcMAC) {
		t.Errorf("sha/MAC de origem incorreto")
	}
}

func TestParseARPReply(t *testing.T) {
	// Monta um frame ARP reply manual (correto em endianness de rede).
	srcMAC := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	targetMAC := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	buf := make([]byte, ETH_HLEN+ARP_HLEN)

	binary.BigEndian.PutUint16(buf[12:14], ETH_P_ARP)
	o := ETH_HLEN
	binary.BigEndian.PutUint16(buf[o:o+2], 1)
	binary.BigEndian.PutUint16(buf[o+2:o+4], 0x0800)
	buf[o+4] = 6
	buf[o+5] = 4
	binary.BigEndian.PutUint16(buf[o+6:o+8], ARPOP_REPLY)
	copy(buf[o+8:o+14], srcMAC)
	copy(buf[o+14:o+18], net.ParseIP("10.0.0.5").To4())
	copy(buf[o+18:o+24], targetMAC)
	copy(buf[o+24:o+28], net.ParseIP("10.0.0.1").To4())

	reply, err := parseARP(buf, len(buf))
	if err != nil {
		t.Fatalf("parseARP erro: %v", err)
	}
	if reply.SenderIP.String() != "10.0.0.5" {
		t.Errorf("SenderIP = %s", reply.SenderIP)
	}
	if reply.SenderMAC.String() != "00:11:22:33:44:55" {
		t.Errorf("SenderMAC = %s", reply.SenderMAC)
	}
	if reply.TargetIP.String() != "10.0.0.1" {
		t.Errorf("TargetIP = %s", reply.TargetIP)
	}
}

func TestParseARPReplyShort(t *testing.T) {
	if _, err := parseARP(make([]byte, 10), 10); err == nil {
		t.Fatal("esperava erro para pacote curto")
	}
}

// ARP requests também devem ser aceitos (o original captura requests e replies).
func TestParseARPRequest(t *testing.T) {
	buf := make([]byte, ETH_HLEN+ARP_HLEN)
	binary.BigEndian.PutUint16(buf[12:14], ETH_P_ARP)
	o := ETH_HLEN
	binary.BigEndian.PutUint16(buf[o:o+2], 1)
	binary.BigEndian.PutUint16(buf[o+2:o+4], 0x0800)
	buf[o+4], buf[o+5] = 6, 4
	binary.BigEndian.PutUint16(buf[o+6:o+8], ARPOP_REQUEST)
	copy(buf[o+8:o+14], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(buf[o+14:o+18], net.ParseIP("192.168.1.50").To4())

	r, err := parseARP(buf, len(buf))
	if err != nil {
		t.Fatalf("esperava aceitar ARP request, erro: %v", err)
	}
	if r.SenderIP.String() != "192.168.1.50" {
		t.Errorf("SenderIP = %s", r.SenderIP)
	}
}

// Remetente inválido (0.0.0.0) deve ser rejeitado.
func TestParseARPRejectZeroSender(t *testing.T) {
	buf := make([]byte, ETH_HLEN+ARP_HLEN)
	binary.BigEndian.PutUint16(buf[12:14], ETH_P_ARP)
	o := ETH_HLEN
	binary.BigEndian.PutUint16(buf[o:o+2], 1)
	binary.BigEndian.PutUint16(buf[o+2:o+4], 0x0800)
	buf[o+4], buf[o+5] = 6, 4
	binary.BigEndian.PutUint16(buf[o+6:o+8], ARPOP_REPLY)
	copy(buf[o+8:o+14], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	// sender IP 0.0.0.0
	copy(buf[o+14:o+18], net.IPv4zero.To4())

	if _, err := parseARP(buf, len(buf)); err == nil {
		t.Fatal("esperava erro para sender IP 0.0.0.0")
	}
}
