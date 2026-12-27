package arp

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildARPRequestEndianness(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	srcIP := net.ParseIP("192.168.1.10").To4()
	dstIP := net.ParseIP("192.168.1.20").To4()

	pkt := BuildARPRequest(srcMAC, srcIP, dstIP, nil)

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
	if string(pkt[6:12]) != string(srcMAC) || string(pkt[o+8:o+14]) != string(srcMAC) {
		t.Errorf("sha/MAC de origem incorreto")
	}
}

func TestBuildARPRequestVLAN(t *testing.T) {
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	srcIP := net.ParseIP("192.168.1.10").To4()
	dstIP := net.ParseIP("192.168.1.20").To4()
	vlan := uint16(45)

	pkt := BuildARPRequest(srcMAC, srcIP, dstIP, &vlan)

	// Ethernet + 802.1Q + ARP.
	if got := binary.BigEndian.Uint16(pkt[12:14]); got != ETH_P_8021Q {
		t.Fatalf("ethertype = 0x%04x, esperado 0x%04x (802.1Q)", got, ETH_P_8021Q)
	}
	// TCI deve conter o VID 45.
	if got := binary.BigEndian.Uint16(pkt[14:16]) & 0x0FFF; got != 45 {
		t.Errorf("TCI/VID = %d, esperado 45", got)
	}
	// Após a tag, deve vir o ethertype ARP.
	if got := binary.BigEndian.Uint16(pkt[16:18]); got != ETH_P_ARP {
		t.Errorf("ethertype após tag = 0x%04x, esperado 0x%04x", got, ETH_P_ARP)
	}
	// O ARP começa em ETH_HLEN+VLAN_HLEN.
	o := ETH_HLEN + VLAN_HLEN
	if got := binary.BigEndian.Uint16(pkt[o+6 : o+8]); got != ARPOP_REQUEST {
		t.Errorf("oper = %d, esperado ARPOP_REQUEST", got)
	}
	if len(pkt) != ETH_HLEN+VLAN_HLEN+ARP_HLEN {
		t.Errorf("tamanho do frame = %d, esperado %d", len(pkt), ETH_HLEN+VLAN_HLEN+ARP_HLEN)
	}
}

func TestParseARPReply(t *testing.T) {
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

	reply, err := Parse(buf, len(buf))
	if err != nil {
		t.Fatalf("Parse erro: %v", err)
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
	if reply.VLAN != 0 {
		t.Errorf("VLAN = %d, esperado 0 para frame sem tag", reply.VLAN)
	}
}

func TestParseARPReplyVLAN(t *testing.T) {
	srcMAC := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	buf := make([]byte, ETH_HLEN+VLAN_HLEN+ARP_HLEN)

	binary.BigEndian.PutUint16(buf[12:14], ETH_P_8021Q)
	binary.BigEndian.PutUint16(buf[14:16], 45)
	binary.BigEndian.PutUint16(buf[16:18], ETH_P_ARP)
	o := ETH_HLEN + VLAN_HLEN
	binary.BigEndian.PutUint16(buf[o:o+2], 1)
	binary.BigEndian.PutUint16(buf[o+2:o+4], 0x0800)
	buf[o+4] = 6
	buf[o+5] = 4
	binary.BigEndian.PutUint16(buf[o+6:o+8], ARPOP_REPLY)
	copy(buf[o+8:o+14], srcMAC)
	copy(buf[o+14:o+18], net.ParseIP("10.0.0.5").To4())
	copy(buf[o+18:o+24], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(buf[o+24:o+28], net.ParseIP("10.0.0.1").To4())

	reply, err := Parse(buf, len(buf))
	if err != nil {
		t.Fatalf("Parse erro: %v", err)
	}
	if reply.VLAN != 45 {
		t.Errorf("VLAN = %d, esperado 45", reply.VLAN)
	}
	if reply.SenderIP.String() != "10.0.0.5" {
		t.Errorf("SenderIP = %s", reply.SenderIP)
	}
}

func TestParseARPReplyShort(t *testing.T) {
	if _, err := Parse(make([]byte, 10), 10); err == nil {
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

	r, err := Parse(buf, len(buf))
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
	copy(buf[o+14:o+18], net.IPv4zero.To4())

	if _, err := Parse(buf, len(buf)); err == nil {
		t.Fatal("esperava erro para sender IP 0.0.0.0")
	}
}
