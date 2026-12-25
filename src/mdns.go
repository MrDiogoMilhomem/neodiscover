package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// Resolução de hostname via mDNS/Bonjour (RFC 6762), o mecanismo usado por
// Apple (iPhone/Mac) e vários dispositivos modernos para anunciar seu nome na
// LAN. Implementação 100% stdlib: um pequeno cliente UDP multicast para a
// porta 5353, sem libpcap/cgo — mantendo o binário estático.
//
// Dado um IP, enviamos uma consulta mDNS PTR reversa (ex.: para 192.168.1.6,
// o nome "6.1.168.192.in-addr.arpa") e extraímos o hostname da resposta.

const (
	mdnsPort = 5353
	// dnsTypePTR é o tipo de registro DNS PTR (reverso).
	dnsTypePTR = 12
	// dnsClassIN é a classe DNS "Internet" (IN).
	dnsClassIN = 0x0001
	// dnsClassQU sinaliza "queremos resposta unicast" (RFC 6762) no QCLASS.
	dnsClassQU = 0x8000
)

// mdnsReverseName monta o QNAME da consulta PTR reversa para um IP IPv4,
// no formato "x.x.x.x.in-addr.arpa" (bytes invertidos).
func mdnsReverseName(ip net.IP) []byte {
	b := ip.To4()
	if b == nil {
		return nil
	}
	labels := []string{
		fmt.Sprint(b[3]),
		fmt.Sprint(b[2]),
		fmt.Sprint(b[1]),
		fmt.Sprint(b[0]),
		"in-addr",
		"arpa",
	}
	var q []byte
	for _, l := range labels {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0)
}

// buildMDNSQuery monta o pacote de consulta mDNS (cabeçalho + 1 pergunta PTR).
func buildMDNSQuery(ip net.IP) []byte {
	q := make([]byte, 0, 64)
	q = append(q, 0x00, 0x00) // ID (mDNS usa 0)
	q = append(q, 0x00, 0x00) // flags
	q = append(q, 0x00, 0x01) // QDCOUNT = 1
	q = append(q, 0x00, 0x00) // ANCOUNT
	q = append(q, 0x00, 0x00) // NSCOUNT
	q = append(q, 0x00, 0x00) // ARCOUNT

	q = append(q, mdnsReverseName(ip)...)
	q = append(q, 0x00, byte(dnsTypePTR)) // QTYPE = PTR

	// QCLASS = IN | QU → pede resposta unicast (mais simples e confiável).
	cl := dnsClassIN | dnsClassQU
	q = append(q, byte(cl>>8), byte(cl))
	return q
}

// mdnsName consulta o nome mDNS de um host. Em redes com dispositivos Apple
// ou modernos retorna o nome do aparelho; caso contrário, vazio.
func mdnsName(ip string) string {
	raddr := &net.UDPAddr{IP: net.ParseIP(ip), Port: mdnsPort}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(resolveTimeout))

	if _, err := conn.Write(buildMDNSQuery(raddr.IP)); err != nil {
		return ""
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return parseMDNSName(buf[:n])
}

// decodeDNSName decodifica um nome DNS (com suporte a compressão de ponteiros)
// a partir de msg[off:]. Retorna o nome e o offset do próximo campo.
func decodeDNSName(msg []byte, off int) (string, int) {
	var name strings.Builder
	var endOff int
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0
		}
		length := int(msg[off])
		if length == 0 {
			if jumps == 0 {
				endOff = off + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			// Ponteiro de compressão (2 bytes, offset absoluto no pacote).
			if off+1 >= len(msg) {
				return "", 0
			}
			ptr := ((length & 0x3F) << 8) | int(msg[off+1])
			if jumps == 0 {
				endOff = off + 2
			}
			jumps++
			if jumps > 10 { // proteção contra loops de ponteiros
				return "", 0
			}
			off = ptr
			continue
		}
		off++
		if off+length > len(msg) {
			return "", 0
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.Write(msg[off : off+length])
		off += length
	}
	return name.String(), endOff
}

// parseMDNSName percorre a resposta mDNS e extrai o primeiro hostname de um
// registro PTR. Nomes de serviço (que começam com "_") são ignorados.
func parseMDNSName(msg []byte) string {
	if len(msg) < 12 {
		return ""
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	if ancount == 0 {
		return ""
	}

	// Pula as perguntas ecoadas (se houver).
	off := 12
	for i := 0; i < qdcount; i++ {
		_, next := decodeDNSName(msg, off)
		if next == 0 {
			return ""
		}
		off = next + 4 // QTYPE + QCLASS
	}

	// Percorre os registros de resposta procurando por PTR.
	for i := 0; i < ancount; i++ {
		_, next := decodeDNSName(msg, off)
		if next == 0 {
			return ""
		}
		off = next
		if off+10 > len(msg) {
			return ""
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return ""
		}
		rdataOff := off
		off += rdlen

		if rtype == dnsTypePTR {
			name, _ := decodeDNSName(msg, rdataOff)
			if name = cleanMDNSName(name); name != "" {
				return name
			}
		}
	}
	return ""
}

// cleanMDNSName remove o sufixo ".local" e o ponto final, ignorando nomes de
// serviço (que começam com "_").
func cleanMDNSName(name string) string {
	name = strings.TrimSuffix(name, ".")
	name = strings.TrimSuffix(name, ".local")
	if name == "" || strings.HasPrefix(name, "_") {
		return ""
	}
	return name
}
