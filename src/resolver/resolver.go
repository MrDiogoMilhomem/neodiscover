// Package resolver — resolução de hostnames.
//
// Para "achar realmente os nomes" dos dispositivos, combinamos várias fontes,
// nesta ordem de preferência:
//
//  1. /etc/hosts (rápido e offline)
//  2. reverse DNS (net.LookupAddr)
//  3. NetBIOS name service (UDP :137, útil para dispositivos Windows)
//  4. mDNS/Bonjour (UDP :5353, para Apple e dispositivos modernos)
//
// Cada método tem seu próprio timeout e a chamada é feita em paralelo,
// retornando o primeiro resultado não vazio.
package resolver

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const resolveTimeout = 1500 * time.Millisecond

// Hostname tenta descobrir o nome de um host combinando as fontes.
// isSelf indica que o IP pertence à própria máquina.
func Hostname(ip string, isSelf bool) string {
	if isSelf {
		if n := localHostname(); n != "" {
			return n
		}
	}

	type source struct {
		name string
		run  func() string
	}
	sources := []source{
		{"hosts", func() string { return lookupHostsFile(ip) }},
		{"dns", func() string { return reverseDNS(ip) }},
		{"netbios", func() string { return netbiosName(ip) }},
		{"mdns", func() string { return mdnsName(ip) }},
	}

	ch := make(chan string, len(sources))
	var wg sync.WaitGroup
	for _, s := range sources {
		wg.Add(1)
		go func(fn func() string) {
			defer wg.Done()
			if n := fn(); n != "" {
				ch <- n
			}
		}(s.run)
	}

	// Cada método já tem timeout interno; aguarda o primeiro sucesso ou o fim.
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case n := <-ch:
		return n
	case <-done:
		return ""
	case <-time.After(resolveTimeout + 500*time.Millisecond):
		return ""
	}
}

// --- /etc/hosts (cache) ---

var (
	hostsOnce sync.Once
	hostsMap  map[string]string
)

// loadHostsFile lê /etc/hosts uma única vez.
func loadHostsFile() {
	hostsMap = make(map[string]string)
	f, err := os.Open("/etc/hosts")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		name := fields[1]
		if _, ok := hostsMap[ip]; !ok {
			hostsMap[ip] = name
		}
	}
}

func lookupHostsFile(ip string) string {
	hostsOnce.Do(loadHostsFile)
	if name, ok := hostsMap[ip]; ok {
		return name
	}
	return ""
}

// --- reverse DNS ---

func reverseDNS(ip string) string {
	ch := make(chan string, 1)
	go func() {
		names, err := net.LookupAddr(ip)
		if err != nil || len(names) == 0 {
			ch <- ""
			return
		}
		ch <- strings.TrimSuffix(names[0], ".")
	}()
	select {
	case name := <-ch:
		if name == "" || strings.HasPrefix(name, "%") {
			return ""
		}
		return name
	case <-time.After(resolveTimeout):
		return ""
	}
}

// --- NetBIOS name service (NBSTAT, UDP :137) ---

const (
	nbPort     = 137
	nbTypeStat = 0x21
)

// encodeNBName codifica um nome NetBIOS (16 bytes) para o formato de 32 bytes
// usado em consultas NBNS (cada nibble mapeado para 'A'+nibble).
func encodeNBName(name string) []byte {
	var nb [16]byte
	for i := 0; i < 16; i++ {
		if i < len(name) {
			nb[i] = name[i]
		} else {
			nb[i] = ' '
		}
	}
	enc := make([]byte, 32)
	for i := 0; i < 16; i++ {
		enc[i*2] = nb[i]>>4 + 'A'
		enc[i*2+1] = nb[i]&0x0F + 'A'
	}
	return enc
}

// netbiosName consulta o nome NetBIOS (NBSTAT) de um host. Em redes com
// dispositivos Windows retorna o nome da máquina; caso contrário, vazio.
func netbiosName(ip string) string {
	raddr := &net.UDPAddr{IP: net.ParseIP(ip), Port: nbPort}

	// Consulta NBSTAT com o nome "*" (lista de nomes do host).
	query := make([]byte, 0, 48)
	query = append(query, 0x12, 0x34)             // trnID
	query = append(query, 0x00, 0x00)             // flags
	query = append(query, 0x00, 0x01, 0x00, 0x00) // QD=1
	query = append(query, 0x00, 0x00, 0x00, 0x00) // AN=NS=AR=0
	query = append(query, encodeNBName("*")...)   // name
	var tp, cl [2]byte
	binary.BigEndian.PutUint16(tp[:], nbTypeStat)
	binary.BigEndian.PutUint16(cl[:], 0x01)
	query = append(query, tp[:]...)
	query = append(query, cl[:]...)

	conn, err := net.DialTimeout("udp", raddr.String(), resolveTimeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(resolveTimeout))
	if _, err := conn.Write(query); err != nil {
		return ""
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 48 {
		return ""
	}
	return parseNBStat(buf[:n])
}

// parseNBStat extrai o primeiro nome de uma resposta NBSTAT.
func parseNBStat(buf []byte) string {
	// Pula cabeçalho (12) + a questão enviada (32+4).
	off := 12 + 36
	// Caminha pelas respostas (answer records). Layout de cada record:
	//   NAME(32) TYPE(2) CLASS(2) TTL(4) RDLENGTH(2)  depois RDATA.
	for off+42 <= len(buf) {
		rdlen := int(binary.BigEndian.Uint16(buf[off+40 : off+42]))
		rdata := off + 42
		if rdata+rdlen > len(buf) {
			return ""
		}
		// Primeira resposta com NBSTAT: RDATA começa com NUM_NAMES.
		if rdlen > 1 {
			name := extractNBName(buf[rdata+1:])
			if name != "" {
				return name
			}
		}
		off = rdata + rdlen
	}
	return ""
}

// extractNBName lê os primeiros 15 bytes (nome) do bloco de nomes NBSTAT.
func extractNBName(blk []byte) string {
	if len(blk) < 15 {
		return ""
	}
	raw := blk[:15]
	name := strings.TrimRight(string(raw), " \x00")
	if name == "" {
		return ""
	}
	return name
}

// --- mDNS/Bonjour (RFC 6762) ---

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

// --- nome da própria máquina ---

var selfHostname string

func localHostname() string {
	if selfHostname != "" {
		return selfHostname
	}
	if h, err := os.Hostname(); err == nil {
		selfHostname = h
	}
	return selfHostname
}
