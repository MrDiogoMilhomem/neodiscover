package main

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Resolução de hostnames. Para "achar realmente os nomes" dos dispositivos,
// combinamos várias fontes, nesta ordem de preferência:
//
//	1. /etc/hosts (rápido e offline)
//	2. reverse DNS (net.LookupAddr)
//	3. NetBIOS name service (UDP :137, útil para dispositivos Windows)
//	4. mDNS/Bonjour (UDP :5353, para Apple e dispositivos modernos)
//
// Cada método tem seu próprio timeout e a chamada é feita em paralelo,
// retornando o primeiro resultado não vazio.

const resolveTimeout = 1500 * time.Millisecond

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

// --- orquestrador ---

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

// resolveHostname tenta descobrir o nome de um host combinando as fontes.
// isSelf indica que o IP pertence à própria máquina.
func resolveHostname(ip string, isSelf bool) string {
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
