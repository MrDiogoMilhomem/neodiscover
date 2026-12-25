package main

import (
	"sync"
	"time"
)

// Host representa um dispositivo descoberto na rede.
type Host struct {
	IP        string
	MAC       string
	Hostname  string
	Vendor    string
	Count     int
	TotalLen  int // tamanho total acumulado dos pacotes (bytes)
	IsSelf    bool
	Online    bool // presente na rede (visto recentemente)
	Misses    int  // ciclos de re-scan consecutivos sem resposta
	FirstSeen time.Time
	LastSeen  time.Time
}

// HostTable é uma tabela thread-safe de hosts, deduplicada por IP.
type HostTable struct {
	mu       sync.RWMutex
	hosts    map[string]*Host
	order    []*Host
	self     map[string]bool // IPs locais da própria máquina
	lastScan time.Time       // marcador do último ciclo de verificação de presença
}

// NewHostTable cria uma tabela vazia. selfIPs pode ser vazio; a detecção de
// "próprio IP" é feita novamente em AddOrUpdate caso não seja fornecida.
func NewHostTable(selfIPs map[string]bool) *HostTable {
	if selfIPs == nil {
		selfIPs = make(map[string]bool)
	}
	return &HostTable{
		hosts: make(map[string]*Host),
		self:  selfIPs,
	}
}

// AddOrUpdate adiciona um host ou atualiza um existente (dedup por IP).
// pktLen é o tamanho em bytes do pacote recebido (0 se não aplicável).
// Retorna o host (novo ou atualizado) e um bool indicando se é host novo.
func (t *HostTable) AddOrUpdate(ip, mac string, pktLen int) (*Host, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	isSelf := t.self[ip]

	if h, ok := t.hosts[ip]; ok {
		h.Count++
		h.TotalLen += pktLen
		h.LastSeen = now
		h.Online = true // voltou a responder
		h.Misses = 0    // resposta recebida, zera contagem de falhas
		if mac != "" && h.MAC == "" {
			h.MAC = mac
		}
		h.IsSelf = h.IsSelf || isSelf
		return h, false
	}

	h := &Host{
		IP:        ip,
		MAC:       mac,
		IsSelf:    isSelf,
		Online:    true,
		Count:     1,
		TotalLen:  pktLen,
		FirstSeen: now,
		LastSeen:  now,
	}
	t.hosts[ip] = h
	t.order = append(t.order, h)
	return h, true
}

// BeginScanCycle marca o início de um ciclo de verificação de presença.
// Qualquer host visto após este instante é considerado "respondendo".
func (t *HostTable) BeginScanCycle() {
	t.mu.Lock()
	t.lastScan = time.Now()
	t.mu.Unlock()
}

// FinishScanCycle contabiliza o resultado de um ciclo: hosts vistos durante o
// ciclo zeram a contagem de falhas; hosts não vistos incrementam Misses. Um
// host só é marcado offline após maxMisses ciclos consecutivos sem resposta,
// o que evita falsos positivos (dispositivos que ocasionalmente não respondem
// a um único ARP request).
func (t *HostTable) FinishScanCycle(maxMisses int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	mark := t.lastScan
	for _, h := range t.order {
		if h.IsSelf {
			h.Online = true // a própria máquina nunca fica offline
			h.Misses = 0
			continue
		}
		if !h.LastSeen.Before(mark) {
			h.Misses = 0
			h.Online = true
		} else {
			h.Misses++
			if h.Misses >= maxMisses {
				h.Online = false
			}
		}
	}
}

// ResolveHost resolve (uma única vez) o hostname e o vendor de um host.
func (t *HostTable) ResolveHost(h *Host) {
	t.updateFields(h.IP, resolveHostname(h.IP, h.IsSelf), lookupVendor(h.MAC))
}

// Count retorna o número de hosts únicos.
func (t *HostTable) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.hosts)
}

// List retorna uma cópia dos hosts na ordem de descoberta.
func (t *HostTable) List() []*Host {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*Host, len(t.order))
	copy(out, t.order)
	return out
}

// Snapshot devolve uma lista de *cópias* para resolução/impressão seguras.
func (t *HostTable) Snapshot() []Host {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Host, 0, len(t.order))
	for _, h := range t.order {
		out = append(out, *h)
	}
	return out
}

// updateFields grava Hostname/Vendor em um host, sob lock.
func (t *HostTable) updateFields(ip, hostname, vendor string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if h, ok := t.hosts[ip]; ok {
		if hostname != "" {
			h.Hostname = hostname
		}
		if vendor != "" {
			h.Vendor = vendor
		}
	}
}

// Resolve enriquece a tabela com hostnames e vendors (em paralelo).
func (t *HostTable) Resolve() {
	hosts := t.List()
	for _, h := range hosts {
		h.Hostname = resolveHostname(h.IP, h.IsSelf)
		h.Vendor = lookupVendor(h.MAC)
		t.updateFields(h.IP, h.Hostname, h.Vendor)
	}
}
