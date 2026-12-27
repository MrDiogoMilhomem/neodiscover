// Package host — modelo de dados e tabela de hosts descobertos.
package host

import (
	"sync"
	"time"

	"neodiscover/src/fingerprint"
	"neodiscover/src/oui"
	"neodiscover/src/resolver"
)

// Host representa um dispositivo descoberto na rede.
type Host struct {
	IP          string
	MAC         string
	Hostname    string
	Vendor      string
	Fingerprint string // classificação básica de dispositivo/OS (ver fingerprint)
	Count       int
	TotalLen    int // tamanho total acumulado dos pacotes (bytes)
	IsSelf      bool
	Online      bool   // presente na rede (visto recentemente)
	Misses      int    // ciclos de re-scan consecutivos sem resposta
	VLAN        int    // VLAN ID do frame que originou o primeiro contato (0 = sem tag)
	Iface       string // interface que observou o host (útil com -i all)
	FirstSeen   time.Time
	LastSeen    time.Time
}

// HostTable é uma tabela thread-safe de hosts, deduplicada por IP.
type HostTable struct {
	mu    sync.RWMutex
	hosts map[string]*Host
	order []*Host
	self  map[string]bool // IPs locais da própria máquina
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
func (t *HostTable) AddOrUpdate(ip, mac, iface string, vlan, pktLen int) (*Host, bool) {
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
		VLAN:      vlan,
		Iface:     iface,
		FirstSeen: now,
		LastSeen:  now,
	}
	t.hosts[ip] = h
	t.order = append(t.order, h)
	return h, true
}

// FinishScanCycle marca hosts offline com base no tempo decorrido desde a
// última resposta: um host só é considerado desconectado quando fica sem
// responder por mais de `timeout`. Como o re-scan roda a cada ~timeout/3, um
// host presente sempre tem LastSeen recente; atrasos pontuais de resposta ou
// um ARP perdido não causam falsos positivos, pois o host volta a responder
// dentro da janela. O próprio IP nunca fica offline.
func (t *HostTable) FinishScanCycle(timeout time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for _, h := range t.order {
		if h.IsSelf {
			h.Online = true // a própria máquina nunca fica offline
			h.Misses = 0
			continue
		}
		if now.Sub(h.LastSeen) > timeout {
			h.Online = false
			h.Misses++
		} else {
			h.Online = true
			h.Misses = 0
		}
	}
}

// ResolveHost resolve (uma única vez) o hostname, vendor e fingerprint de um host.
func (t *HostTable) ResolveHost(h *Host) {
	t.updateFields(h.IP, resolver.Hostname(h.IP, h.IsSelf), oui.Lookup(h.MAC))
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

// updateFields grava Hostname/Vendor/Fingerprint em um host, sob lock.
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
		h.Fingerprint = fingerprint.Classify(vendor, hostname)
	}
}

// Resolve enriquece a tabela com hostnames e vendors (em paralelo).
func (t *HostTable) Resolve() {
	hosts := t.List()
	for _, h := range hosts {
		h.Hostname = resolver.Hostname(h.IP, h.IsSelf)
		h.Vendor = oui.Lookup(h.MAC)
		h.Fingerprint = fingerprint.Classify(h.Vendor, h.Hostname)
		t.updateFields(h.IP, h.Hostname, h.Vendor)
	}
}

// ForEach executa fn para cada host na ordem de descoberta (thread-safe).
func (t *HostTable) ForEach(fn func(*Host)) {
	for _, h := range t.List() {
		fn(h)
	}
}
