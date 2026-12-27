package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"neodiscover/src/host"
)

// exportRecord é a estrutura usada na serialização do host.
type exportRecord struct {
	IP          string `json:"ip" yaml:"ip" csv:"ip"`
	MAC         string `json:"mac" yaml:"mac" csv:"mac"`
	Hostname    string `json:"hostname,omitempty" yaml:"hostname,omitempty" csv:"hostname"`
	Vendor      string `json:"vendor,omitempty" yaml:"vendor,omitempty" csv:"vendor"`
	Fingerprint string `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty" csv:"fingerprint"`
	Count       int    `json:"count" yaml:"count" csv:"count"`
	TotalLen    int    `json:"total_len" yaml:"total_len" csv:"total_len"`
	IsSelf      bool   `json:"is_self" yaml:"is_self" csv:"is_self"`
	Online      bool   `json:"online" yaml:"online" csv:"online"`
	VLAN        int    `json:"vlan,omitempty" yaml:"vlan,omitempty" csv:"vlan"`
	Iface       string `json:"iface,omitempty" yaml:"iface,omitempty" csv:"iface"`
	FirstSeen   string `json:"first_seen" yaml:"first_seen" csv:"first_seen"`
	LastSeen    string `json:"last_seen" yaml:"last_seen" csv:"last_seen"`
}

func toRecords(hosts []host.Host) []exportRecord {
	out := make([]exportRecord, 0, len(hosts))
	for i := range hosts {
		h := hosts[i]
		out = append(out, exportRecord{
			IP:          h.IP,
			MAC:         h.MAC,
			Hostname:    h.Hostname,
			Vendor:      h.Vendor,
			Fingerprint: h.Fingerprint,
			Count:       h.Count,
			TotalLen:    h.TotalLen,
			IsSelf:      h.IsSelf,
			Online:      h.Online,
			VLAN:        h.VLAN,
			Iface:       h.Iface,
			FirstSeen:   h.FirstSeen.Format("2006-01-02T15:04:05-07:00"),
			LastSeen:    h.LastSeen.Format("2006-01-02T15:04:05-07:00"),
		})
	}
	return out
}

// ExportJSON grava a lista de hosts em JSON (array formatado).
func ExportJSON(w io.Writer, hosts []host.Host) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(toRecords(hosts))
}

// ExportCSV grava a lista de hosts em CSV com cabeçalho.
func ExportCSV(w io.Writer, hosts []host.Host) error {
	cw := csv.NewWriter(w)
	header := []string{
		"ip", "mac", "hostname", "vendor", "fingerprint", "count",
		"total_len", "is_self", "online", "vlan", "iface", "first_seen", "last_seen",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, r := range toRecords(hosts) {
		rec := []string{
			r.IP, r.MAC, r.Hostname, r.Vendor, r.Fingerprint,
			strconv.Itoa(r.Count), strconv.Itoa(r.TotalLen),
			strconv.FormatBool(r.IsSelf), strconv.FormatBool(r.Online),
			strconv.Itoa(r.VLAN), r.Iface, r.FirstSeen, r.LastSeen,
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// yamlQuote devolve o valor no formato YAML de string simples (com aspas
// quando necessário). Suporta apenas valores escalares.
func yamlQuote(s string) string {
	if s == "" {
		return `""`
	}
	needQuote := strings.ContainsAny(s, ":#{}[],&*!|>'\"%@` ")
	if needQuote {
		return strconv.Quote(s)
	}
	return s
}

// ExportYAML grava a lista de hosts em YAML (lista de mapeamentos), sem
// depender de biblioteca externa (YAML simples para escalares).
func ExportYAML(w io.Writer, hosts []host.Host) error {
	if _, err := fmt.Fprintln(w, "hosts:"); err != nil {
		return err
	}
	for _, r := range toRecords(hosts) {
		if _, err := fmt.Fprintf(w, "  - ip: %s\n", yamlQuote(r.IP)); err != nil {
			return err
		}
		fmt.Fprintf(w, "    mac: %s\n", yamlQuote(r.MAC))
		fmt.Fprintf(w, "    hostname: %s\n", yamlQuote(r.Hostname))
		fmt.Fprintf(w, "    vendor: %s\n", yamlQuote(r.Vendor))
		fmt.Fprintf(w, "    fingerprint: %s\n", yamlQuote(r.Fingerprint))
		fmt.Fprintf(w, "    count: %d\n", r.Count)
		fmt.Fprintf(w, "    total_len: %d\n", r.TotalLen)
		fmt.Fprintf(w, "    is_self: %t\n", r.IsSelf)
		fmt.Fprintf(w, "    online: %t\n", r.Online)
		fmt.Fprintf(w, "    vlan: %d\n", r.VLAN)
		fmt.Fprintf(w, "    iface: %s\n", yamlQuote(r.Iface))
		fmt.Fprintf(w, "    first_seen: %s\n", yamlQuote(r.FirstSeen))
		fmt.Fprintf(w, "    last_seen: %s\n", yamlQuote(r.LastSeen))
	}
	return nil
}

// Export escolhe o formato e escreve no writer.
func Export(w io.Writer, format string, hosts []host.Host) error {
	switch strings.ToLower(format) {
	case "json":
		return ExportJSON(w, hosts)
	case "csv":
		return ExportCSV(w, hosts)
	case "yaml", "yml":
		return ExportYAML(w, hosts)
	default:
		return fmt.Errorf("formato de exportação desconhecido: %q (use json, csv ou yaml)", format)
	}
}

// --- Filtros de saída ---

// Filter define um filtro de host baseado em "campo=valor" (case-insensitive).
// Campo pode ser: ip, mac, hostname, vendor, fingerprint, online, self, iface, vlan.
type Filter struct {
	Field string
	Value string
}

// ParseFilter converte "campo=valor" em um Filter (ignora maiúsculas no campo).
func ParseFilter(spec string) (Filter, error) {
	parts := strings.SplitN(spec, "=", 2)
	if len(parts) != 2 {
		return Filter{}, fmt.Errorf("filtro inválido %q (use campo=valor)", spec)
	}
	field := strings.ToLower(strings.TrimSpace(parts[0]))
	value := strings.TrimSpace(parts[1])
	switch field {
	case "ip", "mac", "hostname", "vendor", "fingerprint", "online", "self", "iface", "vlan":
		return Filter{Field: field, Value: value}, nil
	default:
		return Filter{}, fmt.Errorf("campo de filtro desconhecido: %q", field)
	}
}

// Match verifica se o host atende ao filtro.
func (f Filter) Match(h *host.Host) bool {
	switch f.Field {
	case "ip":
		return strings.Contains(strings.ToLower(h.IP), strings.ToLower(f.Value))
	case "mac":
		return strings.Contains(strings.ToLower(h.MAC), strings.ToLower(f.Value))
	case "hostname":
		return strings.Contains(strings.ToLower(h.Hostname), strings.ToLower(f.Value))
	case "vendor":
		return strings.Contains(strings.ToLower(h.Vendor), strings.ToLower(f.Value))
	case "fingerprint":
		return strings.Contains(strings.ToLower(h.Fingerprint), strings.ToLower(f.Value))
	case "online":
		want := strings.EqualFold(f.Value, "true") || f.Value == "1" || f.Value == "yes"
		return h.Online == want
	case "self":
		want := strings.EqualFold(f.Value, "true") || f.Value == "1" || f.Value == "yes"
		return h.IsSelf == want
	case "iface":
		return strings.EqualFold(h.Iface, f.Value)
	case "vlan":
		want, err := strconv.Atoi(f.Value)
		if err != nil {
			return false
		}
		return h.VLAN == want
	}
	return true
}

// ApplyFilters filtra uma lista de hosts aplicando todos os filtros (AND).
func ApplyFilters(hosts []host.Host, filters []Filter) []host.Host {
	if len(filters) == 0 {
		return hosts
	}
	out := hosts[:0]
	for i := range hosts {
		keep := true
		for _, f := range filters {
			if !f.Match(&hosts[i]) {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, hosts[i])
		}
	}
	return out
}

// ParseFilterSpecs converte a lista de "campo=valor" em []Filter.
func ParseFilterSpecs(specs []string) ([]Filter, error) {
	var filters []Filter
	for _, spec := range specs {
		f, err := ParseFilter(spec)
		if err != nil {
			return nil, err
		}
		filters = append(filters, f)
	}
	return filters, nil
}
