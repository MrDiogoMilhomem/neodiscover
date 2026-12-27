// Package netif — seleção de interfaces de rede e cálculo de ranges CIDR.
package netif

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
)

// InterfaceInfo reúne os dados de uma interface de rede utilizável para scan.
type InterfaceInfo struct {
	Name      string
	Index     int
	MAC       net.HardwareAddr
	IP        net.IP // IPv4 da interface
	Mask      net.IPMask
	Network   net.IP
	Broadcast net.IP
	CIDR      string
	PrefixLen int
}

// All é o seletor usado com -i all (escanear todas as interfaces não virtuais).
const All = "all"

// LocalInterfaces retorna as interfaces ativas (up, não loopback) com IPv4,
// já calculando rede e broadcast. InterfaceInfo contém somente dados IPv4.
func LocalInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("net.Interfaces: %w", err)
	}

	var out []InterfaceInfo
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(ifc.HardwareAddr) == 0 {
			continue // interfaces virtuais sem MAC não servem para ARP
		}

		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip == nil {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 1 || ones > 30 {
				continue
			}

			netw := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				netw[i] = ip[i] & ipNet.Mask[i]
			}
			out = append(out, InterfaceInfo{
				Name:      ifc.Name,
				Index:     ifc.Index,
				MAC:       ifc.HardwareAddr,
				IP:        ip,
				Mask:      ipNet.Mask,
				Network:   netw,
				Broadcast: BroadcastIP(netw, ipNet.Mask),
				CIDR:      fmt.Sprintf("%s/%d", netw.String(), ones),
				PrefixLen: ones,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		// Prioriza interfaces físicas (Ethernet/WiFi) e IPs de rede privada.
		si, sj := ScoreInterface(out[i]), ScoreInterface(out[j])
		if si != sj {
			return si > sj
		}
		return out[i].Name < out[j].Name
	})

	if len(out) == 0 {
		return nil, fmt.Errorf("nenhuma interface de rede com IPv4 encontrada")
	}
	return out, nil
}

// ScoreInterface dá uma pontuação para ordenar a escolha de interface:
// evita bridge/veth/docker/tun e prefere IPs de rede privada e cabeamento Ethernet.
func ScoreInterface(ifc InterfaceInfo) int {
	s := 0
	switch {
	case IsVirtualInterface(ifc.Name):
		s = 0
	default:
		s = 100
	}
	if IsPrivateIP(ifc.IP) {
		s += 20
	}
	return s
}

// IsVirtualInterface identifica interfaces comuns não adequadas ao scan de LAN.
func IsVirtualInterface(name string) bool {
	virtual := []string{"docker", "veth", "br-", "virbr", "vmnet", "tun", "tap", "wg", "vpn", "tailscale", "utun", "lo", "zeth", "zbr"}
	for _, v := range virtual {
		if len(name) >= len(v) && name[:len(v)] == v {
			return true
		}
	}
	return false
}

// IsPrivateIP verifica se um IPv4 está em faixa privada (RFC 1918).
func IsPrivateIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	switch {
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	case ip4[0] == 169 && ip4[1] == 254: // link-local
		return false
	}
	return false
}

// BroadcastIP calcula o endereço de broadcast de uma rede.
func BroadcastIP(netw net.IP, mask net.IPMask) net.IP {
	b := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		b[i] = netw[i] | (^mask[i] & 0xFF)
	}
	return b
}

// PickInterfaces escolhe as interfaces a usar. Aceita:
//   - ""        → a melhor interface (LocalInterfaces já ordena);
//   - "all"     → todas as interfaces não virtuais;
//   - "eth0"    → uma interface específica (valida);
//   - "eth0,wlan0" → lista específica separada por vírgula.
func PickInterfaces(spec string) ([]InterfaceInfo, error) {
	all, err := LocalInterfaces()
	if err != nil {
		return nil, err
	}

	switch spec {
	case "", All:
		if spec == All {
			var out []InterfaceInfo
			for _, ifc := range all {
				if !IsVirtualInterface(ifc.Name) {
					out = append(out, ifc)
				}
			}
			if len(out) == 0 {
				return nil, fmt.Errorf("nenhuma interface não-virtual encontrada")
			}
			return out, nil
		}
		return all[:1], nil
	}

	var out []InterfaceInfo
	for _, name := range splitNames(spec) {
		found := false
		for _, ifc := range all {
			if ifc.Name == name {
				out = append(out, ifc)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("interface %q não encontrada ou sem IPv4", name)
		}
	}
	return out, nil
}

// splitNames divide uma lista de nomes separados por vírgula (ignora vazios).
func splitNames(spec string) []string {
	var out []string
	for _, n := range splitComma(spec) {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	out = append(out, cur)
	return out
}

// SelfIPs retorna todos os IPs IPv4 desta máquina (todas as interfaces).
// Usado para marcar a linha do próprio IP em vermelho.
func SelfIPs() (map[string]bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				seen[ip4.String()] = true
			}
		}
	}
	return seen, nil
}

// IPToUint32 e Uint32ToIP convertem entre endereços IPv4 e inteiros,
// tratando o endereço como big-endian para que a aritmética de rede seja trivial.
func IPToUint32(ip net.IP) uint32 {
	return binary.BigEndian.Uint32(ip.To4())
}

func Uint32ToIP(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}

// ipRange descreve o intervalo de endereços hosts a escanear
// (exclui endereço de rede e broadcast).
type ipRange struct {
	start uint32
	end   uint32
	count uint32
}

// CIDRRange calcula o intervalo de hosts para um CIDR.
func CIDRRange(cidr string) (start, end, count uint32, err error) {
	ipNet, perr := parseCIDR(cidr)
	if perr != nil {
		return 0, 0, 0, perr
	}

	// Máscara e rede derivadas apenas do IPNet (independem do IP informado).
	ones, bits := ipNet.Mask.Size()
	hostBits := bits - ones
	totalHosts := uint32(1<<hostBits) - 2 // menos rede e broadcast
	if totalHosts == 0 {
		return 0, 0, 0, fmt.Errorf("CIDR %q não tem hosts utilizáveis", cidr)
	}

	network := ipNet.IP.Mask(ipNet.Mask)
	networkU32 := IPToUint32(network)
	start = networkU32 + 1
	end = networkU32 + totalHosts
	return start, end, end - start + 1, nil
}

// parseCIDR valida um CIDR IPv4 e devolve o IPNet mascarado.
func parseCIDR(cidr string) (*net.IPNet, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("CIDR inválido %q: %w", cidr, err)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("CIDR %q não é IPv4", cidr)
	}
	if ones < 1 || ones > 30 {
		return nil, fmt.Errorf("prefixo /%d fora do intervalo permitido (1..30)", ones)
	}
	_ = ip // o IP de referência não interfere (a rede é derivada da máscara)
	return ipNet, nil
}

// ForEachRange itera sobre os hosts do intervalo, chamando fn para cada
// endereço. fn recebe o IP; se retornar false, a iteração é interrompida.
func ForEachRange(start, end uint32, fn func(net.IP) bool) {
	for v := start; v <= end; v++ {
		if !fn(Uint32ToIP(v)) {
			return
		}
	}
}
