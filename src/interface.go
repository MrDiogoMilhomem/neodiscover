package main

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
				Broadcast: broadcastIP(netw, ipNet.Mask),
				CIDR:      fmt.Sprintf("%s/%d", netw.String(), ones),
				PrefixLen: ones,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		// Prioriza interfaces físicas (Ethernet/WiFi) e IPs de rede privada.
		si, sj := scoreInterface(out[i]), scoreInterface(out[j])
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

// scoreInterface dá uma pontuação para ordenar a escolha de interface:
// evita bridge/veth/docker/tun e prefere IPs de rede privada e cabeamento Ethernet.
func scoreInterface(ifc InterfaceInfo) int {
	s := 0
	switch {
	case isVirtualInterface(ifc.Name):
		s = 0
	default:
		s = 100
	}
	if isPrivateIP(ifc.IP) {
		s += 20
	}
	return s
}

// isVirtualInterface identifica interfaces comuns não adequadas ao scan de LAN.
func isVirtualInterface(name string) bool {
	virtual := []string{"docker", "veth", "br-", "virbr", "vmnet", "tun", "tap", "wg", "vpn", "tailscale", "utun", "lo", "zeth", "zbr"}
	for _, v := range virtual {
		if len(name) >= len(v) && name[:len(v)] == v {
			return true
		}
	}
	return false
}

func isPrivateIP(ip net.IP) bool {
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

func broadcastIP(netw net.IP, mask net.IPMask) net.IP {
	b := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		b[i] = netw[i] | (^mask[i] & 0xFF)
	}
	return b
}

// pickInterface escolhe a interface a usar. Se name for fornecido, valida-o;
// caso contrário, escolhe a melhor (LocalInterfaces já ordena).
func pickInterface(name string) (InterfaceInfo, error) {
	ifaces, err := LocalInterfaces()
	if err != nil {
		return InterfaceInfo{}, err
	}
	if name != "" {
		for _, ifc := range ifaces {
			if ifc.Name == name {
				return ifc, nil
			}
		}
		return InterfaceInfo{}, fmt.Errorf("interface %q não encontrada ou sem IPv4", name)
	}
	return ifaces[0], nil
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

// ipToUint32 e uint32ToIP convertem entre endereços IPv4 e inteiros,
// tratando o endereço como big-endian para que a aritmética de rede seja trivial.
func ipToUint32(ip net.IP) uint32 {
	return binary.BigEndian.Uint32(ip.To4())
}

func uint32ToIP(v uint32) net.IP {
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

// cidrRange calcula o intervalo de hosts para um CIDR.
func cidrRange(cidr string) (ipRange, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return ipRange{}, fmt.Errorf("CIDR inválido %q: %w", cidr, err)
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 {
		return ipRange{}, fmt.Errorf("CIDR %q não é IPv4", cidr)
	}
	if ones < 1 || ones > 30 {
		return ipRange{}, fmt.Errorf("prefixo /%d fora do intervalo permitido (1..30)", ones)
	}
	_ = ip // mantém o IP de referência (a rede é derivada da máscara)

	network := ipNet.IP.Mask(ipNet.Mask)
	networkU32 := ipToUint32(network)
	hosts := uint32(1) << (32 - ones)
	broadcastU32 := networkU32 | (hosts - 1)
	start := networkU32 + 1
	end := broadcastU32 - 1
	if end < start {
		return ipRange{}, fmt.Errorf("CIDR %q não tem hosts utilizáveis", cidr)
	}
	return ipRange{start: start, end: end, count: end - start + 1}, nil
}

// interfaceRange deriva o CIDR da rede da interface.
func interfaceRange(ifc InterfaceInfo) (ipRange, error) {
	return cidrRange(fmt.Sprintf("%s/%d", ifc.Network.String(), ifc.PrefixLen))
}

// forEach itera sobre os hosts do intervalo, chamando fn para cada endereço.
// fn recebe o IP; se retornar false, a iteração é interrompida.
func (r ipRange) forEach(fn func(net.IP) bool) {
	for v := r.start; v <= r.end; v++ {
		if !fn(uint32ToIP(v)) {
			return
		}
	}
}
