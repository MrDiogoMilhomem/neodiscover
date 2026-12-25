// Package main — camada ARP (Linux, AF_PACKET).
//
// Responsável por montar, enviar e interpretar pacotes Ethernet/ARP.
// Implementação 100% em Go (sem libpcap/cgo), usando raw sockets AF_PACKET,
// o que exige privilégios de root ou a capability CAP_NET_RAW.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Constantes Ethernet/ARP.
const (
	// ETH_P_ARP é o ethertype ARP em ordem de rede (bytes 08 06).
	ETH_P_ARP = 0x0806
	ETH_P_ALL = 0x0003
	ETH_ALEN  = 6
	ETH_HLEN  = 14
	ARP_HLEN  = 28

	ARPOP_REQUEST = 1
	ARPOP_REPLY   = 2
)

// htons converte uint16 do host para ordem de rede. Utilizado apenas no
// protocolo informado aos sockets AF_PACKET (o kernel o lê como __be16).
func htons(i uint16) uint16 { return i<<8 | i>>8 }

// buildARPRequest monta um frame Ethernet + ARP request (42 bytes).
//
// spa = nosso IP de origem, tpa = IP alvo, sha = nosso MAC,
// tha = endereço de destino desconhecido (zeros), já que estamos perguntando.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	packet := make([]byte, ETH_HLEN+ARP_HLEN)

	// --- Ethernet ---
	// destino: broadcast
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	copy(packet[6:12], srcMAC)                           // origem: nosso MAC
	binary.BigEndian.PutUint16(packet[12:14], ETH_P_ARP) // ethertype ARP

	// --- ARP ---
	o := ETH_HLEN
	binary.BigEndian.PutUint16(packet[o+0:o+2], 1)             // htype: Ethernet
	binary.BigEndian.PutUint16(packet[o+2:o+4], 0x0800)        // ptype: IPv4
	packet[o+4] = ETH_ALEN                                     // hlen: 6
	packet[o+5] = 4                                            // plen: 4
	binary.BigEndian.PutUint16(packet[o+6:o+8], ARPOP_REQUEST) // oper: request
	copy(packet[o+8:o+14], srcMAC)                             // sha
	copy(packet[o+14:o+18], srcIP.To4())                       // spa
	// tha = zeros (desconhecido)
	copy(packet[o+18:o+24], []byte{0, 0, 0, 0, 0, 0})
	copy(packet[o+24:o+28], dstIP.To4()) // tpa

	return packet
}

// ARPReply representa uma resposta ARP recebida. Os dados são cópias
// independentes do buffer de leitura (importante, pois o buffer é reutilizado).
type ARPReply struct {
	SenderIP   net.IP
	SenderMAC  net.HardwareAddr
	TargetIP   net.IP
	TargetMAC  net.HardwareAddr
	Length     int // tamanho do frame em bytes
	ReceivedAt time.Time
}

// parseARP interpreta um frame bruto e extrai os campos ARP de qualquer
// pacote relevante (request ou reply). Assim como o netdiscover original,
// capturamos tanto respostas quanto requisições — um dispositivo que apenas
// envia ARP requests (ex.: fazendo broadcast) também é um host na rede.
// Retorna erro se o frame não for ARP válido ou tiver remetente inválido.
func parseARP(buf []byte, n int) (*ARPReply, error) {
	if n < ETH_HLEN+ARP_HLEN {
		return nil, fmt.Errorf("pacote curto demais (%d bytes)", n)
	}
	if binary.BigEndian.Uint16(buf[12:14]) != ETH_P_ARP {
		return nil, fmt.Errorf("não é ARP")
	}
	o := ETH_HLEN
	oper := binary.BigEndian.Uint16(buf[o+6 : o+8])
	if oper != ARPOP_REQUEST && oper != ARPOP_REPLY {
		return nil, fmt.Errorf("não é ARP request/reply (oper=%d)", oper)
	}

	// Copia os bytes para não referenciar o buffer reutilizável do recv.
	senderMAC := make(net.HardwareAddr, 6)
	copy(senderMAC, buf[o+8:o+14])
	senderIP := make(net.IP, 4)
	copy(senderIP, buf[o+14:o+18])
	targetMAC := make(net.HardwareAddr, 6)
	copy(targetMAC, buf[o+18:o+24])
	targetIP := make(net.IP, 4)
	copy(targetIP, buf[o+24:o+28])

	// Descarta remetentes inválidos (ARP probes com 0.0.0.0 ou MAC zerado).
	if isZeroMAC(senderMAC) || senderIP.Equal(net.IPv4zero) {
		return nil, fmt.Errorf("remetente inválido")
	}

	return &ARPReply{
		SenderIP:   senderIP,
		SenderMAC:  senderMAC,
		TargetIP:   targetIP,
		TargetMAC:  targetMAC,
		Length:     n,
		ReceivedAt: time.Now(),
	}, nil
}

func isZeroMAC(m net.HardwareAddr) bool {
	for _, b := range m {
		if b != 0 {
			return false
		}
	}
	return true
}

// openRawSocket abre um socket AF_PACKET ligado à interface para envio e
// recepção de frames ARP. Configura um timeout de leitura para permitir que
// o loop de recepção verifique o contexto periodicamente.
func openRawSocket(ifaceIndex int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ETH_P_ARP)))
	if err != nil {
		return -1, fmt.Errorf("socket AF_PACKET: %w", err)
	}

	ll := syscall.SockaddrLinklayer{
		Protocol: htons(ETH_P_ARP),
		Ifindex:  ifaceIndex,
	}
	if err := syscall.Bind(fd, &ll); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("bind socket na interface: %w", err)
	}

	// Timeout de leitura: o loop usa este timeout para checar o contexto.
	tv := syscall.NsecToTimeval(int64(500 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("setsockopt SO_RCVTIMEO: %w", err)
	}

	return fd, nil
}

// sendARP envia um ARP request para o IP de destino.
func sendARP(fd, ifaceIndex int, srcMAC net.HardwareAddr, srcIP, dstIP net.IP) error {
	packet := buildARPRequest(srcMAC, srcIP, dstIP)

	dst := syscall.SockaddrLinklayer{
		Protocol: htons(ETH_P_ARP),
		Ifindex:  ifaceIndex,
	}
	for i := 0; i < 6; i++ {
		dst.Addr[i] = 0xFF
	}

	if err := syscall.Sendto(fd, packet, 0, &dst); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}
	return nil
}

// listenARP lê frames ARP replies do socket e os envia ao canal até o
// contexto ser cancelado.
func listenARP(ctx context.Context, fd int, replies chan<- *ARPReply) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			// Timeout ou interrupção: apenas volta a checar o contexto.
			continue
		}

		reply, err := parseARP(buf, n)
		if err != nil {
			continue // não é um ARP válido; ignora.
		}

		select {
		case replies <- reply:
		case <-ctx.Done():
			return
		}
	}
}
