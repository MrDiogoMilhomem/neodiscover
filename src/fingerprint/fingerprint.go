// Package fingerprint — classificação básica de dispositivo/OS.
//
// O ARP puro não carrega TTL nem dados do stack, então a classificação é
// heurística: combina o fabricante (OUI) com pistas do hostname (NetBIOS,
// mDNS, DNS) para identificar a categoria provável do dispositivo. É uma
// estimativa best-effort, usada apenas como coluna extra de contexto.
package fingerprint

import "strings"

// Classify devolve uma categoria legível para o host com base no vendor
// (fabricante OUI) e no hostname resolvido. Retorna "Desconhecido" quando não
// há pistas suficientes.
func Classify(vendor, hostname string) string {
	v := strings.ToLower(vendor)
	h := strings.ToLower(hostname)

	// 1) Nome de máquina costuma ser mais específico que o fabricante.
	switch {
	case strings.Contains(h, "iphone"):
		return "iPhone (iOS)"
	case strings.Contains(h, "iphone-"):
		return "iPhone (iOS)"
	case strings.Contains(h, "ipad"):
		return "iPad (iOS)"
	case strings.Contains(h, "macbook"),
		strings.Contains(h, "imac"),
		strings.Contains(h, "mac-pro"),
		strings.Contains(h, "macmini"):
		return "Mac (macOS)"
	case strings.Contains(h, "raspberry"),
		strings.Contains(h, "raspberri"),
		strings.Contains(h, "rpi"):
		return "Raspberry Pi (Linux)"
	case strings.Contains(h, "docker"),
		strings.Contains(h, "container"):
		return "Container Linux"
	case strings.HasPrefix(h, "pc-"),
		strings.HasPrefix(h, "desktop-"),
		strings.HasPrefix(h, "win"),
		strings.HasSuffix(h, "-pc"),
		strings.Contains(h, "windows"):
		return "Windows"
	case strings.HasPrefix(h, "sm-"), // Samsung: SM-G999B, SM-A525F...
		strings.Contains(h, "android"),
		strings.Contains(h, "xiaomi"),
		strings.Contains(h, "redmi"),
		strings.Contains(h, "poco"),
		strings.Contains(h, "galaxy"),
		strings.HasPrefix(h, "gt-"), // Samsung Galaxy Tab: GT-...
		strings.Contains(h, "samsung "):
		return "Android"
	case strings.Contains(h, "linux"),
		strings.Contains(h, "ubuntu"),
		strings.Contains(h, "debian"),
		strings.Contains(h, "fedora"),
		strings.Contains(h, "centos"):
		return "Linux"
	}

	// 2) Fabricante (OUI) como segunda fonte.
	switch {
	case strings.Contains(v, "apple"):
		return "Apple (iOS/macOS)"
	case strings.Contains(v, "samsung"):
		return "Samsung (Android/TV)"
	case strings.Contains(v, "google"),
		strings.Contains(v, "xiaomi"):
		return "Android"
	case strings.Contains(v, "amazon"):
		return "Amazon (Fire/Echo)"
	case strings.Contains(v, "raspberry pi"),
		strings.Contains(v, "raspberry"):
		return "Raspberry Pi (Linux)"
	case strings.Contains(v, "sony"),
		strings.Contains(v, "lg electronics"),
		strings.Contains(v, "philips"): // TVs e monitores
		return "Smart TV / Display"
	case strings.Contains(v, "roku"):
		return "Roku (Streaming)"
	case strings.Contains(v, "tp-link"),
		strings.Contains(v, "netgear"),
		strings.Contains(v, "d-link"),
		strings.Contains(v, "linksys"),
		strings.Contains(v, "ubiquiti"),
		strings.Contains(v, "cisco"),
		strings.Contains(v, "huawei"),
		strings.Contains(v, "zte"):
		return "Router / Switch"
	case strings.Contains(v, "esp"), // Espressif (ESP8266/ESP32)
		strings.Contains(v, "espressif"),
		strings.Contains(v, "nordic"),
		strings.Contains(v, "texas instruments"):
		return "IoT / Microcontrolador"
	case strings.Contains(v, "vmware"),
		strings.Contains(v, "virtualbox"),
		strings.Contains(v, "qemu"),
		strings.Contains(v, "xen"),
		strings.Contains(v, "microsoft"): // Hyper-V virtual MAC
		return "Virtualização"
	}

	if vendor == "" && hostname == "" {
		return "Desconhecido"
	}
	return "Desconhecido"
}

// Title é uma mini-implementação de strings.Title (evita deprecation warnings
// e suporta apenas a capitalização da primeira letra de cada palavra).
func Title(s string) string {
	words := strings.Split(s, " ")
	for i, w := range words {
		if w == "" {
			continue
		}
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}
