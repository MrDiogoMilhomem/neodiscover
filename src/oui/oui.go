// Package oui — lookup do fabricante (vendor) a partir do prefixo OUI do MAC.
package oui

import (
	"bufio"
	"os"
	"strings"
	"sync"
)

// Lookup retorna o fabricante (vendor) a partir do prefixo OUI do MAC.
// Tenta carregar uma base OUI do sistema (mais completa) e faz fallback
// para a tabela embutida.
func Lookup(mac string) string {
	if mac == "" {
		return "Unknown"
	}
	parts := strings.Split(mac, ":")
	if len(parts) < 3 {
		return "Unknown"
	}
	pfx := strings.ToUpper(parts[0] + parts[1] + parts[2])

	vendor, ok := ouiLookup(pfx)
	if !ok {
		return "Unknown"
	}
	return vendor
}

var (
	ouiOnce  sync.Once
	ouiTable map[string]string
)

// ouiLookup consulta a base de OUIs, carregando-a na primeira chamada.
func ouiLookup(oui string) (string, bool) {
	ouiOnce.Do(loadOUI)
	v, ok := ouiTable[oui]
	return v, ok
}

// loadOUI carrega a tabela de OUIs: primeiro tenta bases do sistema, depois
// usa a tabela embutida como fallback.
func loadOUI() {
	ouiTable = make(map[string]string, len(builtinOUI))

	// Tenta bases externas comuns (mais completas).
	for _, path := range []string{
		"/usr/share/ieee-data/oui.txt",
		"/usr/share/hwdata/oui.txt",
		"/var/lib/misc/oui.txt",
	} {
		if loadOUIFile(path) {
			return
		}
	}

	// Fallback para a tabela embutida.
	for k, v := range builtinOUI {
		ouiTable[k] = v
	}
}

// loadOUIFile carrega um arquivo OUI no formato do IEEE
// ("XXXXXX   (base 16)\t\tVendor") para a tabela global.
// Retorna true em caso de sucesso (base com mínimo razoável).
func loadOUIFile(path string) bool {
	n := fillFromOUIFile(ouiTable, path)
	return n > 100 // só aceita se a base tiver um mínimo razoável
}

// fillFromOUIFile lê um arquivo OUI do IEEE e preenche o mapa de
// prefixo -> fabricante, retornando quantas entradas foram lidas.
func fillFromOUIFile(m map[string]string, path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()

	loaded := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "(base 16)") {
			continue
		}
		// "XXXXXX (base 16)\t\tVendor"
		if len(line) < 7 {
			continue
		}
		pfx := strings.ToUpper(line[:6])
		vendor := strings.TrimSpace(strings.SplitN(line[6:], ")", 2)[1])
		vendor = strings.TrimSpace(vendor)
		if pfx == "" || vendor == "" {
			continue
		}
		m[pfx] = vendor
		loaded++
	}
	return loaded
}

// builtinOUI é uma tabela de OUIs comuns (prefixo MAC -> fabricante),
// usada como fallback quando nenhuma base do sistema está disponível.
var builtinOUI = map[string]string{
	"00000C": "Cisco",
	"000C29": "VMware",
	"000C30": "VMware",
	"001422": "Dell",
	"001B21": "Intel",
	"001C42": "3Com",
	"001E33": "Apple",
	"001FB8": "Apple",
	"0023DF": "Apple",
	"002500": "Apple",
	"0026B0": "Apple",
	"005056": "VMware",
	"006008": "3Com",
	"006097": "3Com",
	"0080C7": "3Com",
	"00A0C9": "Intel",
	"00D059": "Cisco",
	"00E018": "Cisco",
	"080027": "VirtualBox",
	"080046": "Xerox",
	"080069": "Xerox",
	"08007A": "Xerox",
	"3CCF8A": "Apple",
	"40CB00": "Apple",
	"58946B": "Apple",
	"685B35": "Apple",
	"705681": "Apple",
	"ACDE48": "Apple",
	"B8E856": "Apple",
	"CC20E8": "Apple",
	"D83062": "Apple",
	"DC2B61": "Apple",
	"E0ACCB": "Apple",
	"F01898": "Apple",
	"F4B529": "Apple",
	"18AF61": "Amazon",
	"402CF4": "Amazon",
	"54F2A1": "Amazon",
	"6837E9": "Amazon",
	"84A6C8": "Amazon",
	"909652": "Amazon",
	"B8E937": "Amazon",
	"D0D0FD": "Amazon",
	"F0D4F2": "Amazon",
	"B8CA3C": "Google",
	"D850D6": "Google",
	"E073CB": "Google",
	"F4F5D8": "Google",
	"001A11": "Google",
	"001F6D": "Google",
	"00260D": "Google",
	"003E57": "Google",
	"B827EB": "Raspberry Pi",
	"001D8B": "Nvidia",
	"000347": "Samsung",
	"00036B": "Cisco",
	"000E8F": "Samsung",
	"00FF70": "HP",
	"9CFC01": "Synology",
	"00C0B7": "RaLink",
	"001CBF": "TP-Link",
	"58A25F": "Espressif",
	"30AEF6": "Espressif",
	"24DA9B": "Roku",
	"00105A": "Panasonic",
	"001583": "Cisco",
	"0018DE": "Netgear",
	"0019E0": "Netgear",
	"001F33": "Netgear",
	"00C0F8": "Netgear",
	"00248C": "Netgear",
	"0022B0": "TP-Link",
	"50C7BF": "TP-Link",
	"4C5E0C": "TP-Link",
	"1482B0": "Belkin",
	"3C52A1": "Belkin",
	"000E3F": "Intel",
	"0002E3": "Intel",
	"3C5AEF": "Samsung",
	"00180C": "Samsung",
	"4CE9E4": "Samsung",
}
