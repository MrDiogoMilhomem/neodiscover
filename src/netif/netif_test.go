package netif

import (
	"net"
	"testing"
)

func TestCIDRRange24(t *testing.T) {
	start, end, count, err := CIDRRange("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if count != 254 {
		t.Fatalf("count = %d, esperado 254", count)
	}
	if Uint32ToIP(start).String() != "192.168.1.1" {
		t.Errorf("primeiro host = %s, esperado 192.168.1.1", Uint32ToIP(start))
	}
	if Uint32ToIP(end).String() != "192.168.1.254" {
		t.Errorf("último host = %s, esperado 192.168.1.254", Uint32ToIP(end))
	}
}

func TestCIDRRange30(t *testing.T) {
	start, end, count, err := CIDRRange("10.0.0.4/30")
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("count = %d, esperado 2", count)
	}
	if Uint32ToIP(start).String() != "10.0.0.5" || Uint32ToIP(end).String() != "10.0.0.6" {
		t.Errorf("hosts errados: %s..%s", Uint32ToIP(start), Uint32ToIP(end))
	}
}

func TestCIDRRangeInvalid(t *testing.T) {
	if _, _, _, err := CIDRRange("not-a-cidr"); err == nil {
		t.Fatal("esperava erro para CIDR inválido")
	}
	if _, _, _, err := CIDRRange("192.168.1.1/32"); err == nil {
		t.Fatal("esperava erro para /32 (sem hosts)")
	}
	if _, _, _, err := CIDRRange("192.168.1.1/0"); err == nil {
		t.Fatal("esperava erro para /0")
	}
}

func TestIsVirtualInterface(t *testing.T) {
	if !IsVirtualInterface("docker0") {
		t.Error("docker0 deveria ser virtual")
	}
	if !IsVirtualInterface("br-abc123") {
		t.Error("br- deveria ser virtual")
	}
	if !IsVirtualInterface("veth0") {
		t.Error("veth0 deveria ser virtual")
	}
	if IsVirtualInterface("eth0") {
		t.Error("eth0 não deveria ser virtual")
	}
	if IsVirtualInterface("wlan0") {
		t.Error("wlan0 não deveria ser virtual")
	}
}

func TestIsPrivateIP(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":     true,
		"172.16.0.1":   true,
		"172.31.255.1": true,
		"192.168.0.1":  true,
		"8.8.8.8":      false,
		"169.254.1.1":  false,
		"172.15.0.1":   false,
		"172.32.0.1":   false,
	}
	for ipStr, want := range cases {
		if got := IsPrivateIP(net.ParseIP(ipStr)); got != want {
			t.Errorf("IsPrivateIP(%s) = %v, esperado %v", ipStr, got, want)
		}
	}
}

func TestForEachRange(t *testing.T) {
	start, end, _, err := CIDRRange("192.168.50.0/30")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	ForEachRange(start, end, func(ip net.IP) bool {
		got = append(got, ip.String())
		return true
	})
	if len(got) != 2 || got[0] != "192.168.50.1" || got[1] != "192.168.50.2" {
		t.Errorf("iteração incorreta: %v", got)
	}
}

// TestPickInterfacesAll inválido sem interfaces reais não é determinístico;
// garante que PickInterfaces("") retorna ao menos uma interface ou erro coerente.
func TestPickInterfacesDefault(t *testing.T) {
	ifaces, err := PickInterfaces("")
	if err == nil && len(ifaces) == 0 {
		t.Fatal("PickInterfaces vazio retornou lista vazia sem erro")
	}
	if err != nil {
		// Sem rede ativa o erro é aceitável em CI.
		t.Logf("sem interfaces: %v", err)
	}
}
