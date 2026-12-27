package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"neodiscover/src/host"
)

func sampleHosts() []host.Host {
	return []host.Host{
		{
			IP: "192.168.1.12", MAC: "08:00:27:72:04:70", Hostname: "LiveHack",
			Vendor: "Sagemcom Broadband SAS", Count: 1, TotalLen: 60,
			IsSelf: true, Online: true, Iface: "eth0",
		},
		{
			IP: "192.168.1.1", MAC: "7c:16:89:33:24:e7", Vendor: "Sagemcom Broadband SAS",
			Count: 13, TotalLen: 780, Online: true, Iface: "eth0",
			Fingerprint: "Router / Switch",
		},
	}
}

func TestBuildHostLinePadding(t *testing.T) {
	h := &host.Host{IP: "192.168.1.12", MAC: "08:00:27:72:04:70", Count: 1, TotalLen: 60, Hostname: "LiveHack", Vendor: "Unknown vendor"}
	line := BuildHostLine(h)
	if len(line) != screenWidth {
		t.Errorf("linha tem %d caracteres, esperado %d (preenchimento): %q", len(line), screenWidth, line)
	}
	if strings.Contains(line, "LiveHackvendor") || strings.Contains(line, "vendor") {
		t.Errorf("linha contém resíduo 'vendor': %q", line)
	}
	if !strings.Contains(line, "LiveHack") {
		t.Errorf("hostname não presente: %q", line)
	}
}

func TestRenderScreenLayout(t *testing.T) {
	ForceColor(true)
	defer ForceColor(false)

	var buf bytes.Buffer
	Renderer{}.Render(&buf, "Finished!", "eth0 (192.168.1.0/24)", sampleHosts())
	out := buf.String()

	for _, want := range []string{
		"Currently scanning: Finished!",
		"Screen View: Unique Hosts",
		"Captured ARP Req/Rep packets, from 2 hosts.",
		"Total size: 840",
		"IP            At MAC Address     Count     Len  MAC Vendor / Hostname",
		"7c:16:89:33:24:e7",
		"08:00:27:72:04:70",
		"Sagemcom Broadband SAS",
		"[Router / Switch]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tela não contém %q\n--- tela ---\n%s", want, out)
		}
	}

	// O próprio IP deve estar com escape de cor vermelha.
	if !strings.Contains(out, colorRed) || !strings.Contains(out, "192.168.1.12") {
		t.Errorf("linha do próprio IP deveria estar em vermelho (\\033[31m)\n--- tela ---\n%s", out)
	}
}

func TestExportJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := ExportJSON(&buf, sampleHosts()); err != nil {
		t.Fatal(err)
	}
	var got []exportRecord
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("JSON inválido: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("registros = %d, esperado 2", len(got))
	}
	if got[0].IP != "192.168.1.12" || !got[0].IsSelf {
		t.Errorf("registro[0] incorreto: %+v", got[0])
	}
}

func TestExportCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := ExportCSV(&buf, sampleHosts()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "ip,mac,hostname") {
		t.Errorf("cabeçalho CSV inesperado: %q", out[:20])
	}
	if !strings.Contains(out, "192.168.1.12") {
		t.Errorf("CSV não contém o host: %q", out)
	}
}

func TestExportYAML(t *testing.T) {
	var buf bytes.Buffer
	if err := ExportYAML(&buf, sampleHosts()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "hosts:") || !strings.Contains(out, "192.168.1.12") {
		t.Errorf("YAML inesperado: %q", out)
	}
}

func TestExportUnknown(t *testing.T) {
	if err := Export(bytes.NewBuffer(nil), "xml", nil); err == nil {
		t.Fatal("formato desconhecido deveria dar erro")
	}
}

func TestFilters(t *testing.T) {
	hosts := sampleHosts()

	// Filtro por vendor (case-insensitive).
	f, err := ParseFilter("vendor=sagemcom")
	if err != nil {
		t.Fatal(err)
	}
	if !f.Match(&hosts[0]) || !f.Match(&hosts[1]) {
		t.Error("filtro vendor=sagemcom deveria casar os dois hosts")
	}

	// Filtro por self.
	fs, _ := ParseFilter("self=true")
	if !fs.Match(&hosts[0]) || fs.Match(&hosts[1]) {
		t.Error("filtro self=true incorreto")
	}

	// Filtro por online.
	fo, _ := ParseFilter("online=false")
	down := hosts[0]
	down.Online = false
	if !fo.Match(&down) || fo.Match(&hosts[0]) {
		t.Error("filtro online=false incorreto")
	}

	// Aplicação combinada.
	filters, err := ParseFilterSpecs([]string{"vendor=sagemcom", "online=true"})
	if err != nil {
		t.Fatal(err)
	}
	got := ApplyFilters(hosts, filters)
	if len(got) != 2 {
		t.Errorf("ApplyFilters = %d hosts, esperado 2", len(got))
	}
}

func TestParseFilterInvalid(t *testing.T) {
	if _, err := ParseFilter("sem-igual"); err == nil {
		t.Fatal("filtro sem '=' deveria dar erro")
	}
	if _, err := ParseFilter("campo-x=1"); err == nil {
		t.Fatal("campo desconhecido deveria dar erro")
	}
}
