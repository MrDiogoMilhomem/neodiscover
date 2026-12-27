package fingerprint

import "testing"

func TestClassifyDevice(t *testing.T) {
	cases := []struct {
		vendor   string
		hostname string
		want     string
	}{
		{"Apple, Inc.", "iPhone-do-Diogo", "iPhone (iOS)"},
		{"Apple, Inc.", "MacBook-Pro", "Mac (macOS)"},
		{"Apple, Inc.", "gateway", "Apple (iOS/macOS)"},
		{"Samsung Electronics", "SM-G998B", "Android"},
		{"Unknown", "POCO-X5-5G", "Android"},
		{"Xiaomi", "mi-router", "Android"},
		{"Raspberry Pi Trading", "raspberrypi", "Raspberry Pi (Linux)"},
		{"TP-Link Technologies", "router", "Router / Switch"},
		{"Espressif Inc.", "esp32-kitchen", "IoT / Microcontrolador"},
		{"VMware, Inc.", "vm-host", "Virtualização"},
		{"", "", "Desconhecido"},
	}
	for _, tc := range cases {
		if got := Classify(tc.vendor, tc.hostname); got != tc.want {
			t.Errorf("Classify(%q, %q) = %q, esperado %q", tc.vendor, tc.hostname, got, tc.want)
		}
	}
}
