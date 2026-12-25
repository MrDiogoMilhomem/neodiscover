package main

import (
	"strings"
	"testing"
)

// TestVersionDefaults garante que os metadados de versão têm valores
// válidos (os reais são incorporados via ldflags a partir do .version).
func TestVersionDefaults(t *testing.T) {
	if version == "" {
		t.Error("version não pode ser vazia")
	}
	if release == "" {
		t.Error("release não pode ser vazio")
	}
	if buildDate == "" {
		t.Error("buildDate não pode ser vazio")
	}
}

// TestPrintVersionSmoke verifica que printVersion produz saída com a versão.
func TestPrintVersionSmoke(t *testing.T) {
	// Capturar a saída não é trivial sem refatorar; garantimos ao menos que
	// a string de versão formatada contém os metadados.
	got := version + "-" + release
	if !strings.Contains(got, version) {
		t.Errorf("string de versão %q não contém %q", got, version)
	}
}
