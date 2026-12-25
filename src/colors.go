package main

import (
	"os"
	"sync"
)

// Cores ANSI para o terminal.
const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
)

var (
	colorOnce sync.Once
	useColor  bool
)

// initColors decide se cores devem ser usadas: desligadas se NO_COLOR estiver
// definido ou se a saída não for um terminal.
func initColors() {
	useColor = os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func colorEnabled() bool {
	colorOnce.Do(initColors)
	return useColor
}

func paint(code, s string) string {
	if !colorEnabled() {
		return s
	}
	return code + s + colorReset
}

// red colore em vermelho (usado na linha do próprio IP).
func red(s string) string { return paint(colorRed, s) }

// bold colore em negrito.
func bold(s string) string { return paint(colorBold, s) }

// dim colore em tom apagado.
func dim(s string) string { return paint(colorDim, s) }

// green colore em verde.
func green(s string) string { return paint(colorGreen, s) }

// yellow colore em amarelo.
func yellow(s string) string { return paint(colorYellow, s) }
