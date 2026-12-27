# Makefile — neodiscover
# Descoberta de hosts na rede via ARP (escrito em Go).

BINARY  := neodiscover
PKG     := ./src
PKGS    := ./...
GOTOOL  ?= go
SCRIPT  := ./build-deb.sh

# Metadados de versão lidos do .version (chave=valor) e incorporados ao binário.
NAME       := $(shell sed -n -E 's/^[[:space:]]*NAME=(.*)$$/\1/p' .version | head -n1)
VERSION    := $(shell sed -n -E 's/^[[:space:]]*VERSION=(.*)$$/\1/p' .version | head -n1)
RELEASE    := $(shell sed -n -E 's/^[[:space:]]*RELEASE=(.*)$$/\1/p' .version | head -n1)
BUILD_DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
GIT_COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

GOFLAGS ?= -trimpath
LDFLAGS := -s -w \
	-X main.version=$(VERSION) \
	-X main.release=$(RELEASE) \
	-X main.buildDate=$(BUILD_DATE) \
	-X main.commit=$(GIT_COMMIT)

.PHONY: all build test vet fmt run install uninstall clean deb help

## all: compila o binário (padrão)
all: build

## build: compila o binário neodiscover (com versão do .version incorporada)
build:
	$(GOTOOL) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

## test: roda os testes unitários
test:
	$(GOTOOL) test $(PKGS)

## vet: análise estática
vet:
	$(GOTOOL) vet $(PKGS)

## fmt: formata o código fonte
fmt:
	$(GOTOOL) fmt ./src/... ./

## run: executa o binário (requer privilégios de rede)
run: build
	sudo ./$(BINARY)

## install: instala em /usr/local/sbin (requer root)
install: build
	install -m 0755 $(BINARY) /usr/local/sbin/$(BINARY)

## uninstall: remove o binário instalado
uninstall:
	rm -f /usr/local/sbin/$(BINARY)

## deb: compila e empacota o .deb completo (usa .version e build-deb.sh)
deb:
	$(SCRIPT)

## clean: remove binário e artefatos de teste
clean:
	rm -f $(BINARY)
	rm -rf build/ dist/
	$(GOTOOL) clean $(PKG)

## help: mostra os alvos disponíveis
help:
	@echo "Alvos disponíveis (versão $(VERSION)-$(RELEASE) de .version):"
	@grep -hE '^##' $(MAKEFILE_LIST) | sed 's/## //'