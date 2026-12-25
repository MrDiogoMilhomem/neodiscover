# neodiscover

Ferramenta de **descoberta de hosts na rede via ARP**, reescrita em **Go** a partir do
[netdiscover](https://github.com/netdiscover-scanner/netdiscover) (C).

O neodiscover envia requisições ARP para os IPs de uma rede local e ouve as respostas para
mapear os dispositivos ativos, exibindo **IP, MAC, hostname, fabricante (OUI)** e
marcando **a própria máquina** (a que executa o scan) **em vermelho**.

É uma implementação 100% Go — sem `libpcap`, sem `cgo` — usando raw sockets `AF_PACKET`.

---

## Recursos

- **Scan ativo** da rede local (envia ARP requests e coleta respostas).
- **Modo passivo** (`-p`): apenas escuta, sem enviar.
- **Modo fast** (`-f`): escaneia apenas IPs comuns.
- **Resolução de hostnames "de verdade"**, combinando várias fontes:
  - `/etc/hosts`
  - reverse DNS (`net.LookupAddr`)
  - **NetBIOS** (UDP `:137`) para dispositivos Windows
  - hostname local da própria máquina
- **Fabricante (OUI)** a partir do MAC, com base embutida e carregamento automático de
  bases do sistema (`/usr/share/ieee-data/oui.txt`, etc.).
- **Próprio IP detectado** automaticamente (todas as interfaces) e **exibido em vermelho**.
- Seleção inteligente da interface (evita `docker0`, `veth`, `br-`, etc.).
- **Tela dinâmica interativa** no estilo do netdiscover original, atualizada em tempo real.
- **Detecção de hosts desconectados**: o scanner re-pergunta à rede periodicamente e marca
  como **offline** (exibidos apagados) os dispositivos que deixaram de responder. A detecção é
  **baseada no tempo desde a última resposta**: um host só é considerado desconectado quando fica
  sem responder por mais de `-t` segundos (padrão 15). Como o re-scan roda a cada ~1/3 do tempo,
  um host presente sempre tem resposta recente — atrasos pontuais ou um ARP perdido não causam
  falsos positivos.
- Saída **parsable** (`-P`/`-L`/`-N`) para scripts.
- Respeita `NO_COLOR`.

---

## Principais diferenças para o netdiscover original (C)

| Aspecto | netdiscover (C) | neodiscover (Go) |
|---------|----------------|------------------|
| Linguagem | C | Go |
| Segurança de memória | buffer overflow (`string_cutter`), leaks, `malloc` sem checar NULL | gerenciada pelo Go, com bounds checking |
| Concorrência | data races, `exit()` em signal handler | goroutines + mutexes, `signal.NotifyContext` |
| Código morto | `scan_net()` nunca chamado | removido |
| Próprio IP | não detectado | detectado e destacado **em vermelho** |
| Hostname | apenas vendor MAC | `/etc/hosts` + reverse DNS + **NetBIOS** |
| Interface | escolha frágil (podia pegar `docker0`) | heurística que ignora interfaces virtuais |
| Dependências | `libpcap` + `libnet` (C) | somente stdlib do Go |

---

## Requisitos

- Go 1.22+
- Linux (usa `AF_PACKET` / raw sockets)
- Privilégios de `root` (ou capability `CAP_NET_RAW`)

---

## Compilação

### Pré-requisitos

- **Go 1.22+** — verifique com `go version`. Para instalar no Ubuntu/Debian:
  ```bash
  sudo apt update && sudo apt install -y golang-go
  ```
  ou use a versão oficial: <https://go.dev/dl/>
- **Linux** com raw sockets (`AF_PACKET`), disponível por padrão em qualquer kernel.
- Nenhuma dependência externa (sem `libpcap`, sem `libnet`, sem `cgo`).

### Compilar (dentro do diretório do projeto)

```bash
cd /home/diogo/neodiscover

# 1) Usando o Makefile (recomendado)
make build                 # gera ./neodiscover

# 2) Ou diretamente com o Go
go build -o neodiscover ./src
```

O binário `neodiscover` é gerado no diretório atual.

### Compilar com recursos extras

```bash
make build GOFLAGS="-ldflags '-s -w'"   # binário menor (strip symbols)
make build GOFLAGS="-race"              # build com detector de corridas
```

### Verificações antes de instalar

```bash
make test    # roda a suíte de testes unitários
make vet     # análise estática (go vet)
make fmt     # formata o código (go fmt)
```

---

## Instalação

### Opção A — Instalação automática (Makefile)

Instala em `/usr/local/sbin/neodiscover` (requer `root`):

```bash
cd /home/diogo/neodiscover
make install            # se já for root
# ou
sudo make install
```

### Opção B — Instalação manual (recomendada para sistemas de pacotes)

```bash
cd /home/diogo/neodiscover
make build                      # garante o binário atualizado

sudo install -d /usr/local/sbin
sudo install -m 0755 neodiscover /usr/local/sbin/neodiscover

# Verifique a instalação
/usr/local/sbin/neodiscover -h
which neodiscover
```

### Opção C — Instalação no diretório do usuário (sem root)

```bash
cd /home/diogo/neodiscover
make build
install -m 0755 neodiscover ~/.local/bin/
# adicione ~/.local/bin ao PATH, se necessário
export PATH="$HOME/.local/bin:$PATH"
```

### Permissões de execução

O neodiscover exige **root** (ou a capability `CAP_NET_RAW`) para operar:

```bash
# Opção 1 — sempre via sudo
sudo /usr/local/sbin/neodiscover

# Opção 2 — conceder a capability ao binário (evita sudo a cada uso)
sudo setcap cap_net_raw,cap_net_admin=ep /usr/local/sbin/neodiscover
/usr/local/sbin/neodiscover        # roda sem sudo
```

> Nota: após `setcap`, deixe de usar `-R` (a verificação de root é ignorada,
> mas o binário já tem a capability necessária).

### Desinstalação

```bash
cd /home/diogo/neodiscover
make uninstall     # remove /usr/local/sbin/neodiscover (requer root)
# ou
sudo rm -f /usr/local/sbin/neodiscover
```

---

## Empacotamento .deb

O projeto inclui um script que compila e monta um pacote `.deb` completo:

```bash
./build-deb.sh            # gera dist/neodiscover_<versão>_<arch>.deb
# ou
make deb
```

O script lê os metadados do arquivo **`.version`** (raiz do projeto, formato
chave=valor: `NAME`, `VERSION`, `RELEASE`, `MAINTAINER`, `DESCRIPTION`,
`HOMEPAGE`, `LICENSE`, `DEPENDS`, `SECTION`, `PRIORITY`), incorpora a versão ao
binário via `ldflags` e monta o pacote:

```
neodiscover_0.3.0-1_amd64.deb
├── debian-binary      (formato do pacote, "2.0")
├── control.tar.xz     (control com Depends/Description do .version + md5sums)
└── data.tar.xz
    └── usr/
        ├── sbin/neodiscover              (binário estático)
        └── share/doc/neodiscover/        (README.md, copyright, version.txt)
```

Instalar/remover:

```bash
sudo dpkg -i dist/neodiscover_0.3.0-1_amd64.deb
sudo dpkg -r neodiscover
```

### Versão no binário (`-v` / `--version`)

Os valores de `.version` são incorporados ao binário em tempo de build, então
funcionam sem depender de arquivo externo:

```bash
$ neodiscover -v
neodiscover 0.3.0-1
build: 2026-12-25T05:03:16Z (commit 2d1b001)
licença: GPL-3.0-or-later — fork Go do netdiscover
```

Para lançar uma nova versão, basta editar o `.version` e rodar `make deb`.

### Limpar artefatos de build

```bash
make clean   # remove ./neodiscover e o cache de build
```

---

## Referência rápida do Makefile

| Comando | Ação |
|---------|------|
| `make` / `make all` | compila o binário |
| `make build` | compila o binário `./neodiscover` |
| `make test` | roda os testes unitários |
| `make vet` | análise estática (`go vet`) |
| `make fmt` | formata o código |
| `make run` | compila e executa com `sudo` |
| `make install` | instala em `/usr/local/sbin` |
| `make uninstall` | remove o binário instalado |
| `make deb` | compila e monta o pacote `.deb` (usa `.version` + `build-deb.sh`) |
| `make clean` | remove binário e artefatos |
| `make help` | lista os alvos disponíveis |

---

## Uso

```bash
sudo ./neodiscover [opções]
```

### Opções

| Opção | Descrição |
|-------|-----------|
| `-i interface` | Interface de rede (padrão: primeira Ethernet/WiFi não-virtual com IPv4) |
| `-r CIDR` | Rede/CIDR para escanear (padrão: rede da interface local) |
| `-p` | Modo passivo: apenas escuta ARP, não envia |
| `-f` | Modo fast: escaneia apenas IPs comuns (1, 2, 100, 200, 254) |
| `-c count` | Repetições do envio de cada ARP (padrão: 1) |
| `-s ms` | Espera entre pacotes em ms (padrão: 1) |
| `-S` | Suprime a espera entre requisições |
| `-P` | Saída parsable (para scripts) |
| `-L` | Como `-P`, mas continua ouvindo após o scan ativo |
| `-N` | Não imprime cabeçalho (apenas com `-P`/`-L`) |
| `-R` | Pula a verificação de privilégios de root |
| `-t segundos` | Tempo de tolerância antes de marcar um host como offline (padrão: 15; `0` desativa) |
| `-v`, `--version` | Mostra a versão (lida do `.version` em tempo de build) |
| `-h` | Mostra ajuda |

### Exemplos

```bash
# Escaneia a rede da interface padrão
sudo ./neodiscover

# Usa a interface wlan0
sudo ./neodiscover -i wlan0

# Escaneia uma rede específica
sudo ./neodiscover -r 192.168.1.0/24

# Modo passivo (apenas ouve)
sudo ./neodiscover -p

# Saída parsable contínua (útil para scripts)
sudo ./neodiscover -P -L

# Saída parsable sem cabeçalho
sudo ./neodiscover -P -N
```

### Saída interativa (tela dinâmica)

No modo padrão, o neodiscover mantém uma **tela que se atualiza em tempo real**,
no mesmo design do netdiscover original. Como no original, ele captura tanto
respostas quanto **requisições ARP** (o que ajuda a encontrar mais dispositivos)
e **continua capturando mesmo após o scan ativo terminar** (fase "Finished!"),
atualizando `Count` e `Len` em tempo real até você sair com Ctrl+C.

```
 Currently scanning: Finished!   |   Screen View: Unique Hosts

 20 Captured ARP Req/Rep packets, from 6 hosts.   Total size: 1200
 _____________________________________________________________________________
   IP            At MAC Address     Count     Len  MAC Vendor / Hostname
 -----------------------------------------------------------------------------
 192.168.1.12    08:00:27:72:04:70      1      60  LiveHack
 192.168.1.1     7c:16:89:33:24:e7     13     780  Sagemcom Broadband SAS
 192.168.1.2     1c:5a:6b:8a:99:2a      3     180  Philips Electronics Nederland BV
```

> A linha do **próprio IP** (a máquina onde o neodiscover está rodando) é exibida
> **inteira em vermelho**. Dispositivos que **deixaram de responder** são exibidos
> **apagados** (dim) e com `(offline)` no nome. A detecção é tolerante a falhas: um host só é
> marcado offline quando fica sem responder por mais de `-t` segundos (padrão 15) — um ARP
> perdido ou um atraso pontual não marcam um dispositivo presente como desconectado (ajuste
> o tempo com `-t segundos`).

---

## Bugs corrigidos em relação ao original (C)

1. **Heap buffer overflow** em `string_cutter` (escrevia além de `line[300]` em telas largas) → removido.
2. **OOB read** em pacotes ARP malformados (sem validar `pkthdr->len`) → validação de tamanho do frame.
3. **Memory leaks** em pacotes ARP duplicados → impossível em Go com GC.
4. **`malloc` sem checar NULL** → inexistente em Go.
5. **Código morto** (`scan_net`) → removido.
6. **Data race** em `current_network` e `exit()` em signal handler → goroutines + `signal.NotifyContext`.
7. **Sem detecção do próprio IP** → detectado via todas as interfaces e destacado em vermelho.
8. **Sem hostname real** → agora resolve via `/etc/hosts`, reverse DNS e NetBIOS.
9. **Endianness quebrado** no envio de ARP (a versão Go anterior invertia campos de 16 bits e rejeitava todos os ARP reais) → corrigido e coberto por testes.

---

## Testes

```bash
make test
```

Cobrem endianness do ARP, parsing de respostas, cálculo de range CIDR (incluindo exclusão
de rede/broadcast), detecção de interfaces virtuais, IPs privados, parser NetBIOS e loader OUI.

---

## Licença

GPL-3.0