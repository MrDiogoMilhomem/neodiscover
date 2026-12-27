# neodiscover

Ferramenta de **descoberta de hosts na rede via ARP**, reescrita em [Go](https://go.dev/) a partir do [netdiscover](https://github.com/netdiscover-scanner/netdiscover) (C).

O neodiscover envia requisições ARP para os IPs de uma rede local e ouve as respostas para mapear os dispositivos ativos, exibindo **IP, MAC, hostname, fabricante (OUI)** — e marcar a **própria máquina em vermelho**.

Implementação **100% Go**: sem `libpcap`, sem `cgo` — usa raw sockets `AF_PACKET`. O binário é **estático e sem dependências externas**.

## Recursos

- **Scan ativo** da rede local (envia ARP requests e coleta respostas).
- **Múltiplas interfaces**: `-i all` escaneia todas as interfaces não-virtuais ao mesmo tempo (ou liste as desejadas, ex.: `-i eth0,wlan0`).
- **VLAN 802.1Q**: `-Q <vlan>` envia e interpreta frames ARP com tag VLAN (útil em redes segmentadas).
- **Modo passivo** (`-p`): apenas escuta, não envia.
- **Modo fast** (`-f`): escaneia apenas IPs comuns.
- **Resolução de hostname real**, combinando 4 fontes:
  1. `/etc/hosts` (local);
  2. Reverse DNS (`net.LookupAddr`);
  3. **NetBIOS** (UDP `:137`) — dispositivos Windows;
  4. **mDNS/Bonjour** (UDP `:5353`) — Apple (iPhone/Mac) e dispositivos modernos.
- **Fabricante (OUI)** a partir do MAC, com base embutida e carregamento de bases do sistema (`/usr/share/ieee-data/oui.txt`, etc.).
- **Fingerprint de dispositivo**: classificação heurística (iPhone/iOS, Android, Windows, Linux, Router, IoT etc.), combinando OUI + hostname.
- **Próprio IP detectado automaticamente** em todas as interfaces, destacado em vermelho.
- **Seleção inteligente de interface** (ignora `docker0`, `veth`, `br-*` etc.).
- **Tela dinâmica interativa** no estilo do netdiscover original, atualizada em tempo real.
- **Detecção de hosts desconectados** tolerante a falhas (baseada no tempo sem resposta — ver [Saída interativa](#saída-interativa-tela-dinâmica)).
- **Saída parsable** (`-P`/`-L`/`-N`) para scripts.
- **Exportação JSON/CSV/YAML** (`-o json|csv|yaml`) para integração com scripts e inventários.
- **Filtros de saída** (`-F campo=valor`, repetível — ex.: `-F vendor=Apple`).
- Respeita `NO_COLOR`.

## Requisitos

- **Go 1.22+** (apenas para compilar; o binário é estático).
- **Linux** (usa `AF_PACKET` / raw sockets).
- **Root** ou capability `CAP_NET_RAW` para operar (ver [Permissões](#permissões)).

## Instalação

### Pacote `.deb`

Gere e instale o pacote (a versão/arquitetura aparecem no nome do arquivo):

```bash
make deb                          # cria dist/neodiscover_<versão>_<arch>.deb
sudo dpkg -i dist/neodiscover_*.deb
```

Para remover:

```bash
sudo dpkg -r neodiscover
```

### Compilando do código

```bash
make build        # gera ./neodiscover na raiz do projeto
# ou, sem Makefile:
go build -ldflags "-s -w" -o neodiscover ./src
```

### Instalando o binário

```bash
sudo make install                 # instala em /usr/local/sbin/neodiscover
make uninstall                    # remove
```

Para **desinstalação** manual: `sudo rm -f /usr/local/sbin/neodiscover`.

### Permissões

O neodiscover precisa de privilégios de rede para abrir o raw socket:

```bash
# Opção 1 — sempre via sudo
sudo neodiscover

# Opção 2 — conceder a capability (evita sudo a cada uso)
sudo setcap cap_net_raw,cap_net_admin=ep /usr/local/sbin/neodiscover
neodiscover
```

## Uso

```bash
sudo neodiscover [opções]
```

### Opções

| Opção | Descrição |
|-------|-----------|
| `-i <iface>` | Interface(s): nome, `all` ou lista separada por vírgula (padrão: primeira Ethernet/WiFi não-virtual com IPv4). |
| `-r <CIDR>` | Rede para escanear (padrão: rede da interface escolhida). |
| `-p` | Modo passivo: apenas ouve ARP, não envia. |
| `-f` | Modo fast: escaneia apenas IPs comuns (1, 2, 100, 200, 254). |
| `-c <n>` | Número de repetições do envio de cada ARP request (padrão: 1). |
| `-s <ms>` | Tempo de espera entre pacotes ARP (padrão: 1 ms). |
| `-S` | Suprime o tempo de espera entre requisições. |
| `-Q <vlan>` | VLAN ID (802.1Q) para o scan (padrão: 0 = sem tag). |
| `-o <fmt>` | Exporta em `json`, `csv` ou `yaml` (desativa tela/parsable). |
| `-F <campo=valor>` | Filtra a saída (repetível). Campos: `ip`, `mac`, `hostname`, `vendor`, `fingerprint`, `online`, `self`, `iface`, `vlan`. |
| `-P` | Saída parsable (formato tabular para scripts). |
| `-L` | Como `-P`, mas continua ouvindo após o scan ativo. |
| `-N` | Não imprime cabeçalho no modo parsable (com `-P`/`-L`). |
| `-R` | Assume privilégios de root sem verificar. |
| `-t <seg>` | Tempo sem resposta para marcar host como offline (padrão: 15; `0` desativa). |
| `-v`, `--version` | Mostra a versão e sai. |
| `-h` | Mostra a ajuda. |

### Exemplos

```bash
sudo neodiscover                    # escaneia a rede da interface padrão (tela dinâmica)
sudo neodiscover -i wlan0           # usa uma interface específica
sudo neodiscover -i all             # escaneia todas as interfaces não-virtuais
sudo neodiscover -i eth0,wlan0      # interfaces específicas em paralelo
sudo neodiscover -r 192.168.1.0/24  # escaneia um range específico
sudo neodiscover -p                 # modo passivo (apenas ouve)
sudo neodiscover -Q 45              # escaneia a VLAN 45 (802.1Q)
sudo neodiscover -o json            # exporta os hosts em JSON
sudo neodiscover -o csv             # exporta em CSV (tabela de inventário)
sudo neodiscover -o yaml            # exporta em YAML
sudo neodiscover -F vendor=Apple    # mostra apenas dispositivos Apple
sudo neodiscover -o csv -F online=true  # CSV apenas de hosts online
sudo neodiscover -P -L              # saída parsable contínua (para scripts)
sudo neodiscover -P -N              # parsable sem cabeçalho
```

### Saída interativa (tela dinâmica)

No modo padrão, o neodiscover mantém uma **tela atualizada em tempo real**, no mesmo design do netdiscover original. Ele captura respostas **e** requisições ARP (achando mais dispositivos) e **continua capturando após o scan ativo terminar** (fase *"Finished!"*), atualizando os contadores até você sair com `Ctrl+C`:

```
 Currently scanning: Finished!   |   Screen View: Unique Hosts

 20 Captured ARP Req/Rep packets, from 6 hosts.   Total size: 1200
 _____________________________________________________________________________
   IP            At MAC Address     Count     Len  MAC Vendor / Hostname
 -----------------------------------------------------------------------------
 192.168.1.12    08:00:27:72:04:70      1      60  LiveHack [Virtualização]
 192.168.1.1     7c:16:89:33:24:e7     13     780  Sagemcom Broadband SAS [Router / Switch]
 192.168.1.6     3c:22:fb:44:55:66      2     120  iPhone-do-Diogo [iPhone (iOS)]
```

- A linha do **próprio IP** é exibida **inteira em vermelho**.
- Hosts que **deixaram de responder** ficam **apagados** (dim) e com `(offline)` no nome.
- Entre colchetes, a **classificação de dispositivo/OS** (fingerprint heurístico).

A detecção de desconexão é **baseada no tempo desde a última resposta**: um host só é marcado offline quando fica sem responder por mais de `-t` segundos (padrão 15). Como o re-scan roda a cada ~1/3 do tempo, um ARP perdido ou um atraso pontual **não** gera falsos positivos.

## Empacotamento `.deb`

O script `build-deb.sh` compila o binário e monta um pacote `.deb` completo, lendo os metadados do arquivo [`.version`](.version) na raiz do projeto:

```bash
./build-deb.sh          # gera dist/neodiscover_<versão>_<arch>.deb
./build-deb.sh --clean  # remove build/ e dist/
```

O pacote contém (via `dpkg-deb`, com builds reprodutíveis via `SOURCE_DATE_EPOCH`):

```
neodiscover_0.5.0-1_amd64.deb
└── usr/
    ├── sbin/neodiscover                 (binário estático)
    ├── share/doc/neodiscover/
    │   ├── README.md
    │   ├── copyright
    │   └── changelog.Debian.gz
    └── share/man/man8/neodiscover.8.gz  (página de manual)
```

### Versão no binário

Os valores de `.version` são incorporados ao binário em tempo de build (`ldflags`), então `-v` funciona sem depender de arquivo externo:

```bash
$ neodiscover -v
neodiscover 0.5.0-1
build: 2026-12-27T12:00:00Z (commit dcc6173)
licença: GPL-3.0
```

### Publicando uma nova versão

1. Edite o [`.version`](.version) com a nova `VERSION` (e `RELEASE`, se preciso).
2. Rode `make deb` para gerar o pacote.
3. Teste: `neodiscover -v` deve reportar a nova versão.
4. Commite e crie a [release no GitHub](https://github.com/MrDiogoMilhomem/neodiscover/releases).

## Desenvolvimento

### Comandos Makefile

| Alvo | Ação |
|------|------|
| `make build` | Compila `./neodiscover` (versão do `.version` incorporada). |
| `make test` | Roda os testes unitários. |
| `make vet` | Análise estática (`go vet`). |
| `make fmt` | Formata o código. |
| `make run` | Compila e executa com `sudo`. |
| `make install` / `make uninstall` | Instala / remove de `/usr/local/sbin`. |
| `make deb` | Gera o pacote `.deb` (via `build-deb.sh`). |
| `make clean` | Remove binário, `build/` e `dist/`. |
| `make help` | Lista os alvos disponíveis. |

### Estrutura do código

O código fonte fica em `src/`, organizado em pacotes por responsabilidade (a main fica na raiz):

```
src/
├── main.go        # CLI, flags, orquestração e saída (package main)
├── arp/           # Frames Ethernet/ARP, VLAN 802.1Q, socket AF_PACKET
├── netif/         # Seleção de interfaces, IPs locais, range CIDR
├── resolver/      # Resolução de hostname (hosts, DNS, NetBIOS, mDNS)
├── oui/           # Lookup de fabricante (vendor) a partir do MAC
├── fingerprint/   # Classificação heurística de dispositivo/OS
├── host/          # Modelo Host + tabela thread-safe (dedup, presença)
├── scanner/       # Scanner ARP (suporta múltiplas interfaces em paralelo)
└── output/        # Tela dinâmica, cores, saída parsable, export e filtros
```

#### Detalhamento dos arquivos

| Arquivo | Responsabilidade |
|---|---|
| `src/main.go` | Flags, orquestração, versão. |
| `src/arp/arp.go` | Construção/envio/parse de ARP, socket `AF_PACKET`, VLAN 802.1Q. |
| `src/scanner/scanner.go` | Loop de varredura (multi-interface), keep-alive, alvos CIDR. |
| `src/netif/interface.go` | Seleção de interfaces (`-i all`), SelfIPs, cálculo de range. |
| `src/host/host.go` | Tabela thread-safe de hosts, dedup por IP, ciclos de presença. |
| `src/resolver/resolver.go` | Orquestrador de resolução de hostname (4 fontes: hosts/DNS/NetBIOS/mDNS). |
| `src/oui/oui.go` | Lookup de fabricante (OUI), base do sistema + fallback embutido. |
| `src/fingerprint/fingerprint.go` | Classificação de dispositivo/OS (OUI + hostname). |
| `src/output/output.go` | Tela dinâmica, cores ANSI, saída parsable. |
| `src/output/export.go` | Exportação JSON/CSV/YAML e filtros de saída (`-F`). |

## Comparação com o netdiscover original (C)

| Aspecto | netdiscover (C) | neodiscover (Go) |
|---------|----------------|------------------|
| Linguagem | C | Go |
| Segurança de memória | buffer overflow, leaks, `malloc` sem checar NULL | gerenciada pelo Go (bounds checking) |
| Concorrência | data races, `exit()` em signal handler | goroutines + mutexes, `signal.NotifyContext` |
| Próprio IP | não detectado | detectado e destacado em vermelho |
| Hostname | apenas vendor MAC | `/etc/hosts` + DNS reverso + NetBIOS + **mDNS** |
| Interface | escolha frágil (podia pegar `docker0`) | heurística que ignora interfaces virtuais |
| Dependências | `libpcap` + `libnet` (C) | somente stdlib do Go |

### Bugs corrigidos em relação ao original

1. **Heap buffer overflow** em `string_cutter` → removido.
2. **OOB read** em pacotes ARP malformados → validação de tamanho do frame.
3. **Memory leaks** em pacotes ARP duplicados → impossível em Go (GC).
4. **`malloc` sem checar NULL** → inexistente em Go.
5. **Código morto** (`scan_net`) → removido.
6. **Data race** e `exit()` em signal handler → goroutines + `signal.NotifyContext`.
7. **Sem detecção do próprio IP** → detectado e destacado em vermelho.
8. **Sem hostname real** → `/etc/hosts` + DNS reverso + **NetBIOS** + **mDNS**.
9. **Endianness quebrado** no envio de ARP → corrigido e coberto por testes.

## Testes

```bash
make test
```

A suíte (por pacote em `src/`) cobre: endianness do ARP, frames VLAN 802.1Q, parsing de respostas, cálculo de range CIDR (exclusão de rede/broadcast), detecção de interfaces virtuais, IPs privados, parsing de reverse name mDNS/NetBIOS, loader OUI, classificação de fingerprint, tabela de hosts/presença e exportação JSON/CSV/YAML com filtros.

## Licença

[GPL-3.0](LICENSE)