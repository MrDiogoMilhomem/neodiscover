# v0.5.0 — Múltiplas interfaces, VLAN, exportação, filtros e fingerprint

## Novidades

### Escaneamento de múltiplas interfaces (-i all)

Agora o neodiscover pode escanear varias interfaces ao mesmo tempo. Use `-i all`
para varrer todas as interfaces nao virtuais em paralelo, ou liste as desejadas:
`-i eth0,wlan0`. Os resultados sao consolidados na mesma tela/tabela, com a
interface de origem de cada host identificada.

### Suporte a VLAN 802.1Q (-Q)

A nova opcao `-Q <vlan>` envia e interpreta frames ARP com tag 802.1Q
(ethernettype 0x8100), permitindo escanear redes segmentadas por VLAN na mesma
interface fisica. A VLAN de origem de cada host e exibida na saida.

### Exportacao JSON/CSV/YAML (-o)

Além da saida parsable, o neodiscover agora exporta o resultado em formatos
estruturados para integrar com scripts e inventarios:

```bash
sudo neodiscover -o json
sudo neodiscover -o csv
sudo neodiscover -o yaml
```

Cada registro inclui: IP, MAC, hostname, vendor, fingerprint, count, tamanho,
online/offline, VLAN, interface e timestamps.

### Filtros de saida (-F)

Filtre os hosts exibidos/exportados com `-F campo=valor` (repetivel, combinacao
AND):

```bash
sudo neodiscover -F vendor=Apple
sudo neodiscover -o csv -F online=true
sudo neodiscover -F fingerprint="iPhone"
```

Campos disponiveis: `ip`, `mac`, `hostname`, `vendor`, `fingerprint`,
`online`, `self`, `iface`, `vlan`.

### Fingerprint de dispositivo (coluna na tela)

Nova coluna entre colchetes na tela dinâmica classificando o dispositivo de
forma heuristica (OUI + hostname): iPhone/iOS, Mac, Android, Windows, Linux,
Raspberry Pi, Router/Switch, Smart TV, IoT, Virtualizacao, etc. E uma
estimativa best-effort com base em dados ja coletados via ARP.

---

## Recomendacao: estrutura do codigo reorganizada

O codigo fonte agora fica em `src/` com a main na raiz e o restante separado
em pacotes por responsabilidade:

```
src/
├── main.go        # CLI, flags, orquestracao (package main)
├── arp/           # Frames Ethernet/ARP, VLAN 802.1Q, socket AF_PACKET
├── netif/         # Interfaces, IPs locais, range CIDR
├── resolver/      # Hostname (hosts, DNS, NetBIOS, mDNS)
├── oui/           # Lookup de fabricante (MAC)
├── fingerprint/   # Classificacao de dispositivo/OS
├── host/          # Modelo Host + tabela thread-safe
├── scanner/       # Scanner ARP (multi-interface)
└── output/        # Tela, cores, parsable, export e filtros
```

---

## Instalacao

### A partir do pacote .deb

```bash
sudo dpkg -i neodiscover_0.5.0-1_amd64.deb
```

### Compilando do codigo fonte

```bash
cd neodiscover
make build    # gera ./neodiscover
make test     # roda os testes unitarios (todos os pacotes)
```

Requer Go 1.22+ e Linux.

---

## Uso

```bash
sudo neodiscover -i all                 # escaneia todas as interfaces nao virtuais
sudo neodiscover -i eth0,wlan0          # interfaces especificas
sudo neodiscover -Q 45                  # escaneia a VLAN 45
sudo neodiscover -o json                # exporta em JSON
sudo neodiscover -o csv -F online=true  # CSV apenas de hosts online
sudo neodiscover -p                     # modo passivo
sudo neodiscover -P -L                  # saida parsable continua
```

---

## Testes

Suíte expandida com cobertura de frames VLAN 802.1Q, fingerprint, exportacao
(JSON/CSV/YAML), filtros e tabela de hosts.

---

## Notas

- Fingerprint e heuristico (best-effort); use o vendor/hostname como contexto,
  nao como verdade absoluta.
- O modo scan requer privilégios de root ou CAP_NET_RAW (use -R apenas se
  necessario).