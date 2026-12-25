#!/usr/bin/env bash
#
# build-deb.sh - compila e empacota o neodiscover em um pacote .deb.
#
# Uso:
#   ./build-deb.sh            # gera o .deb em dist/
#   ./build-deb.sh --clean    # apenas remove build/ e dist/
#
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION_FILE="$ROOT/.version"
DIST_DIR="$ROOT/dist"
BUILD_DIR="$ROOT/build"

die()  { printf 'build-deb.sh: erro: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*"; }
vget() { sed -n -E "s/^[[:space:]]*$1=(.*)$/\1/p" "$VERSION_FILE" | head -n1; }

case "${1:-}" in
    --clean) rm -rf "$BUILD_DIR" "$DIST_DIR"; info "artefatos removidos"; exit 0 ;;
    "") ;;
    *) die "opção desconhecida: $1" ;;
esac

# Pré-requisitos e metadados
for cmd in go dpkg-deb gzip md5sum; do
    command -v "$cmd" >/dev/null 2>&1 || die "comando '$cmd' não encontrado"
done
[ -f "$VERSION_FILE" ] || die "arquivo .version não encontrado em $ROOT"

NAME="$(vget NAME)";             [ -n "$NAME" ]    || die "NAME ausente no .version"
VERSION="$(vget VERSION)";       [ -n "$VERSION" ] || die "VERSION ausente no .version"
RELEASE="$(vget RELEASE)";       RELEASE="${RELEASE:-1}"
MAINTAINER="$(vget MAINTAINER)"; [ -n "$MAINTAINER" ] || die "MAINTAINER ausente no .version"
DESCRIPTION="$(vget DESCRIPTION)"; DESCRIPTION="${DESCRIPTION:-$NAME}"
HOMEPAGE="$(vget HOMEPAGE)"
DEPENDS="$(vget DEPENDS)"
SECTION="$(vget SECTION)";       SECTION="${SECTION:-net}"
PRIORITY="$(vget PRIORITY)";     PRIORITY="${PRIORITY:-optional}"

PKG_VERSION="${VERSION}-${RELEASE}"
ARCH="${GOARCH:-$(go env GOARCH)}"
case "$ARCH" in
    amd64|arm64) DEB_ARCH="$ARCH" ;;
    386)         DEB_ARCH="i386" ;;
    arm)         DEB_ARCH="armhf" ;;
    *) die "arquitetura não suportada: $ARCH" ;;
esac

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
BUILD_DATE="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
GIT_COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"

PKG="$BUILD_DIR/${NAME}_${PKG_VERSION}_${DEB_ARCH}"
DEB_PATH="$DIST_DIR/${NAME}_${PKG_VERSION}_${DEB_ARCH}.deb"
DOC="$PKG/usr/share/doc/$NAME"

rm -rf "$PKG"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/sbin" "$DOC" "$PKG/usr/share/man/man8" "$DIST_DIR"

# Compilação
info "compilando $NAME $PKG_VERSION ($DEB_ARCH, commit $GIT_COMMIT)"
(
    cd "$ROOT"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath \
        -ldflags "-s -w -X main.version=$VERSION -X main.release=$RELEASE -X main.buildDate=$BUILD_DATE -X main.commit=$GIT_COMMIT" \
        -o "$PKG/usr/sbin/$NAME" ./src
)
chmod 0755 "$PKG/usr/sbin/$NAME"

# Documentação
install -m 0644 "$ROOT/README.md" "$DOC/README.md"

cat > "$DOC/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: $NAME
Source: $HOMEPAGE

Files: *
Copyright: $(date -u -d "@$SOURCE_DATE_EPOCH" +%Y) $MAINTAINER
           Jaime Penalba <jpenalbae@gmail.com> (netdiscover)
License: GPL-3+
 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, either version 3 of the License, or
 (at your option) any later version.
 .
 On Debian systems, the full text of the license is in
 /usr/share/common-licenses/GPL-3.
EOF

gzip -9n > "$DOC/changelog.Debian.gz" <<EOF
$NAME ($PKG_VERSION) unstable; urgency=medium

  * Versão $VERSION.

 -- $MAINTAINER  $(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")
EOF

gzip -9n > "$PKG/usr/share/man/man8/$NAME.8.gz" <<EOF
.TH NEODISCOVER 8 "${BUILD_DATE%T*}" "$NAME $VERSION"
.SH NAME
$NAME \- ARP network host discovery
.SH SYNOPSIS
.B $NAME
.RI [ options ]
.SH DESCRIPTION
Discovers hosts on the local network using ARP. Requires root or CAP_NET_RAW.
.SH OPTIONS
.TP
.BI \-i " interface"
Network interface.
.TP
.BI \-r " CIDR"
Network to scan.
.TP
.B \-p
Passive mode.
.TP
.B \-f
Fast mode.
.TP
.BI \-c " count"
Times to send each ARP request.
.TP
.BI \-s " ms"
Delay between packets.
.TP
.B \-S
Suppress the delay between requests.
.TP
.B \-P
Parsable output.
.TP
.B \-L
Parsable output, keep listening after the scan.
.TP
.B \-N
No header (with \-P or \-L).
.TP
.B \-R
Skip the root check.
.TP
.BI \-t " seconds"
Time before a host is marked offline (0 disables).
.TP
.BR \-v ", " \-\-version
Show version.
.TP
.B \-h
Show help.
EOF

# control e md5sums
{
    echo "Package: $NAME"
    echo "Version: $PKG_VERSION"
    echo "Section: $SECTION"
    echo "Priority: $PRIORITY"
    echo "Architecture: $DEB_ARCH"
    echo "Maintainer: $MAINTAINER"
    echo "Installed-Size: $(du -sk --exclude=DEBIAN "$PKG" | cut -f1)"
    if [ -n "$DEPENDS" ]; then echo "Depends: $DEPENDS"; fi
    if [ -n "$HOMEPAGE" ]; then echo "Homepage: $HOMEPAGE"; fi
    echo "Description: $DESCRIPTION"
    echo " Envia requisições ARP e escuta as respostas para mapear os"
    echo " dispositivos ativos na rede local (IP, MAC, hostname e fabricante)."
    echo " Reescrita em Go do netdiscover, com detecção de desconexão."
} > "$PKG/DEBIAN/control"

(cd "$PKG" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)

# Empacotamento e verificação
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$DEB_PATH"
dpkg-deb -I "$DEB_PATH"
dpkg-deb -c "$DEB_PATH"
info "pacote gerado: $DEB_PATH"