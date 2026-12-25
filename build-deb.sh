#!/usr/bin/env bash
#
# build-deb.sh — compila e empacota o neodiscover em um pacote .deb completo.
#
# O script:
#   1. Lê os metadados do arquivo .version (formato chave=valor);
#   2. Compila o binário com os metadados incorporados via ldflags
#      (disponíveis depois em `neodiscover -v` / `--version`);
#   3. Monta a árvore do pacote (binário, README, copyright, .version);
#   4. Gera o DEBIAN/control (com as dependências lidas do .version) e md5sums;
#   5. Empacota control.tar.xz + data.tar.xz + debian-binary em um .deb
#      (montagem manual com ar/tar/xz, ou via dpkg-deb se disponível).
#
# Uso:
#   ./build-deb.sh              # compila e gera o .deb em dist/
#   ./build-deb.sh --clean     # remove artefatos de build/dist
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION_FILE="$ROOT/.version"
DIST_DIR="$ROOT/dist"
BUILD_DIR="$ROOT/build"

# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

die() { printf "build-deb.sh: erro: %s\n" "$*" >&2; exit 1; }
info() { printf "==> %s\n" "$*"; }

# Lê uma chave do arquivo .version (ignora comentários e linhas vazias).
vget() {
    local key="$1"
    sed -n -E "s/^[[:space:]]*${key}=(.*)$/\1/p" "$VERSION_FILE" | head -n1
}

# ---------------------------------------------------------------------------
# 0) Pré-requisitos
# ---------------------------------------------------------------------------

command -v go >/dev/null 2>&1 || die "Go não encontrado. Instale com: apt install golang-go"
[ -f "$VERSION_FILE" ] || die "arquivo .version não encontrado em $ROOT"
command -v ar >/dev/null 2>&1 || die "comando 'ar' não encontrado (binutils)"
command -v xz >/dev/null 2>&1 || die "comando 'xz' não encontrado (xz-utils)"

# ---------------------------------------------------------------------------
# 1) Metadados do .version
# ---------------------------------------------------------------------------

NAME="$(vget NAME)";        [ -n "$NAME" ]        || die "chave NAME ausente no .version"
VERSION="$(vget VERSION)";  [ -n "$VERSION" ]      || die "chave VERSION ausente no .version"
RELEASE="$(vget RELEASE)";  RELEASE="${RELEASE:-1}"
MAINTAINER="$(vget MAINTAINER)"; MAINTAINER="${MAINTAINER:-Unknown <unknown@localhost>}"
DESCRIPTION="$(vget DESCRIPTION)"; DESCRIPTION="${DESCRIPTION:-$NAME}"
HOMEPAGE="$(vget HOMEPAGE)"
LICENSE="$(vget LICENSE)";   LICENSE="${LICENSE:-GPL-3.0-or-later}"
DEPENDS="$(vget DEPENDS)"
SECTION="$(vget SECTION)";   SECTION="${SECTION:-net}"
PRIORITY="$(vget PRIORITY)"; PRIORITY="${PRIORITY:-optional}"

PKG_VERSION="${VERSION}-${RELEASE}"
ARCH="$(go env GOARCH)"
DEB_NAME="${NAME}_${PKG_VERSION}_${ARCH}.deb"

info "metadados de .version: nome=$NAME versão=$PKG_VERSION arquitetura=$ARCH"

# ---------------------------------------------------------------------------
# 2) Compilação (metadados incorporados ao binário via ldflags)
# ---------------------------------------------------------------------------

# Data de build (respeita SOURCE_DATE_EPOCH para builds reprodutíveis).
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    BUILD_DATE="$(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)"
else
    BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

# Commit do git, se disponível (não falha fora de um repositório).
GIT_COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"

LDFLAGS="-s -w \
 -X main.version=${VERSION} \
 -X main.release=${RELEASE} \
 -X main.buildDate=${BUILD_DATE} \
 -X main.commit=${GIT_COMMIT}"

info "compilando ${NAME} (versão ${PKG_VERSION}, commit ${GIT_COMMIT})"
(
    cd "$ROOT"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" \
        go build -trimpath -ldflags "${LDFLAGS}" -o "$DIST_DIR/${NAME}" ./src
)
[ -x "$DIST_DIR/$NAME" ] || die "falha ao compilar o binário"

# ---------------------------------------------------------------------------
# 3) Árvore do pacote
# ---------------------------------------------------------------------------

PKG="$BUILD_DIR/${DEB_NAME%.deb}"

rm -rf "$PKG"
install -d -m 0755 \
    "$PKG/usr/sbin" \
    "$PKG/usr/share/doc/$NAME" \
    "$PKG/DEBIAN"

# Binário
install -m 0755 "$DIST_DIR/$NAME" "$PKG/usr/sbin/$NAME"

# Documentação (README dentro do pacote, como pedido)
install -m 0644 "$ROOT/README.md" "$PKG/usr/share/doc/$NAME/README.md"
install -m 0644 "$ROOT/.version"  "$PKG/usr/share/doc/$NAME/version.txt"

# copyright (obrigatório pela Debian Policy)
cat > "$PKG/usr/share/doc/$NAME/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-file/1.0/
Upstream-Name: $NAME
Source: $HOMEPAGE

Files: *
Copyright: $(date +%Y) $MAINTAINER
License: $LICENSE
EOF

# ---------------------------------------------------------------------------
# 4) DEBIAN/control (com as dependências do .version) e md5sums
# ---------------------------------------------------------------------------

{
    printf 'Package: %s\n' "$NAME"
    printf 'Version: %s\n' "$PKG_VERSION"
    printf 'Section: %s\n' "$SECTION"
    printf 'Priority: %s\n' "$PRIORITY"
    printf 'Architecture: %s\n' "$ARCH"
    printf 'Maintainer: %s\n' "$MAINTAINER"
    [ -n "$DEPENDS" ] && printf 'Depends: %s\n' "$DEPENDS"
    [ -n "$HOMEPAGE" ] && printf 'Homepage: %s\n' "$HOMEPAGE"
    printf 'Description: %s\n' "$DESCRIPTION"
    printf ' .\n'
    printf ' Envia requisições ARP e escuta as respostas para mapear os\n'
    printf ' dispositivos ativos na rede local (IP, MAC, hostname e fabricante).\n'
    printf ' Reescrita em Go do netdiscover, com detecção de desconexão.\n'
} > "$PKG/DEBIAN/control"

# md5sums (boa prática; caminhos relativos à raiz do pacote)
(
    cd "$PKG"
    find . -type f ! -path './DEBIAN/*' -print0 | sort -z \
        | xargs -0 md5sum > DEBIAN/md5sums
)

# ---------------------------------------------------------------------------
# 5) Empacotamento: control.tar.xz + data.tar.xz -> .deb
# ---------------------------------------------------------------------------

TAR_OPTS=(--owner=0 --group=0 --numeric-owner --sort=name)
[ -n "${SOURCE_DATE_EPOCH:-}" ] && TAR_OPTS+=("--mtime=@${SOURCE_DATE_EPOCH}")

info "montando control.tar.xz e data.tar.xz"
tar -cJf "$BUILD_DIR/control.tar.xz" "${TAR_OPTS[@]}" -C "$PKG/DEBIAN" .
tar -cJf "$BUILD_DIR/data.tar.xz"   "${TAR_OPTS[@]}" -C "$PKG" --exclude='./DEBIAN' .

# debian-binary: assinatura de formato do pacote (sempre "2.0")
printf '2.0\n' > "$BUILD_DIR/debian-binary"

DEB_PATH="$DIST_DIR/$DEB_NAME"

if command -v dpkg-deb >/dev/null 2>&1; then
    # Caminho padrão: dpkg-deb monta o .deb a partir da árvore (usa xz internamente).
    info "empacotando com dpkg-deb"
    dpkg-deb --root-owner-group --build "$PKG" "$DEB_PATH"
else
    # Fallback manual: ar debian-binary + control.tar.xz + data.tar.xz
    info "dpkg-deb não encontrado; montando .deb manualmente com ar"
    rm -f "$DEB_PATH"
    ar rc "$DEB_PATH" \
        "$BUILD_DIR/debian-binary" \
        "$BUILD_DIR/control.tar.xz" \
        "$BUILD_DIR/data.tar.xz"
    ar s "$DEB_PATH" >/dev/null 2>&1 || true
fi

# ---------------------------------------------------------------------------
# 6) Verificação
# ---------------------------------------------------------------------------

info "verificando o pacote"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb -I "$DEB_PATH" | sed 's/^/    /'
    dpkg-deb -c "$DEB_PATH" | sed 's/^/    /'
fi

# Testa a versão incorporada no binário empacotado.
BIN_VERSION="$("$PKG/usr/sbin/$NAME" -v | head -n1)"
info "binário empacotado reporta: $BIN_VERSION"
case "$BIN_VERSION" in
    *"$VERSION"*) : ;;
    *) die "a versão do binário ($BIN_VERSION) difere do .version ($VERSION)" ;;
esac

echo
info "pacote gerado com sucesso: $DEB_PATH"
info "instalar com: sudo dpkg -i $DEB_PATH"
info "remover com:  sudo dpkg -r $NAME"

# ---------------------------------------------------------------------------
# Limpeza (--clean)
# ---------------------------------------------------------------------------

clean() {
    info "limpando artefatos de build"
    rm -rf "$BUILD_DIR" "$DIST_DIR"
    info "concluído"
}

if [ "${1:-}" = "--clean" ]; then
    clean
fi