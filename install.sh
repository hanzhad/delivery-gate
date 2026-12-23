#!/bin/sh
set -eu
NO_SETUP="${DELIVERY_GATE_NO_SETUP:-0}"
for arg in "$@"; do
  case "$arg" in
    --no-setup) NO_SETUP=1 ;;
    *) printf 'Unknown argument: %s\n' "$arg" >&2; exit 2 ;;
  esac
done
HOME_DIR="${DELIVERY_GATE_HOME:-$HOME/.delivery-gate}"
VERSION="${DELIVERY_GATE_VERSION:-latest}"
REPO="${DELIVERY_GATE_REPO:-hanzhad/delivery-gate}"
OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "$OS_RAW" in
  Linux) OS_TAG="linux" ;;
  Darwin) OS_TAG="darwin" ;;
  *) printf 'Unsupported OS: %s\n' "$OS_RAW" >&2; exit 1 ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64) ARCH_TAG="amd64" ;;
  arm64|aarch64) ARCH_TAG="arm64" ;;
  *) printf 'Unsupported arch: %s\n' "$ARCH_RAW" >&2; exit 1 ;;
esac
ASSET="delivery-gate-${OS_TAG}-${ARCH_TAG}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
fetch_file() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    printf 'curl or wget is required\n' >&2; exit 1
  fi
}
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    printf 'sha256 tool not found\n' >&2; exit 1
  fi
}
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM
ARC="${TMP_DIR}/${ASSET}"
SUM="${TMP_DIR}/SHA256SUMS.txt"
fetch_file "${BASE_URL}/${ASSET}" "$ARC"
fetch_file "${BASE_URL}/SHA256SUMS.txt" "$SUM"
EXP_HASH="$(awk -v f="$ASSET" '$2 == f || $2 == ("*" f) {print tolower($1); exit}' "$SUM")"
[ -n "$EXP_HASH" ] || { printf 'Missing checksum for %s\n' "$ASSET" >&2; exit 1; }
ACT_HASH="$(sha256_of "$ARC" | tr '[:upper:]' '[:lower:]')"
[ "$ACT_HASH" = "$EXP_HASH" ] || { printf 'Checksum mismatch for %s\n' "$ASSET" >&2; exit 1; }
tar -tzf "$ARC" | while IFS= read -r entry; do
  case "$entry" in
    /*|*:*|..|../*|*/../*|*/..) printf 'Unsafe path: %s\n' "$entry" >&2; exit 1 ;;
  esac
done
if tar -tvzf "$ARC" | grep -qE '^[lbcph]'; then
  printf 'Archive contains unsafe link or device entry\n' >&2; exit 1
fi
STAGE="${TMP_DIR}/stage"
mkdir -p "$STAGE"
tar -xzf "$ARC" -C "$STAGE"
BIN_DIR="${HOME_DIR}/bin"
mkdir -p "$BIN_DIR"
chmod -R u+w "$BIN_DIR" 2>/dev/null || true
find "$BIN_DIR" -name '*.old' -delete 2>/dev/null || true
cp -R "${STAGE}/." "$BIN_DIR/"
find "$BIN_DIR" -type f -exec chmod 0444 {} +
find "$BIN_DIR" -type f \( -name 'delivery-gate' -o -name '*.sh' -o -name '*.so*' -o -name '*.dylib' \) -exec chmod 0555 {} +
find "$BIN_DIR" -type d -exec chmod 0755 {} +
add_path() {
  rc="$1"
  [ -f "$rc" ] || [ "$rc" = "$HOME/.profile" ] || return 0
  if ! grep -Fq "$BIN_DIR" "$rc" 2>/dev/null; then
    printf '\nexport PATH="%s:%s"\n' "$BIN_DIR" "\$PATH" >> "$rc"
  fi
}
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *) add_path "$HOME/.profile"; add_path "$HOME/.bashrc"; add_path "$HOME/.zshrc" ;;
esac
if [ "$NO_SETUP" != "1" ]; then
  "${BIN_DIR}/delivery-gate" setup
  printf 'Installed and configured delivery-gate in %s.\n' "$BIN_DIR"
else
  printf 'Installed delivery-gate into %s. Run: delivery-gate setup\n' "$BIN_DIR"
fi
