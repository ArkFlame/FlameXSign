#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE="${SCBA_FEITIAN_SOURCE:-$ROOT/drivers/libcastle.so}"
DEST="${SCBA_BRIDGE_PKCS11:-$HOME/.local/lib/libcastle.so}"

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == Linux ]] || fail "Este driver solo está preparado aquí para Linux."
[[ "$(uname -m)" == x86_64 ]] || fail "El binario incluido es x86_64; arquitectura detectada: $(uname -m)."
[[ -r "$SOURCE" ]] || fail "No se puede leer el driver: $SOURCE. Copie el driver Feitian autorizado a drivers/libcastle.so."

read -r -a ELF_HEADER <<<"$(od -An -t u1 -N20 "$SOURCE" | xargs)"
[[ "${ELF_HEADER[0]:-}" == 127 && "${ELF_HEADER[1]:-}" == 69 \
  && "${ELF_HEADER[2]:-}" == 76 && "${ELF_HEADER[3]:-}" == 70 ]] \
  || fail "El archivo no es una biblioteca ELF válida."
[[ "${ELF_HEADER[4]:-}" == 2 && "${ELF_HEADER[18]:-}" == 62 && "${ELF_HEADER[19]:-}" == 0 ]] \
  || fail "El driver no es un ELF x86_64 de 64 bits compatible."

mkdir -p "$(dirname "$DEST")"
install -m 755 "$SOURCE" "$DEST"
[[ -r "$DEST" && -x "$DEST" ]] || fail "No se pudo instalar el driver en $DEST."

if command -v ldd >/dev/null 2>&1; then
  MISSING="$(ldd "$DEST" 2>&1 | grep 'not found' || true)"
  [[ -z "$MISSING" ]] || fail "Faltan dependencias del driver: $MISSING"
fi

echo "Driver Feitian instalado en: $DEST"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$DEST"
fi
echo "Ahora puede ejecutar: bash \"$ROOT/install.sh\""
