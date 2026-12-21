#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CA="$ROOT/certs/local-ca.crt"
NICK="SCBA ePass Bridge Local CA"

if [[ ! -f "$CA" ]]; then
  echo "Falta $CA; ejecute scripts/gen-certs.sh primero." >&2
  exit 1
fi

CERTUTIL="${CERTUTIL:-}"
if [[ -z "$CERTUTIL" ]]; then
  if command -v certutil >/dev/null 2>&1; then
    CERTUTIL="$(command -v certutil)"
  fi
fi
if [[ -z "$CERTUTIL" ]]; then
  echo "No se encontró certutil (instale libnss3-tools o exporte CERTUTIL=/ruta/certutil)." >&2
  exit 1
fi

if pgrep -x firefox >/dev/null 2>&1 || pgrep -x firefox-bin >/dev/null 2>&1 || pgrep -f '^/snap/firefox/.*/firefox( |$)' >/dev/null 2>&1; then
  echo "Firefox está abierto. Cerralo completamente (todas las ventanas) y volvé a ejecutar este script." >&2
  echo "No se modifica el perfil mientras Firefox está corriendo." >&2
  exit 1
fi

TS="$(date +%Y%m%d-%H%M%S)"
FOUND=0
for DIR in \
  "$HOME"/snap/firefox/common/.mozilla/firefox/*.default* \
  "$HOME"/.mozilla/firefox/*.default* \
  "$HOME/.pki/nssdb"; do
  [[ -d "$DIR" ]] || continue
  [[ -f "$DIR/cert9.db" || -f "$DIR/pkcs11.txt" ]] || continue
  FOUND=1
  echo "== Perfil NSS: $DIR =="
  case "$DIR" in
    "$HOME"/snap/firefox/*)
      if [[ -f "$DIR/pkcs11.txt" ]]; then
    cp -p "$DIR/pkcs11.txt" "$DIR/pkcs11.txt.bak.$TS"
    python3 - "$DIR/pkcs11.txt" <<'PY'
import sys
path = sys.argv[1]
lines = open(path, 'r', encoding='utf-8').read().splitlines()
out = []
i = 0
while i < len(lines):
    line = lines[i]
    if line.startswith('library=') and 'libcastle' in line:
        if i + 1 < len(lines) and lines[i + 1].startswith('name=ePass2003 libcastle'):
            i += 2
            continue
    out.append(line)
    i += 1
while out and out[-1] == '':
    out.pop()
open(path, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
    echo "  libcastle retirado de pkcs11.txt (backup: pkcs11.txt.bak.$TS)"
      fi
      ;;
    *)
      echo "  No se modifica el módulo PKCS#11 de este perfil."
      ;;
  esac
  if [[ -f "$DIR/cert9.db" ]]; then
    cp -p "$DIR/cert9.db" "$DIR/cert9.db.bak.$TS"
    "$CERTUTIL" -A -d "sql:$DIR" -n "$NICK" -t "CT,C,C" -i "$CA"
    echo "  CA local importada como '$NICK' (backup: cert9.db.bak.$TS)"
    "$CERTUTIL" -L -d "sql:$DIR" | sed 's/^/  /'
  fi
done

if [[ "$FOUND" -eq 0 ]]; then
  echo "No se encontraron perfiles NSS de Firefox/Chrome." >&2
  exit 1
fi

echo
echo "Listo. Abrí Firefox y entrá a https://notificaciones.scba.gov.ar."
echo "Si Firefox pide permiso para acceder a la red local/dispositivos, elegí Permitir."
echo "No agregues libcastle.so como módulo PKCS#11 en Firefox: el puente accede al token."
