#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-stop}"
"$ROOT/scripts/stop.sh" || true

if [[ "$MODE" == "--restore-setcce" || "$MODE" == "--all" ]]; then
  CONF="$HOME/.config/SETCCE/proxsign.conf"
  BAK="$(ls -1t "$HOME/.config/SETCCE"/proxsign.conf.bak.* 2>/dev/null | head -1 || true)"
  if [[ -n "$BAK" && -f "$BAK" ]]; then
    cp -p "$BAK" "$CONF"
    echo "Restaurado $CONF desde $BAK"
  else
    echo "No se encontró backup de proxsign.conf"
  fi
fi

if [[ "$MODE" == "--remove-nss" || "$MODE" == "--all" ]]; then
  MODUTIL="${MODUTIL:-}"
  if [[ -z "$MODUTIL" ]]; then
    if command -v modutil >/dev/null 2>&1; then MODUTIL="$(command -v modutil)";
  fi
  if [[ -n "$MODUTIL" ]]; then
    for DB in "$HOME/.pki/nssdb" "$HOME/snap/firefox/common/.mozilla/firefox/li0tvhif.default"; do
      if [[ -f "$DB/pkcs11.txt" ]]; then
        "$MODUTIL" -dbdir "sql:$DB" -delete "ePass2003 libcastle" -force 2>&1 || true
      fi
    done
    echo "Módulo ePass2003 libcastle retirado de NSS (si existía)."
  else
    echo "modutil no disponible; retire el módulo manualmente si corresponde."
  fi
fi

if [[ "$MODE" == "--purge" || "$MODE" == "--all" ]]; then
  rm -rf "$ROOT/run" "$ROOT/logs" "$ROOT/certs"
  echo "Eliminados run/, logs/ y certs/ generados por el puente."
fi

cat <<'EOF'
Reversión del puente:
- Por defecto solo detiene el servicio.
- --restore-setcce restaura ~/.config/SETCCE/proxsign.conf desde el backup.
- --remove-nss quita el módulo libcastle de NSS (Chrome/Firefox).
- --purge borra certs/, run/ y logs/ del puente.
- --all aplica las tres anteriores.
El archivo ~/.local/lib/libcastle.so y los backups no se borran automáticamente.
EOF
