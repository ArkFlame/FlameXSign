#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FF="${FIREFOX_CLASSIC:-$HOME/.local/opt/firefox-classic/firefox}"
PROFILE="${SCBA_FIREFOX_PROFILE:-$HOME/.mozilla/firefox/scba-cert}"
URL="${1:-https://notificaciones.scba.gov.ar/PaginasConCertificado/Login.aspx}"

if [[ ! -x "$FF" ]]; then
  echo "No se encontró Firefox clásico en $FF" >&2
  exit 1
fi
if [[ ! -d "$PROFILE" ]]; then
  echo "No se encontró el perfil $PROFILE" >&2
  exit 1
fi

# El puente debe estar activo para que SCBA/proXSign pueda consultar /version
# y firmar después del login con certificado.
"$ROOT/scripts/start.sh" >/dev/null

export DISPLAY="${DISPLAY:-:0}"
export MOZ_ENABLE_WAYLAND="${MOZ_ENABLE_WAYLAND:-0}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"

LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/scba-epass-bridge"
mkdir -p "$LOG_DIR"
chmod 700 "$LOG_DIR"
nohup setsid "$FF" --profile "$PROFILE" "$URL" >>"$LOG_DIR/firefox.log" 2>&1 < /dev/null &
echo "Firefox clásico abierto con perfil $PROFILE"
echo "URL: $URL"
echo "Puente: https://localhost:${SCBA_BRIDGE_PORT:-14972}"
