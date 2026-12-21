#!/usr/bin/env bash
set -euo pipefail
log() { printf '%s %s flamexsign-service: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" "$2"; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE="$(command -v node || true)"
if [[ -z "$NODE" || ! -x "$NODE" ]]; then
  log ERROR "node no encontrado o no ejecutable; ejecute install.sh para instalar Node.js 20+"
  exit 1
fi
log INFO "usando Node: $NODE ($("$NODE" --version 2>/dev/null || echo 'versión desconocida'))"
PYTHON="$(command -v python3)"
BUILD_ID="$(sha256sum "$ROOT/src/server.js" | awk '{print $1}')"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
AUTO_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
UNIT="$UNIT_DIR/scba-epass-bridge.service"
DESKTOP="$AUTO_DIR/scba-epass-bridge-tray.desktop"

if ! systemctl --user show-environment >/dev/null 2>&1; then
  log ERROR "no se puede contactar systemd --user"
  exit 1
fi

mkdir -p "$UNIT_DIR" "$AUTO_DIR"
chmod 700 "$UNIT_DIR" "$AUTO_DIR"
mkdir -p "$ROOT/run" "$ROOT/logs" "$ROOT/data"
chmod 700 "$ROOT/run" "$ROOT/logs" "$ROOT/data"
if [[ "${SCBA_SKIP_CERTS:-0}" != "1" ]]; then
  "$ROOT/scripts/gen-certs.sh"
fi

# El PID file protege contra reemplazar procesos que no son de este proyecto.
"$ROOT/scripts/stop.sh" || true
systemctl --user stop scba-epass-bridge.service 2>/dev/null || true
if [[ "${SCBA_SKIP_BROWSER_SETUP:-0}" != "1" && -x "$ROOT/scripts/configure-browser-modules.sh" ]]; then
  if ! timeout 10 env SCBA_BRIDGE_PKCS11="${SCBA_BRIDGE_PKCS11:-$HOME/.local/lib/libcastle.so}" \
    "$ROOT/scripts/configure-browser-modules.sh"; then
    log WARN "configuración PKCS#11 del navegador omitida/limitada; el servicio se instalará igual"
    log INFO "reintento manual: SCBA_BRIDGE_PKCS11='${SCBA_BRIDGE_PKCS11:-$HOME/.local/lib/libcastle.so}' '$ROOT/scripts/configure-browser-modules.sh'"
  fi
fi

cat > "$UNIT" <<EOF
[Unit]
Description=FlameXSign (local PKCS#11 signing service)
After=default.target

[Service]
Type=simple
WorkingDirectory=$ROOT
ExecStart=$NODE $ROOT/src/cli.js serve
Restart=on-failure
RestartSec=2
TimeoutStopSec=10
Environment=SCBA_BRIDGE_ECHO=0
Environment=SCBA_BRIDGE_BUILD_ID=$BUILD_ID
Environment=SCBA_BRIDGE_PKCS11=${SCBA_BRIDGE_PKCS11:-$HOME/.local/lib/libcastle.so}
Environment=LD_LIBRARY_PATH=%h/.local/lib
Environment=DISPLAY=:0
Environment=XDG_RUNTIME_DIR=%t
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=$ROOT/run $ROOT/logs $ROOT/data
ReadOnlyPaths=$ROOT/certs
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=true
MemoryDenyWriteExecute=false

[Install]
WantedBy=default.target
EOF
chmod 600 "$UNIT"

cat > "$DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=FlameXSign
Comment=Icono, estado local y acceso al panel de firmas de FlameXSign
Exec=$PYTHON $ROOT/scripts/tray.py
Icon=security-high
Terminal=false
Categories=System;Security;
X-GNOME-Autostart-enabled=true
EOF
chmod 600 "$DESKTOP"

systemctl --user daemon-reload
systemctl --user reset-failed scba-epass-bridge.service >/dev/null 2>&1 || true
systemctl --user enable --now scba-epass-bridge.service
for attempt in {1..20}; do
  systemctl --user is-active --quiet scba-epass-bridge.service && break
  sleep 0.25
done
if ! systemctl --user is-active --quiet scba-epass-bridge.service; then
  log ERROR "el servicio no quedó activo"
  systemctl --user status scba-epass-bridge.service --no-pager -l >&2 2>&1 || true
  if [[ -f "$ROOT/logs/bridge.log" ]]; then
    log ERROR "últimas líneas de $ROOT/logs/bridge.log"
    tail -n 40 "$ROOT/logs/bridge.log" >&2 || true
  fi
  exit 1
fi
log INFO "servicio habilitado: $UNIT"
log INFO "autoinicio de icono: $DESKTOP"
log INFO "panel: https://localhost:${SCBA_BRIDGE_PORT:-14972}/dashboard"
log INFO "use scripts/uninstall-service.sh para quitar el autoinicio (no borra certificados ni historial)"
