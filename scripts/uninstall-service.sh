#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
AUTO_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
systemctl --user disable --now scba-epass-bridge.service 2>/dev/null || true
"$ROOT/scripts/stop.sh" || true
rm -f "$UNIT_DIR/scba-epass-bridge.service" "$AUTO_DIR/scba-epass-bridge-tray.desktop"
systemctl --user daemon-reload
echo "Autoinicio desinstalado. Se conservaron certs/, data/ e historial."
