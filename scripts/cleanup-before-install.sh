#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="${SCBA_INSTALL_DIR:-$HOME/.local/opt/scba-epass-bridge}"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
AUTO_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/scba-epass-bridge"
WANTS="$UNIT_DIR/default.target.wants/scba-epass-bridge.service"

# Stop the known user service first, then remove its unit so systemd cannot
# race the clean replacement by automatically restarting the old command.
systemctl --user disable scba-epass-bridge.service >/dev/null 2>&1 || true
timeout 5 systemctl --user stop scba-epass-bridge.service >/dev/null 2>&1 || true
rm -f "$UNIT_DIR/scba-epass-bridge.service" "$WANTS" \
  "$AUTO_DIR/scba-epass-bridge-tray.desktop"
rm -f "$STATE_DIR/tray.log" "$STATE_DIR/firefox.log" "$STATE_DIR/open-dashboard.log"

# The generated autostart unit is a tray only, but stop it during replacement.
while IFS= read -r unit; do
  [[ -z "$unit" ]] || systemctl --user stop "$unit" >/dev/null 2>&1 || true
done < <(systemctl --user list-units --all --type=service --no-legend 2>/dev/null \
  | awk '$1 ~ /^app-scba.*tray/ { print $1 }')
systemctl --user daemon-reload >/dev/null 2>&1 || true

SYSTEM_UNITS="$(systemctl list-units --all --type=service --no-legend 2>/dev/null \
  | awk '$1 ~ /^scba-epass-bridge([-.@].*)?\.service$/ { print $1 }' || true)"
if [[ -n "$SYSTEM_UNITS" ]]; then
  echo "Se detectó un servicio SCBA de sistema antiguo; se detendrá antes del reemplazo."
  if [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
    sudo systemctl disable --now $SYSTEM_UNITS \
      || { echo "No se pudo detener el servicio SCBA de sistema." >&2; exit 1; }
  elif command -v pkexec >/dev/null 2>&1; then
    pkexec systemctl disable --now $SYSTEM_UNITS \
      || { echo "No se obtuvo permiso para detener el servicio SCBA de sistema." >&2; exit 1; }
  else
    echo "Se necesita autorización administrativa para detener: $SYSTEM_UNITS" >&2
    exit 1
  fi
fi

python3 - "$ROOT" "$INSTALL_DIR" <<'PY'
import os
import signal
import socket
import sys
import time

root = os.path.realpath(sys.argv[1])
install_dir = os.path.realpath(sys.argv[2])
browser_names = {
    "firefox", "firefox-bin", "brave", "brave-browser", "chromium",
    "chromium-browser", "chrome", "google-chrome", "google-chrome-stable",
}
targets = {}

try:
    entries = os.listdir("/proc")
except OSError as exc:
    raise SystemExit(f"No se puede inspeccionar /proc: {exc}")

for entry in entries:
    if not entry.isdigit():
        continue
    pid = int(entry)
    if pid == os.getpid() or pid == os.getppid():
        continue
    proc = os.path.join("/proc", entry)
    try:
        with open(os.path.join(proc, "comm"), encoding="utf-8") as f:
            comm = f.read().strip()
        with open(os.path.join(proc, "cmdline"), "rb") as f:
            argv = [x.decode(errors="replace") for x in f.read().split(b"\0") if x]
    except (OSError, ProcessLookupError):
        continue
    command = " ".join(argv)
    is_browser = comm in browser_names
    is_old_bridge = (
        "scba-epass-bridge" in command
        and ("/src/cli.js" in command or "/scripts/tray.py" in command)
        and (comm in {"node", "nodejs", "node-MainThread", "python3", "python"} or "tray.py" in command)
    )
    if is_browser or is_old_bridge:
        targets[pid] = ("navegador" if is_browser else "puente/tray", command[:180])

print(f"Procesos antiguos identificados: {len(targets)}")
for pid, (kind, _) in targets.items():
    try:
        os.kill(pid, signal.SIGTERM)
        print(f"Cerrando {kind} PID {pid}")
    except ProcessLookupError:
        pass

def process_is_live(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            stat = f.read()
        # The command name can contain spaces; state follows the last ')'.
        state = stat[stat.rfind(")") + 1:].strip().split()[0]
        return state not in {"Z", "X"}
    except (OSError, IndexError):
        return False

deadline = time.monotonic() + 3
while targets and time.monotonic() < deadline:
    targets = {pid: item for pid, item in targets.items() if process_is_live(pid)}
    if targets:
        time.sleep(0.1)
for pid, (kind, _) in targets.items():
    try:
        os.kill(pid, signal.SIGKILL)
        print(f"Forzando cierre de {kind} PID {pid}")
    except ProcessLookupError:
        pass
if targets:
    time.sleep(0.1)

for directory in {root, install_dir}:
    pid_file = os.path.join(directory, "run", "bridge.pid")
    try:
        os.unlink(pid_file)
    except FileNotFoundError:
        pass

time.sleep(0.2)
ports = (14972, 41472, 57214, 61427)
for host in ("127.0.0.1", "::1"):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for port in ports:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise SystemExit(
                f"El puerto {port} sigue ocupado en {host} ({exc}). "
                "No se tocará el proceso desconocido; revise con ss -ltnp."
            )
        finally:
            sock.close()
print("Firefox/Brave/Chromium y procesos antiguos del puente cerrados; puertos liberados.")
PY
