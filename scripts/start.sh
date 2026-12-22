#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PORT="${SCBA_BRIDGE_PORT:-14972}"
PID_FILE="$ROOT/run/bridge.pid"
LOG_FILE="$ROOT/logs/bridge.log"

mkdir -p "$ROOT/run" "$ROOT/logs"
chmod 700 "$ROOT/run" "$ROOT/logs"

if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "El puente ya está corriendo (PID $(cat "$PID_FILE"))."
  exit 0
fi

if [[ ! -f "$ROOT/certs/localhost.crt" || ! -f "$ROOT/certs/localhost.key" ]]; then
  "$ROOT/scripts/gen-certs.sh"
fi

# DISPLAY se conserva para que zenity pueda pedir PIN/confirmación desde el navegador.
if [[ -n "${DISPLAY:-}" ]]; then
  export DISPLAY
else
  export DISPLAY=":0"
fi
export SCBA_BRIDGE_PORT="$PORT"
# start.sh redirige stdout/stderr al log; el logger ya escribe al archivo.
export SCBA_BRIDGE_ECHO="${SCBA_BRIDGE_ECHO:-0}"

nohup node "$ROOT/src/cli.js" serve >> "$LOG_FILE" 2>&1 &
PID=$!
echo "$PID" > "$PID_FILE"
chmod 600 "$PID_FILE"

for i in $(seq 1 30); do
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "El puente terminó inesperadamente. Últimas líneas del log:"
    tail -20 "$LOG_FILE" || true
    rm -f "$PID_FILE"
    exit 1
  fi
  if curl -fsS --cacert "$ROOT/certs/local-ca.crt" --max-time 1 "https://localhost:${PORT}/version" >/dev/null 2>&1; then
    echo "Puente iniciado: https://localhost:${PORT} (127.0.0.1) PID=$PID"
    echo "Log: $LOG_FILE"
    exit 0
  fi
  sleep 0.2
done

echo "El puente no respondió en https://localhost:${PORT}/version. Revise $LOG_FILE"
kill -TERM "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
rm -f "$PID_FILE"
exit 1
