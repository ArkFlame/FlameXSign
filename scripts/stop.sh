#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PID_FILE="$ROOT/run/bridge.pid"
if [[ ! -f "$PID_FILE" ]]; then
  echo "No hay PID file ($PID_FILE); el puente no parece estar iniciado por scripts/start.sh."
  exit 0
fi
PID="$(cat "$PID_FILE")"
if ! kill -0 "$PID" 2>/dev/null; then
  echo "El proceso $PID no está corriendo; se limpia el PID file."
  rm -f "$PID_FILE"
  exit 0
fi
CMD="$(tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null || true)"
if [[ "$CMD" != *"scba-epass-bridge"* || "$CMD" != *"src/cli.js"* ]]; then
  echo "El PID $PID no corresponde al puente scba-epass-bridge; no se detiene."
  exit 1
fi
kill -TERM "$PID"
for i in $(seq 1 50); do
  if ! kill -0 "$PID" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "Puente detenido (PID $PID)."
    exit 0
  fi
  sleep 0.1
done
echo "El proceso $PID no terminó a tiempo; no se fuerza la parada."
exit 1
