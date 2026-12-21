#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
echo "== Diagnóstico FlameXSign =="
node "$ROOT/src/cli.js" diag
echo
echo "== Proceso y puerto =="
if [[ -f "$ROOT/run/bridge.pid" ]]; then
  PID="$(cat "$ROOT/run/bridge.pid")"
  if kill -0 "$PID" 2>/dev/null; then
    echo "PID $PID activo: $(tr '\0' ' ' < "/proc/$PID/cmdline")"
  else
    echo "PID file obsoleto ($PID no activo)"
  fi
else
  echo "Sin PID file (servicio no iniciado con scripts/start.sh)"
fi
PORT="${SCBA_BRIDGE_PORT:-14972}"
if command -v ss >/dev/null 2>&1; then
  ss -ltnp 2>/dev/null | grep -E "[:.]${PORT}\b" || echo "Puerto ${PORT} no escuchando"
fi
echo
echo "== Salud HTTPS local =="
if [[ -f "$ROOT/certs/local-ca.crt" ]]; then
  curl -fsS --cacert "$ROOT/certs/local-ca.crt" --max-time 2 "https://localhost:${PORT}/version" || echo "Sin respuesta en /version"
else
  echo "Falta certs/local-ca.crt (ejecute scripts/gen-certs.sh)"
fi
echo
echo "== Revisión básica de logs (sin secretos esperados) =="
if [[ -f "$ROOT/logs/bridge.log" ]]; then
  wc -l "$ROOT/logs/bridge.log"
  grep -iE '"pin"|password|privateKey|PRIVATE KEY|serialNumber' "$ROOT/logs/bridge.log" | head -5 || echo "Sin coincidencias sensibles en el log"
else
  echo "Sin log todavía"
fi
