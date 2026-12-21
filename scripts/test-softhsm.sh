#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/scba-bridge-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/tokens"
CONF="$TMP/softhsm2.conf"
printf 'directories.tokendir = %s\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' "$TMP/tokens" > "$CONF"

MODULE="${SOFTHSM2_MODULE:-${SCBA_BRIDGE_PKCS11:-}}"
if [[ -z "$MODULE" ]]; then
  for candidate in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; do
    if [[ -f "$candidate" ]]; then MODULE="$candidate"; break; fi
  done
fi
if [[ -z "$MODULE" || ! -f "$MODULE" ]]; then
  echo "No se encontró libsofthsm2.so. Instale SoftHSM2 o defina SOFTHSM2_MODULE." >&2
  exit 2
fi
SOFTHSM_UTIL="${SOFTHSM2_UTIL:-$(command -v softhsm2-util || true)}"
PKCS11_TOOL="${PKCS11_TOOL:-$(command -v pkcs11-tool || true)}"
if [[ -z "$SOFTHSM_UTIL" || -z "$PKCS11_TOOL" ]]; then
  echo "Se requieren softhsm2-util y pkcs11-tool (paquetes softhsm2 y opensc)." >&2
  exit 2
fi

export SOFTHSM2_CONF="$CONF"
export SCBA_BRIDGE_PKCS11="$MODULE"
TOKEN_LABEL="SCBA-Bridge-Test"
TEST_PIN="1234"
TEST_SO_PIN="123456"

"$SOFTHSM_UTIL" --module "$MODULE" --init-token --free --label "$TOKEN_LABEL" \
  --so-pin "$TEST_SO_PIN" --pin "$TEST_PIN" >/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$ROOT/test/test-key.pem" -out "$TMP/test-key.p8"
"$SOFTHSM_UTIL" --module "$MODULE" --import "$TMP/test-key.p8" --token "$TOKEN_LABEL" \
  --pin "$TEST_PIN" --label "PRUEBA SCBA BRIDGE" --id 01 >/dev/null
"$PKCS11_TOOL" --module "$MODULE" --token-label "$TOKEN_LABEL" --login --pin "$TEST_PIN" \
  --write-object "$ROOT/test/test-cert.der" --type cert --id 01 --label "PRUEBA SCBA BRIDGE" >/dev/null

cd "$ROOT"
npm test
