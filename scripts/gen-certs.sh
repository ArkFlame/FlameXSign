#!/usr/bin/env bash
set -euo pipefail
log() { printf '%s %s flamexsign-tls: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" "$2"; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${SCBA_BRIDGE_CERT_DIR:-$ROOT/certs}"
mkdir -p "$CERT_DIR"
chmod 700 "$CERT_DIR"

pubkey_hash_from_cert() {
  openssl x509 -in "$1" -pubkey -noout \
    | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}'
}
pubkey_hash_from_key() {
  openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | sha256sum | awk '{print $1}'
}

CA_OK=0
if [[ -s "$CERT_DIR/local-ca.crt" && -s "$CERT_DIR/local-ca.key" ]] \
  && openssl x509 -in "$CERT_DIR/local-ca.crt" -checkend 0 -noout >/dev/null 2>&1 \
  && openssl pkey -in "$CERT_DIR/local-ca.key" -check -noout >/dev/null 2>&1 \
  && [[ "$(pubkey_hash_from_cert "$CERT_DIR/local-ca.crt")" == "$(pubkey_hash_from_key "$CERT_DIR/local-ca.key")" ]]; then
  CA_OK=1
fi

LEAF_OK=0
if [[ "$CA_OK" -eq 1 && -s "$CERT_DIR/localhost.crt" && -s "$CERT_DIR/localhost.key" ]] \
  && openssl x509 -in "$CERT_DIR/localhost.crt" -checkend 0 -noout >/dev/null 2>&1 \
  && openssl pkey -in "$CERT_DIR/localhost.key" -check -noout >/dev/null 2>&1 \
  && openssl verify -CAfile "$CERT_DIR/local-ca.crt" "$CERT_DIR/localhost.crt" >/dev/null 2>&1 \
  && [[ "$(pubkey_hash_from_cert "$CERT_DIR/localhost.crt")" == "$(pubkey_hash_from_key "$CERT_DIR/localhost.key")" ]] \
  && openssl x509 -in "$CERT_DIR/localhost.crt" -noout -ext subjectAltName 2>/dev/null \
    | grep -q 'IP Address:0:0:0:0:0:0:0:1'; then
  LEAF_OK=1
fi

if [[ "$CA_OK" -eq 1 && "$LEAF_OK" -eq 1 ]]; then
  log INFO "certificados válidos reutilizados en $CERT_DIR"
  openssl x509 -in "$CERT_DIR/localhost.crt" -noout -subject -enddate
  exit 0
fi

umask 077
KEY_TYPE=""
generate_key() {
  local out="$1" label="$2"
  if [[ "${SCBA_TLS_KEY_ALGO:-ec}" == "rsa" ]]; then
    log INFO "generando clave $label RSA-2048 (solicitada; límite 25 s)"
    if timeout 25 openssl genrsa -out "$out" 2048 >/dev/null 2>&1; then
      KEY_TYPE=rsa
      return 0
    fi
  else
    log INFO "generando clave $label EC P-256 (rápida; límite 10 s)"
    if timeout 10 openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out" >/dev/null 2>&1; then
      KEY_TYPE=ec
      return 0
    fi
    rm -f "$out"
    log WARN "EC P-256 no disponible para $label; usando RSA-2048 (límite 25 s)"
    if timeout 25 openssl genrsa -out "$out" 2048 >/dev/null 2>&1; then
      KEY_TYPE=rsa
      return 0
    fi
  fi
  rm -f "$out"
  log ERROR "no se pudo generar la clave $label"
  return 1
}

if [[ "$CA_OK" -ne 1 ]]; then
  generate_key "$CERT_DIR/local-ca.key" "CA" || exit 1
  log INFO "firmando certificado CA"
  if ! timeout 15 openssl req -x509 -new -key "$CERT_DIR/local-ca.key" -sha256 -days 3650 \
    -subj "/C=AR/O=SCBA ePass Bridge Local/CN=SCBA ePass Bridge Local CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$CERT_DIR/local-ca.crt" >/dev/null 2>&1; then
    rm -f "$CERT_DIR/local-ca.key" "$CERT_DIR/local-ca.crt"
    log ERROR "falló la firma del certificado CA o superó 15 s"
    exit 1
  fi
fi

LEAF_KEY_TYPE="rsa"
if [[ "$LEAF_OK" -ne 1 ]]; then
  generate_key "$CERT_DIR/localhost.key" "TLS localhost" || exit 1
  LEAF_KEY_TYPE="$KEY_TYPE"
fi

if [[ "$LEAF_KEY_TYPE" == "ec" ]]; then
  KEY_USAGE="critical,digitalSignature"
else
  KEY_USAGE="critical,digitalSignature,keyEncipherment"
fi
cat > "$CERT_DIR/localhost.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=$KEY_USAGE
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:0:0:0:0:0:0:0:1
EOF
log INFO "creando certificado SAN localhost/IPv4/IPv6 (paso 3/4)"
if ! timeout 10 openssl req -new -key "$CERT_DIR/localhost.key" \
  -subj "/C=AR/O=SCBA ePass Bridge Local/CN=localhost" \
  -out "$CERT_DIR/localhost.csr" >/dev/null 2>&1; then
  rm -f "$CERT_DIR/localhost.csr"
  log ERROR "falló la creación del CSR o superó 10 s"
  exit 1
fi
log INFO "firmando certificado localhost (paso 4/4)"
if ! timeout 15 openssl x509 -req -in "$CERT_DIR/localhost.csr" \
  -CA "$CERT_DIR/local-ca.crt" -CAkey "$CERT_DIR/local-ca.key" \
  -CAcreateserial -out "$CERT_DIR/localhost.crt" -days 825 -sha256 \
  -extfile "$CERT_DIR/localhost.ext" >/dev/null 2>&1; then
  rm -f "$CERT_DIR/localhost.crt" "$CERT_DIR/localhost.csr" "$CERT_DIR/localhost.ext"
  log ERROR "falló la firma del certificado localhost o superó 15 s"
  exit 1
fi
rm -f "$CERT_DIR/localhost.csr" "$CERT_DIR/localhost.ext"
chmod 600 "$CERT_DIR/local-ca.key" "$CERT_DIR/localhost.key"
chmod 644 "$CERT_DIR/local-ca.crt" "$CERT_DIR/localhost.crt"
log INFO "certificados TLS generados en $CERT_DIR"
openssl x509 -in "$CERT_DIR/local-ca.crt" -noout -fingerprint -sha256
openssl x509 -in "$CERT_DIR/localhost.crt" -noout -subject -enddate
