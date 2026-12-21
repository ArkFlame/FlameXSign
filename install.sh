#!/usr/bin/env bash
set -Eeuo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${SCBA_INSTALL_DIR:-$HOME/.local/opt/scba-epass-bridge}"
PKCS11_MODULE="${SCBA_BRIDGE_PKCS11:-$HOME/.local/lib/libcastle.so}"

log() { printf '%s %s flamexsign-install[%s]: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$1" "$$" "$2"; }
say() { log INFO "$*"; }
fail() { log ERROR "$*"; [[ -z "${OLD_INSTALL:-}" || ! -e "${OLD_INSTALL:-}" ]] || log WARN "copia anterior conservada en $OLD_INSTALL"; exit 1; }
diagnose_service() {
  log ERROR "diagnóstico del servicio"
  systemctl --user status scba-epass-bridge.service --no-pager -l >&2 2>&1 || true
  if [[ -f "$INSTALL_DIR/logs/bridge.log" ]]; then
    log ERROR "últimas líneas de $INSTALL_DIR/logs/bridge.log"
    tail -n 40 "$INSTALL_DIR/logs/bridge.log" >&2 || true
  fi
  if command -v journalctl >/dev/null 2>&1; then
    log ERROR "últimas líneas del journal"
    journalctl --user -u scba-epass-bridge.service -n 30 --no-pager >&2 || true
  fi
}

[[ "$(uname -s)" == Linux ]] || fail "Este instalador requiere Linux."
(( EUID != 0 )) || fail "No ejecute el instalador con sudo. Ejecute 'bash install.sh' como usuario; el script pedirá sudo solo para apt."

if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-query >/dev/null 2>&1; then
  fail "Este instalador automático requiere una distribución Debian/Ubuntu con apt."
fi

node_major() {
  if command -v node >/dev/null 2>&1; then
    node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || echo 0
  else
    echo 0
  fi
}

# Install the desktop, NSS and TLS packages before npm is run. Native build
# tools are installed only if npm actually needs to compile a module.
APT_PACKAGES=(
  ca-certificates curl openssl python3 python3-gi
  gir1.2-gtk-3.0 zenity libnss3-tools libpcsclite1 libusb-1.0-0
  tar procps
)
if ! python3 -c 'import gi, cairo' >/dev/null 2>&1; then
  APT_PACKAGES+=(python3-gi-cairo)
fi
MISSING_APT=()
for package in "${APT_PACKAGES[@]}"; do
  if ! dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed'; then
    MISSING_APT+=("$package")
  fi
done
APT_RUNNER=()
APT_OPTS=(-y --no-install-recommends -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o DPkg::Lock::Timeout=30)
apt_runner_ready() {
  ((${#APT_RUNNER[@]} > 0)) && return 0
  if [[ -t 0 ]] && command -v sudo >/dev/null 2>&1; then
    APT_RUNNER=(sudo)
  elif command -v pkexec >/dev/null 2>&1; then
    APT_RUNNER=(pkexec)
  else
    return 1
  fi
}
run_apt() {
  apt_runner_ready || return 1
  "${APT_RUNNER[@]}" env DEBIAN_FRONTEND=noninteractive apt-get "$@"
}
if ((${#MISSING_APT[@]} > 0)); then
  say "Instalando paquetes Debian/Ubuntu: ${MISSING_APT[*]}"
  apt_runner_ready \
    || fail "Faltan paquetes apt (${MISSING_APT[*]}) y no hay sudo/pkexec interactivo para instalarlos."
  # Try the existing indexes first; only refresh them if that install fails.
  if ! run_apt install "${APT_OPTS[@]}" "${MISSING_APT[@]}"; then
    say "Actualizando índices apt y reintentando"
    run_apt update -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 \
      || fail "apt-get update falló; revise la conexión o los repositorios."
    run_apt install "${APT_OPTS[@]}" "${MISSING_APT[@]}" \
      || fail "No se pudieron instalar las dependencias apt."
  fi
fi

NODE_MAJOR="$(node_major)"
if (( NODE_MAJOR < 20 )) || ! command -v npm >/dev/null 2>&1; then
  say "Node.js 20+ no está disponible; instalando Node.js 22 LTS en el usuario"
  command -v curl >/dev/null 2>&1 || fail "Hace falta curl para instalar Node.js 22 LTS."
  NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  if [[ ! -s "$NVM_DIR/nvm.sh" ]]; then
    curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh \
      | PROFILE=/dev/null NVM_DIR="$NVM_DIR" bash \
      || fail "No se pudo instalar nvm. Compruebe la conexión HTTPS a raw.githubusercontent.com."
  fi
  [[ -s "$NVM_DIR/nvm.sh" ]] || fail "nvm no quedó instalado en $NVM_DIR."
  # shellcheck disable=SC1090
  . "$NVM_DIR/nvm.sh"
  nvm install 22 || fail "nvm no pudo instalar Node.js 22 LTS."
  nvm use 22 >/dev/null
  export PATH
  NODE_MAJOR="$(node_major)"
fi
(( NODE_MAJOR >= 20 )) || fail "Se requiere Node.js 20 o posterior; versión activa: $(command -v node || echo ausente) ($(node --version 2>/dev/null || echo no disponible))."
for command_name in node npm tar openssl systemctl python3 curl timeout; do
  command -v "$command_name" >/dev/null 2>&1 || fail "Aún falta '$command_name' después de instalar dependencias apt."
done
if [[ ! -r "$PKCS11_MODULE" && -r "$SOURCE_DIR/drivers/libcastle.so" ]]; then
  echo "Instalando el driver Feitian privado incluido en este USB..."
  SCBA_FEITIAN_SOURCE="$SOURCE_DIR/drivers/libcastle.so" \
    SCBA_BRIDGE_PKCS11="$PKCS11_MODULE" bash "$SOURCE_DIR/install-feitian.sh"
fi
[[ -f "$PKCS11_MODULE" ]] || fail "No se encontró libcastle: $PKCS11_MODULE. Instale primero el driver ePass2003 con bash install-feitian.sh."
[[ -r "$PKCS11_MODULE" ]] || fail "Permiso denegado al leer $PKCS11_MODULE (OS error 13). Revise propietario/permisos del driver; el usuario actual necesita permiso de lectura."
systemctl --user show-environment >/dev/null 2>&1 || fail "No hay una sesión systemd --user disponible. Inicie sesión gráfica y vuelva a ejecutar."

INSTALL_DIR="$(realpath -m "$INSTALL_DIR")"
SOURCE_DIR="$(realpath "$SOURCE_DIR")"
[[ "$INSTALL_DIR" != "$SOURCE_DIR" && "$INSTALL_DIR" != "/" && "$INSTALL_DIR" != "$HOME" ]] \
  || fail "SCBA_INSTALL_DIR no puede ser la carpeta fuente, / ni tu HOME."

say "Preparando el código nuevo en $INSTALL_DIR"
mkdir -p "$(dirname "$INSTALL_DIR")"
STAGING="${INSTALL_DIR}.new.$$"
OLD_INSTALL="${INSTALL_DIR}.old.$$"
[[ ! -e "$STAGING" && ! -e "$OLD_INSTALL" ]] || fail "Ya existe una carpeta temporal de instalación."
mkdir -m 700 "$STAGING"
NPM_LOG="$(mktemp "${TMPDIR:-/tmp}/scba-npm.XXXXXX")"
TLS_LOG="$(mktemp "${TMPDIR:-/tmp}/scba-tls.XXXXXX")"
NPM_PID=""
TLS_PID=""
cleanup_stage() {
  [[ -z "$NPM_PID" ]] || kill "$NPM_PID" 2>/dev/null || true
  [[ -z "$TLS_PID" ]] || kill "$TLS_PID" 2>/dev/null || true
  rm -rf -- "$STAGING"
  rm -f -- "$NPM_LOG" "$TLS_LOG"
}
trap cleanup_stage EXIT INT TERM
# Build a fresh code tree. Preserve only user TLS identity and bridge data;
# stale source files, old dependencies, logs, and PID state are not retained.
tar -C "$SOURCE_DIR" \
  --exclude='./node_modules' --exclude='./.git' --exclude='./certs/*' \
  --exclude='./run/*' --exclude='./logs/*' --exclude='./data/*' \
  --exclude='./test/tokens' --exclude='./test/softhsm2.conf' \
  -cf - . | tar -C "$STAGING" -xf -
chmod 700 "$STAGING"
chmod 700 "$STAGING"/install.sh "$STAGING"/scripts/*.sh

if [[ -d "$INSTALL_DIR/certs" ]]; then
  mkdir -p "$STAGING/certs"
  cp -a "$INSTALL_DIR/certs/." "$STAGING/certs/"
fi

DEPS_HASH="$(sha256sum "$SOURCE_DIR/package-lock.json" | awk '{print $1}')-node$(node_major)"
DEPS_REUSED=0
if [[ -d "$INSTALL_DIR/node_modules" && -f "$INSTALL_DIR/.scba-deps-hash" ]] \
  && [[ "$(cat "$INSTALL_DIR/.scba-deps-hash" 2>/dev/null)" == "$DEPS_HASH" ]] \
  && (cd "$INSTALL_DIR" && npm ls --omit=dev --depth=0 >/dev/null 2>&1); then
  log INFO "reutilizando node_modules existentes (package-lock sin cambios)"
  if cp -al "$INSTALL_DIR/node_modules" "$STAGING/node_modules" 2>/dev/null \
    || cp -a "$INSTALL_DIR/node_modules" "$STAGING/node_modules" 2>/dev/null; then
    DEPS_REUSED=1
  else
    rm -rf -- "$STAGING/node_modules"
    log WARN "no se pudieron reutilizar node_modules; se reinstalarán"
  fi
fi

say "Preparando dependencias npm y TLS en paralelo"
if (( DEPS_REUSED == 0 )); then
  (
    set -o pipefail
    cd "$STAGING"
    npm_config_fetch_retries=3 npm_config_fetch_retry_mintimeout=500 \
      npm_config_fetch_retry_maxtimeout=10000 npm_config_fetch_timeout=60000 \
      npm ci --omit=dev --no-audit --no-fund --prefer-offline --progress=false \
      --loglevel=error 2>&1 | tee "$NPM_LOG"
  ) &
  NPM_PID=$!
else
  printf 'dependencias reutilizadas\n' > "$NPM_LOG"
  NPM_STATUS=0
fi
(
  set -o pipefail
  timeout 60 "$STAGING/scripts/gen-certs.sh" 2>&1 | tee "$TLS_LOG"
) &
TLS_PID=$!

set +e
if [[ -n "$NPM_PID" ]]; then
  wait "$NPM_PID"
  NPM_STATUS=$?
  NPM_PID=""
fi
wait "$TLS_PID"
TLS_STATUS=$?
TLS_PID=""
set -e
if (( NPM_STATUS != 0 )); then
  if grep -qiE 'gyp|node-gyp|koffi.*(build|prebuild)|make: \*\*\*' "$NPM_LOG" \
    && ! dpkg-query -W -f='${Status}' build-essential 2>/dev/null | grep -q 'install ok installed'; then
    log WARN "npm necesita compilar koffi; instalando build-essential y reintentando una vez"
    run_apt install "${APT_OPTS[@]}" build-essential || true
    if ( cd "$STAGING" && npm ci --omit=dev --no-audit --no-fund --prefer-offline \
      --progress=false --loglevel=error 2>&1 | tee "$NPM_LOG" ); then
      NPM_STATUS=0
    else
      NPM_STATUS=1
    fi
  fi
fi
if (( NPM_STATUS != 0 || TLS_STATUS != 0 )); then
  (( NPM_STATUS == 0 )) || { echo "npm ci falló (código $NPM_STATUS):" >&2; tail -n 25 "$NPM_LOG" >&2; }
  (( TLS_STATUS == 0 )) || { echo "TLS falló o superó el límite total de 60 s:" >&2; tail -n 25 "$TLS_LOG" >&2; }
  fail "La preparación paralela falló; la instalación anterior sigue intacta y activa."
fi
printf '%s\n' "$DEPS_HASH" > "$STAGING/.scba-deps-hash"

say "Cerrando navegadores y retirando instancias/unidades viejas"
SCBA_INSTALL_DIR="$INSTALL_DIR" bash "$SOURCE_DIR/scripts/cleanup-before-install.sh"

# Freeze the previous service before copying state, so the signature history
# cannot be truncated by a write racing with the clean replacement. TLS was
# copied/read and prepared in the staging tree before stopping the old service.
for state_dir in data; do
  if [[ -d "$INSTALL_DIR/$state_dir" ]]; then
    mkdir -p "$STAGING/$state_dir"
    cp -a "$INSTALL_DIR/$state_dir/." "$STAGING/$state_dir/"
  fi
done

say "Reemplazando completamente el código viejo"
if [[ -e "$INSTALL_DIR" ]]; then mv "$INSTALL_DIR" "$OLD_INSTALL"; fi
if ! mv "$STAGING" "$INSTALL_DIR"; then
  [[ ! -e "$OLD_INSTALL" ]] || mv "$OLD_INSTALL" "$INSTALL_DIR"
  fail "No se pudo activar el árbol nuevo; se restauró la instalación anterior."
fi
trap - EXIT INT TERM
rm -f -- "$NPM_LOG" "$TLS_LOG"
mkdir -p "$INSTALL_DIR/run" "$INSTALL_DIR/logs" "$INSTALL_DIR/data"
chmod 700 "$INSTALL_DIR" "$INSTALL_DIR/run" "$INSTALL_DIR/logs" "$INSTALL_DIR/data"

say "Instalando e iniciando el servicio"
SCBA_BRIDGE_PKCS11="$PKCS11_MODULE" SCBA_SKIP_CERTS=1 SCBA_SKIP_BROWSER_SETUP=1 \
  "$INSTALL_DIR/scripts/install-service.sh"

say "Verificando servicio y puertos"
for attempt in {1..20}; do
  systemctl --user is-active --quiet scba-epass-bridge.service && break
  sleep 0.25
done
if ! systemctl --user is-active --quiet scba-epass-bridge.service; then
  diagnose_service
  fail "El servicio no quedó activo; consulte: journalctl --user -u scba-epass-bridge.service"
fi
EXPECTED_BUILD_ID="$(sha256sum "$INSTALL_DIR/src/server.js" | awk '{print $1}')"
VERIFY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/scba-verify.XXXXXX")"
VERIFY_PIDS=()
for family in 4 6; do
  for port in 14972 41472 57214 61427; do
    (
      actual_build_id=""
      for attempt in {1..15}; do
        headers="$(curl "-$family" --fail --silent --max-time 1.5 --connect-timeout 1 \
          --cacert "$INSTALL_DIR/certs/local-ca.crt" -D - -o /dev/null \
          "https://localhost:$port/version" 2>/dev/null || true)"
        actual_build_id="$(awk 'tolower($1) == "x-scba-bridge-build:" { gsub("\r", "", $2); print $2 }' <<<"$headers")"
        [[ "$actual_build_id" == "$EXPECTED_BUILD_ID" ]] && break
        sleep 0.2
      done
      if [[ "$actual_build_id" == "$EXPECTED_BUILD_ID" ]]; then
        printf 'OK %s %s %s\n' "$family" "$port" "$actual_build_id" > "$VERIFY_DIR/$family-$port"
      else
        printf 'FAIL %s %s %s\n' "$family" "$port" "${actual_build_id:-sin respuesta}" > "$VERIFY_DIR/$family-$port"
      fi
    ) &
    VERIFY_PIDS+=($!)
  done
done
for pid in "${VERIFY_PIDS[@]}"; do wait "$pid" || true; done
VERIFY_FAILED=0
for result in "$VERIFY_DIR"/*; do
  read -r status family port actual_build_id < "$result"
  if [[ "$status" == OK ]]; then
    echo "IPv$family puerto $port: compilación correcta ($actual_build_id)"
  else
    echo "IPv$family puerto $port: ERROR ($actual_build_id)" >&2
    VERIFY_FAILED=1
  fi
done
rm -rf -- "$VERIFY_DIR"
if (( VERIFY_FAILED != 0 )); then
  diagnose_service
  fail "Uno o más endpoints no ejecutan esta compilación ($EXPECTED_BUILD_ID). Revise: journalctl --user -u scba-epass-bridge.service"
fi

say "Configurando confianza del navegador"
if ! timeout 30 env SCBA_BRIDGE_PKCS11="$PKCS11_MODULE" "$INSTALL_DIR/scripts/configure-browser-modules.sh"; then
  log WARN "no se pudo importar la CA en todos los perfiles; el servicio sigue activo"
  log INFO "reintento manual: SCBA_BRIDGE_PKCS11='$PKCS11_MODULE' '$INSTALL_DIR/scripts/configure-browser-modules.sh'"
fi

if [[ -n "${DISPLAY:-}" ]] && command -v python3 >/dev/null 2>&1 \
  && ! pgrep -f -- "$INSTALL_DIR/scripts/tray.py" >/dev/null 2>&1; then
  STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/scba-epass-bridge"
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR"
  nohup python3 "$INSTALL_DIR/scripts/tray.py" >>"$STATE_DIR/tray.log" 2>&1 </dev/null &
fi
if [[ -e "$OLD_INSTALL" ]]; then
  log INFO "eliminando la instalación anterior en segundo plano"
  nohup rm -rf -- "$OLD_INSTALL" >/dev/null 2>&1 &
fi
echo "Instalación completa y servicio activo."
echo "Panel: https://localhost:14972/dashboard"
echo "Desinstalar: $INSTALL_DIR/scripts/uninstall-service.sh"
