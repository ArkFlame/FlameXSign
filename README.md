# FlameXSign — Puente local de firma SCBA ↔ ePass2003

Proyecto de código abierto de **AkFlame Studios**. Servicio HTTPS local en Node.js que implementa una parte observada del API de
proXSign, utilizada por el portal de SCBA (`https://notificaciones.scba.gov.ar`),
y firma con tokens PKCS#11 (probado con ePass2003/`libcastle.so`). La clave
privada nunca sale del token. **No es una implementación universal de SETCCE**:
cada portal y cada perfil de firma requieren compatibilidad y pruebas propias.

- Escucha solo en loopback: puerto principal `14972` y los aliases
  `41472`, `57214`, `61427` usados por el escaneo proXSign observado.
- Permite CORS desde cualquier origen para facilitar portales y aplicaciones;
  conserva la validación de `Host` y conexión loopback.
- La primera firma aceptada de un origen web exacto lo autoriza para firmas
  automáticas futuras. Se puede revocar desde el panel; apps sin `Origin` siguen
  pidiendo confirmación en cada firma.
- El PIN se recuerda por defecto solo en memoria hasta detener el servicio,
  retirar/cambiar el token o un rechazo.
- No registra PIN, claves, seriales, certificados completos ni documentos.
- Usa documentos sintéticos en todas las pruebas. No presenta escritos reales.

Incluye un panel local de estado/historial y un servicio de usuario opcional.
Estado y límites de compatibilidad: ver [Estado de verificación](#estado-de-verificación).

## Requisitos

- Linux x86_64, Node.js 20 o posterior, npm, OpenSSL y un módulo PKCS#11
  compatible con el token.
- `zenity` recomendado para diálogos visibles; en su ausencia se requiere una
  terminal interactiva para PIN/confirmación.
- Módulo PKCS#11 del token: por defecto
  `~/.local/lib/libcastle.so`, o la ruta indicada en `SCBA_BRIDGE_PKCS11`.
- `openssl` y `curl` para TLS local y diagnóstico. `zenity` es opcional; sin
  `DISPLAY`/zenity el PIN y la confirmación se piden por `/dev/tty`.
- `libnss3-tools` para automatizar el registro PKCS#11 en perfiles
  Firefox no confinados y la base NSS compartida de Brave/Chromium.

## Inicio rápido

```bash
cd FlameXSign
npm ci

# 1. Diagnóstico (no modifica el token ni pide PIN)
scripts/diagnose.sh

# 2. Generar CA/certificado local e iniciar el puente
scripts/gen-certs.sh
scripts/start.sh

# 3. Verificar salud TLS local
curl --cacert certs/local-ca.crt https://localhost:14972/version

# 4. Detener
scripts/stop.sh
```

### Instalación automática y persistente

En Debian/Ubuntu, ejecute desde el proyecto:

```bash
cd /run/media/$USER/KINGSTON/scba-epass-bridge
bash install.sh
```

> **Nota de compatibilidad:** el producto se llama **FlameXSign**, pero la carpeta del USB, el servicio (`scba-epass-bridge.service`) y el directorio de instalación (`~/.local/opt/scba-epass-bridge`) conservan el identificador técnico `scba-epass-bridge` para mantener compatibilidad con instalaciones existentes.

En otro equipo (por ejemplo, la Pavilion), ejecute esos dos comandos desde
una terminal gráfica. No use `./install.sh`: el USB FAT no conserva el bit
ejecutable. El servicio y `node_modules` se instalan en el disco Linux local;
el USB se usa como instalador/traslado.

El instalador pedirá autorización `sudo` solo para instalar paquetes apt
(Node.js/npm, OpenSSL, herramientas NSS, dependencias USB/PCSC, paquetes de
escritorio y compilación nativa). Si Node.js del sistema es anterior a 20,
instala Node.js 22 LTS para el usuario. Después copia una versión persistente a
`~/.local/opt/scba-epass-bridge`, prepara TLS, configura perfiles NSS
accesibles, habilita e inicia el servicio y comprueba los cuatro puertos en
IPv4 e IPv6 y el identificador de compilación. Antes de reemplazar, cierra
Firefox/Brave/Chromium y detiene servicios/procesos anteriores del puente; si
un puerto sigue ocupado por un proceso desconocido, se detiene y lo informa en
vez de matar programas ajenos. Reemplaza el código y dependencias antiguos,
pero conserva la identidad TLS y el historial/preferencias de firma. El paquete
USB de traslado excluye claves TLS y `node_modules`; estos se generan en el
disco Linux de cada equipo (no en la unidad FAT). El driver de Feitian
(`libcastle.so`) debe estar
instalado y legible por el usuario; no se puede sustituir por paquetes apt
genéricos. Si el USB contiene el archivo privado `drivers/libcastle.so`,
`install.sh` lo instala automáticamente. También puede instalarlo con
`bash install-feitian.sh`. El binario se ignora en Git y no debe publicarse.
Para otro path del driver:
`SCBA_BRIDGE_PKCS11=/ruta/libcastle.so bash install.sh`. Si hay un navegador
abierto al comenzar, se cerrará para configurar de forma segura los perfiles
NSS; vuelva a abrirlo al terminar.
Descarga npm y prepara TLS en paralelo; si `package-lock.json` no cambió,
reutiliza `node_modules` y evita la descarga. TLS usa claves EC P-256 (más
rápidas) con respaldo RSA-2048 y un límite total de 60 s. Los certificados
válidos se reutilizan. La verificación de los ocho endpoints es concurrente.
apt intenta instalar con los índices existentes y solo ejecuta `apt-get update`
si falla; las herramientas de compilación se instalan únicamente si npm las
necesita. El servicio HTTPS arranca aunque el token no esté disponible: la
inicialización PKCS#11 es perezosa y el panel muestra el error. El cierre
forzado del servicio tras 3 s evita bloqueos del driver al reiniciar. La
confianza del navegador se configura después de verificar el servicio, con 5 s
por perfil y 20 s totales; si falla, el servicio sigue activo. Al fallar la
verificación, el instalador muestra `systemctl status` y las últimas líneas de
`logs/bridge.log`. El cierre de procesos ignora zombis y solo fuerza procesos
identificados del puente/navegador tras 3 s.

Para instalar como servicio de usuario, iniciar automáticamente al iniciar
sesión, y agregar un icono al área de notificación (entornos X11 compatibles):

```bash
scripts/install-service.sh
```

Panel local: `https://localhost:14972/dashboard`. El navegador debe confiar en
`certs/local-ca.crt`. Para retirar el servicio/autoinicio:
`scripts/uninstall-service.sh`.
El instalador intenta configurar los perfiles NSS si `modutil` está disponible
y los navegadores están cerrados. Si detecta Firefox/Brave abierto, lo deja
intacto y muestra el comando para reintentar después.

El PID queda en `run/bridge.pid` y el log en `logs/bridge.log` (directorios
`0700`). `scripts/stop.sh` solo envía `SIGTERM` si el PID corresponde a
`FlameXSign/src/cli.js`; no fuerza la parada si no coincide.

El dashboard solo se sirve por el puerto principal `14972`. Los tres puertos
adicionales responden al API de compatibilidad proXSign para evitar fallos del
sondeo en navegadores/portales que prueban varios puertos.

### Confianza TLS del navegador

El puente genera una CA local (`certs/local-ca.crt`) y un certificado para
`localhost`, `127.0.0.1` e IPv6 loopback `::1`. Para que el navegador acepte `https://localhost:14972`
sin advertencias, importe `certs/local-ca.crt` como autoridad de certificación
de confianza en el navegador/perfil de prueba (o en el almacén del sistema si
usted lo decide). No se modifica el almacén del sistema automáticamente.
El certificado del puente es independiente del certificado local que instala
proXSign.

Para importar la CA local a perfiles Firefox/Chromium existentes:

```bash
# Cerrar Firefox por completo antes de ejecutar
scripts/fix-firefox.sh
```

El script hace backups e importa `certs/local-ca.crt` como
`SCBA ePass Bridge Local CA`. Solo retira una entrada PKCS#11 de los perfiles
**Snap Firefox**, donde el sandbox no puede usar `libcastle`; no toca los
perfiles de Firefox clásico ni la base compartida de Brave. Para registrar el
módulo en todos los perfiles NSS compatibles, cierre los navegadores y ejecute
`scripts/configure-browser-modules.sh`.

Notas:

- Snap Firefox **no puede** usar `libcastle.so` directamente: el sandbox no
  permite leer `~/.local/lib/libcastle.so` ni abrir `/dev/bus/usb` en
  lectura/escritura. No agregue el módulo en Firefox; el puente es el único
  proceso que habla con el token.
- Firefox puede mostrar un aviso de **acceso a red local** cuando SCBA consulta
  `https://localhost:14972`; permita el acceso si aparece.
- En Linux, Brave/Chromium comparte la base NSS `~/.pki/nssdb`; el script de
  configuración agrega allí `libcastle` para que un navegador Chromium-based
  instalado sin sandbox pueda ver el token. Si Brave se instala como Snap,
  puede tener las mismas restricciones de acceso que Firefox Snap.

Para regenerar certificados locales (por ejemplo si expiran o cambian):

```bash
rm -f certs/local-ca.* certs/localhost.*
scripts/gen-certs.sh
```

## Uso con SCBA (prueba manual, documento sintético)

1. Conecte el ePass2003. Confirme que `lsusb` muestre `096e:...` y que no haya
   otro proceso usando el token (`pcscd`, proXSign, otro puente). `libcastle`
   puede hablar USB directamente y no tolera clientes concurrentes.
2. Verifique el token real:

   ```bash
   scripts/diagnose.sh
   # Debe mostrar "tokenStatus": "verified", "tokenPresent": true,
   # y el certificado en "certificatesVisibleWithoutPin".
   node src/cli.js list-certs
   ```

   Si `diag` muestra `tokenStatus: "error"`, revise el detalle
   `tokenInfoError`/`pkcs11Error`; no inicie firmas.
3. Inicie el puente con `scripts/start.sh`.
4. Abra el portal SCBA en el navegador con el perfil que confía en la CA local,
   inicie sesión según el mecanismo oficial disponible y firme **solo un
   documento sintético de prueba**. No envíe una presentación judicial real.
5. La primera firma desde cada origen muestra una confirmación detallada. Si la
   aceptas, autorizas permanentemente ese origen exacto para firmar sin más
   avisos. Revisa y revoca orígenes desde el panel si cambia tu confianza.
6. **Recordar PIN durante esta ejecución** viene activado. Puede desactivarlo
   en `https://localhost:14972/dashboard`; esto no persiste el PIN.
7. Si el portal muestra error, revise `logs/bridge.log`: los eventos
   `sign_ok`, `sign_failed`, `sign_cancelled`, `request_rejected_*` no contienen
   PIN ni documentos completos.

### Prueba directa del puente (sin SCBA)

Con el token conectado y el puente iniciado:

```bash
# Listar certificados visibles (puede requerir PIN según el token)
node src/cli.js list-certs --login

# Firmar un XML sintético usando el certHash que muestre list-certs
# (ver test/bridge.test.js para el payload exacto de /signXML y /signPDF)
```

Los endpoints y payloads observados están documentados en
[`docs/PROTOCOL_SCBA.md`](docs/PROTOCOL_SCBA.md), con etiquetas
**[observado]**, **[derivado]** y **[asumido]**.

## Configuración

Variables de entorno opcionales:

| Variable | Valor por defecto | Uso |
|---|---|---|
| `SCBA_BRIDGE_PORT` | `14972` | Puerto principal; los aliases proXSign se habilitan cuando se usa el valor por defecto |
| `SCBA_BRIDGE_PKCS11` | `~/.local/lib/libcastle.so` | Ruta del módulo PKCS#11 |
| `SCBA_BRIDGE_FILE_ORIGINS` | `https://notificaciones.scba.gov.ar` | Orígenes HTTPS permitidos para descargar PDF remoto (`contentType: "files"`) |
| `SCBA_BRIDGE_ALLOW_REMOTE_PDF` | `1` | `0` deshabilita la descarga remota de PDF |
| `SCBA_BRIDGE_ALLOW_SOLE_CERT_FALLBACK` | `1` | Si el `certHash` no coincide y hay un único cert con clave, permite usarlo avisando en la confirmación; `0` lo deshabilita |
| `DISPLAY` | — | Necesario para diálogos `zenity`; si no, se usa `/dev/tty` |
| `SCBA_BRIDGE_ECHO` | `1` (CLI) / `0` (`start.sh`) | `0` evita duplicar eventos del log en stdout cuando `start.sh` redirige stdout al mismo archivo |

`scripts/start.sh` fija `DISPLAY=:0` si no está definido para permitir los
diálogos desde el navegador.

## Diagnóstico

```bash
scripts/diagnose.sh
```

Muestra:

- versión de Node/OpenSSL/Koffi, ruta y existencia del módulo PKCS#11;
- puerto libre, certificado TLS y su huella;
- slots PKCS#11 y, solo si `C_GetTokenInfo` tuvo éxito, `tokenPresent: true`
  y `tokenStatus: "verified"`; si el slot aparece pero `C_GetTokenInfo` falla,
  informa `tokenStatus: "error"` y el CKR (nunca declara listo un token no
  verificado);
- mecanismos relevantes (`CKM_RSA_PKCS`, `CKM_SHA256_RSA_PKCS`,
  `CKM_SHA256_RSA_PKCS_PSS`, `CKM_RSA_X_509`) y certificados visibles sin PIN;
- proceso/puerto en escucha, salud HTTPS local y revisión básica de secretos
  en el log.

Comandos directos:

```bash
node src/cli.js diag
node src/cli.js list-certs [--login]
node src/cli.js verify-xml --file firmado.xml
node src/cli.js verify-pdf --file firmado.pdf
node src/cli.js serve
```

`diag` no pide PIN y no modifica el token. No ejecute `pkcs11-tool --test`
como criterio de funcionamiento: en libcastle puede fallar en
`C_DigestInit → CKR_GENERAL_ERROR` aunque la firma funcione.

## Pruebas automatizadas (SoftHSM)

La suite usa un token de prueba SoftHSM, nunca el ePass real ni el PIN real:

```bash
scripts/test-softhsm.sh
```

El script crea un token SoftHSM temporal y lo borra al terminar. Requiere
`softhsm2`, `opensc` y `openssl`; para usar rutas no estándar se pueden definir
`SOFTHSM2_MODULE`, `SOFTHSM2_UTIL` y `PKCS11_TOOL`. La clave/certificado del
fixture son sintéticos y se usan exclusivamente para pruebas.

Cubre: `/version`, CORS/PNA abierto, rechazo de Host y Content-Type,
`/updateLicense` con `text/plain` y sin `Content-Type`, `/selectCertificate`,
`/signXML` y `/signPDF` con payloads SCBA, verificación XMLDSig, CMS/PAdES con
parser propio y `openssl cms -verify`, descarga remota restringida (HTTPS,
origen exacto, redirecciones solo mismo origen, tamaño, magic PDF), `diag` con
`C_GetTokenInfo` verificado y escaneo de secretos en logs.

## Seguridad y manejo de secretos

- Enlace exclusivo a loopback IPv4 `127.0.0.1` e IPv6 `::1`; conexiones no
  loopback rechazadas.
- `localhost` suele resolver primero a `::1` en Firefox; por eso cada puerto
  atiende ambas interfaces loopback y el certificado TLS incluye las dos IP.
- `Host` limitado a `localhost`, `127.0.0.1`, `[::1]` con el puerto exacto.
- CORS admite cualquier `Origin` (también `null`) y clientes nativos sin `Origin`.
  Para solicitudes con `Origin` se refleja el valor y se habilitan credenciales;
  PNA responde a preflights de acceso a red local.
- La confianza para firma se guarda solo tras aceptar la primera firma de un
  origen HTTP(S) exacto; se puede revocar en el panel. Sin un origen web exacto
  no se concede autorización persistente.
- Cuerpo máximo 64 MiB; se rechazan formularios/multipart y JSON inválido.
- PIN solicitado de forma interactiva la primera vez. La caché en memoria está
  activada por defecto, ligada al token; nunca se escribe en disco/log y se
  borra ante retirada/fallo/parada. Puede desactivarse en el panel.
- El log omite campos sensibles (`pin`, `serialNumber`, `bytes`, `token`,
  `signature`, etc.) y solo registra prefijos de hash de documento/certificado.
- Para un origen aún no autorizado, la confirmación aparece antes de `C_Sign`;
  cancelarla devuelve error `-6` sin firmar. Un origen previamente aceptado
  puede firmar automáticamente hasta que se revoque.
- Descarga de PDF remoto: solo HTTPS, origen exacto en allowlist, sin
  credenciales, redirecciones revalidadas y máximo 3, sin cookies, límite de
  tamaño, contenido debe iniciar con `%PDF-`.
- No se modifican permisos USB globales ni el almacén de confianza del sistema.
- No se descompilan, parchean ni alteran binarios SETCCE; `updateLicense` es un
  no-op de compatibilidad y no se usa licencia SETCCE.

## Firma y verificaciones criptográficas

- **XML**: XMLDSig envolvente con `xml-crypto`; C14N inclusiva por defecto,
  transformada enveloped, SHA-256/384/512, certificado X.509 en `KeyInfo`.
  La firma de `SignedInfo` se delega al token.
- **PDF**: se agrega placeholder PAdES detached con
  `@signpdf/placeholder-pdf-lib` y se construye un CMS `SignedData` detached
  con atributos firmados `contentType`, `messageDigest`, `signingTime` y
  `signingCertificateV2`; el hash y la firma RSA se hacen en el token.
- **PKCS#11**: preferencia `CKM_SHA256_RSA_PKCS` (u homólogo según hash);
  fallback a `CKM_RSA_PKCS` con `DigestInfo` en software si el mecanismo
  combinado falla; PSS intenta `CKM_*_RSA_PKCS_PSS` y luego EMSA-PSS RFC 8017
  con `CKM_RSA_X_509`. Toda firma se verifica de forma independiente con la
  clave pública del certificado antes de devolverla.
- **Verificación**: `verify-xml`, `verify-pdf` y la suite usan el certificado
  público embebido; PDF además se verifica con `openssl cms -verify`.

## Rollback

```bash
scripts/rollback.sh                 # solo detiene el servicio
scripts/rollback.sh --restore-setcce # restaura ~/.config/SETCCE/proxsign.conf desde backup
scripts/rollback.sh --remove-nss     # quita el módulo libcastle de NSS si estaba registrado
scripts/rollback.sh --purge          # borra certs/, run/ y logs/ del puente
scripts/rollback.sh --all            # todo lo anterior
```

No se borran automáticamente `~/.local/lib/libcastle.so`, sus backups ni la
copia raíz `/usr/lib/libcastle.so`.

## Panel, PIN en memoria e historial

El panel local ofrece estado de servicio/token, conteo de certificados y los
últimos 100 eventos de firma. Los registros guardan tipo, resultado, fecha,
tamaño, prefijo corto del SHA-256, certificado y duración; nunca guardan el
contenido, la firma CMS/XML ni el PIN. El archivo JSONL queda en `data/` con
permisos de usuario (`0700`/`0600`). El historial puede contener nombres de
titulares del certificado; revise y borre `data/signatures.jsonl` antes de
compartir diagnósticos o publicar artefactos.

La opción **Recordar PIN durante esta ejecución** está activada por defecto.
El PIN correcto queda solo en memoria del proceso,
ligado al serial interno del token; se borra ante retirada/cambio, PIN rechazado
o parada/reinicio. No se persiste ni se incluye en logs. Los orígenes web
autorizados tras su primera aceptación pueden firmar sin confirmaciones
posteriores; revoque su confianza desde el panel. Si el usuario no desea mantener un
secreto en la memoria del proceso, deje la opción desactivada.

## Compatibilidad y límites

El puente implementa endpoints observados de proXSign (`/version`,
`/updateLicense`, `/selectCertificate`, `/signXML`, `/signPDF`) y los formatos
de firma XMLDSig/PAdES implementados aquí. `updateLicense` es un no-op de
compatibilidad: no verifica, copia ni modifica licencias SETCCE. Esto **no
reemplaza todo SETCCE ni garantiza soporte universal** para otros portales,
protocolos, certificados, lectores, algoritmos, formatos XML/PDF o políticas de
firma. CORS no valida compatibilidad ni seguridad del protocolo; valide cada
integración con sus responsables antes de uso real.

## Seguridad

- Solo loopback (`127.0.0.1` y `::1`), TLS local y comprobación de Host; CORS está
  abierto para cualquier origen por decisión del usuario.
- Una primera firma aceptada autoriza permanentemente el origen HTTP(S) exacto
  para firmas posteriores sin prompt; revoca orígenes desde el panel.
- La clave privada permanece en el token; PIN y firma operan en sesiones
  PKCS#11. Nunca enviar PIN por argumentos, variables de entorno o HTTP.
- La primera firma de un origen requiere confirmación visible y autoriza las
  siguientes; las apps sin origen siguen confirmando cada vez. La caché de PIN
  es volátil por defecto y puede desactivarse desde el panel.
- No habilite la descarga de PDF remoto ni agregue orígenes a la allowlist sin
  entender el riesgo. Los orígenes deben ser HTTPS exactos.
- No cambie permisos USB globales ni use clientes PKCS#11 concurrentes si el
  módulo/token requiere acceso exclusivo.
- El software no se conecta a un servicio remoto ni hace telemetría.

Reporte vulnerabilidades en privado; ver [SECURITY.md](SECURITY.md).

## Repositorio y publicación

El repositorio Git local ya está preparado con la rama `main`. No se configuró ningún remoto ni se publicó nada. Para subirlo a GitHub:

```bash
git remote add origin https://github.com/<usuario>/<repositorio>.git
git push -u origin main
```

El binario propietario `drivers/libcastle.so` y los certificados/claves locales quedan excluidos del repositorio; ver [drivers/README.md](drivers/README.md).

## Licencia

MIT © 2026 AkFlame Studios (FlameXSign contributors). Ver [LICENSE](LICENSE). El usuario debe cumplir las condiciones del fabricante del token, el módulo PKCS#11 y el portal de destino.
