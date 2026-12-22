# Guía de instalación y uso de FlameXSign

FlameXSign es un puente local para que el portal de notificaciones de SCBA use un token ePass2003 mediante PKCS#11 y firme XML o PDF. Implementa los endpoints observados por ese portal; no garantiza compatibilidad con otros sitios ni reemplaza de forma universal a proXSign.

## Requisitos

- Linux x86_64. El instalador automático cubre Debian y Ubuntu con `apt`; otras distribuciones requieren instalación manual.
- Sesión gráfica con `systemd --user`.
- Node.js 20 o posterior, npm, OpenSSL y herramientas NSS (`libnss3-tools`). El instalador puede instalar dependencias de sistema y Node.js 22 LTS.
- Token ePass2003 y controlador Feitian `libcastle.so` instalado por separado. El controlador es propietario y no se distribuye en este repositorio.

## Instalación rápida

No ejecutes el instalador con `sudo`: debe ejecutarse con tu usuario de escritorio.

```bash
git clone https://github.com/ArkFlame/FlameXSign.git
cd FlameXSign
bash install.sh
```

Si el controlador está en una ruta distinta de `~/.local/lib/libcastle.so`, indícala antes de instalar:

```bash
SCBA_BRIDGE_PKCS11="$HOME/ruta/al/libcastle.so" bash install.sh
```

El instalador prepara certificados TLS locales, instala un servicio de usuario y lo inicia. Puede pedir autorización administrativa para instalar paquetes `apt`. Cierra Firefox y otros navegadores antes de empezar.

## Comprobar el servicio y el token

Abre `https://localhost:14972/dashboard` y pulsa **Diagnose** con el token conectado. También puedes ejecutar el diagnóstico desde la copia instalada:

```bash
cd "$HOME/.local/opt/scba-epass-bridge"
scripts/diagnose.sh
```

Comprueba que el endpoint HTTPS local responde:

```bash
curl --cacert "$HOME/.local/opt/scba-epass-bridge/certs/local-ca.crt" \
  https://localhost:14972/version
```

El panel y la verificación usan el certificado local generado por FlameXSign. El instalador intenta agregar su CA a perfiles NSS compatibles. Si el navegador muestra una alerta, revisa que confíe en `certs/local-ca.crt` dentro de la carpeta instalada. Firefox Snap no puede cargar desde su confinamiento el `libcastle.so` del host; el puente accede al token por su cuenta, así que no registres allí el módulo PKCS#11.

## Probar con SCBA

1. Confirma en el panel o en `scripts/diagnose.sh` que el token aparece conectado y verificado.
2. Abre el portal de notificaciones SCBA con un perfil de navegador que confíe en el certificado local.
3. Si el portal pide permiso para acceder a la red local, permite el acceso para ese portal.
4. Usa primero un documento sintético o no sensible. La primera solicitud de firma de cada origen web pide confirmación; revisa el origen antes de aceptarla. Puedes revisar o revocar orígenes desde el panel.

No uses una presentación judicial real como prueba de configuración. Para trámites reales, sigue el procedimiento oficial de SCBA y verifica el documento firmado por separado.

Si SCBA envía un PDF mediante una URL, FlameXSign pide autorización en una ventana local antes de descargarlo. Muestra el nombre del archivo y el origen HTTPS. Cancelar no realiza la descarga; cada destino de redirección vuelve a pedir permiso. Se acepta cualquier origen HTTPS público después de aprobarlo. Se bloquean direcciones locales, privadas, link-local y reservadas, con límites de tiempo y tamaño.

## Instalación manual

En una distribución no cubierta por el instalador automático, instala Node.js 20+, npm, OpenSSL y el controlador PKCS#11 con las instrucciones de tu distribución y de Feitian. Luego:

```bash
git clone https://github.com/ArkFlame/FlameXSign.git
cd FlameXSign
npm ci
scripts/diagnose.sh
scripts/gen-certs.sh
scripts/start.sh
```

Si hace falta, define `SCBA_BRIDGE_PKCS11` con la ruta completa al módulo antes de iniciar. Verifica la salud TLS:

```bash
curl --cacert certs/local-ca.crt https://localhost:14972/version
```

Detén esta instancia manual con `scripts/stop.sh`. Para instalar el servicio persistente de usuario, desde una sesión gráfica ejecuta `scripts/install-service.sh`.

## Solución de problemas

- **No se encuentra el token o el módulo:** instala el controlador Feitian, comprueba la ruta de `libcastle.so` y que tu usuario tenga permiso de lectura; después ejecuta `scripts/diagnose.sh`.
- **El puerto ya está ocupado:** si iniciaste el puente manualmente, usa `scripts/stop.sh`. No finalices procesos desconocidos.
- **Advertencia TLS en el navegador:** confirma que el perfil confía en la CA local y ejecuta `scripts/fix-firefox.sh` con los navegadores cerrados.
- **El servicio no inicia:** consulta `systemctl --user status scba-epass-bridge.service` y `logs/bridge.log` dentro de la carpeta instalada.
- **Falla una firma:** revisa el mensaje del panel, desconecta otros programas que usen el token y repite con datos sintéticos. Nunca compartas el PIN ni documentos privados en un reporte.

## Desinstalar y revertir

Para quitar el servicio y su inicio automático, desde el repositorio ejecuta:

```bash
scripts/uninstall-service.sh
```

Esto no borra el programa instalado, los certificados, el historial de firmas ni el controlador. Para revertir la configuración local, revisa las opciones de `scripts/rollback.sh` y sus indicadores de borrado antes de ejecutarlo; conserva una copia de datos que quieras mantener.

## Seguridad del PIN y del token

El servicio escucha solo en la interfaz local. La clave privada permanece en el token. Por defecto, el PIN puede conservarse en memoria mientras el servicio sigue activo; desactiva el recuerdo del PIN en el panel si prefieres introducirlo en cada operación. El historial puede incluir nombres del titular del certificado: no lo publiques junto con un diagnóstico.

Consulta también el [README en inglés](../README.md), las [notas del protocolo SCBA](PROTOCOL_SCBA.md) y las [instrucciones de seguridad](../SECURITY.md).
