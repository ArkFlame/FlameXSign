# Protocolo SCBA ↔ proXSign

Fecha de observación: 2026-12-20.
Fuentes públicas: portal SCBA (`https://notificaciones.scba.gov.ar`), scripts JS
servidos por el portal y demos públicos de SETCCE. No se descompilaron ni
alteraron binarios SETCCE, no se eludió licencia alguna y no se enviaron
presentaciones reales.

Etiquetas usadas en este documento:

- **[observado]**: visto directamente en HTML/JS público de SCBA, en demos
  públicos de SETCCE o en el servidor local de proXSign.
- **[derivado]**: consecuencia directa del código observado, sin ejecutar una
  presentación real.
- **[asumido]**: hipótesis de compatibilidad que requiere prueba en el entorno
  oficial; no debe reportarse como funcionando hasta verificarla.

## Portal y cliente

- **[observado]** Portal: `https://notificaciones.scba.gov.ar`.
- **[observado]** Scripts públicos cargados por el portal:
  - `/Scripts/proXSign.js` (envoltorio SCBA; funciones `Sign`, `SignV2`,
    `SignPdf`, `SignPdfV2`, `SignToken`, `SignTokenAsync`, `enviarToken`,
    `requiereActualizar`).
  - `/Scripts/proXSign.min.js` (API oficial proXSign JS versión `2.32`).
  - `/Scripts/FuncionesFirmaTextoyAdjuntos.js` (flujo de firma de adjuntos,
    intercambio de token y subida).
- **[observado]** La API oficial proXSign JS declara `js_version: "2.32"`.
- **[observado]** `proXSign.initialize()` prueba primero los puertos
  `14972, 41472, 57214, 61427` (navegadores modernos; IE ≤ 9 prueba 2) y
  también mapea `13000-13099`. El primer puerto es `14972`.
- **[observado]** El identificador esperado en `/version` es
  `f8e5f470-bcff-4c50-8fd6-ccfa2fea12d6`.
- **[observado]** SCBA consulta `POST /VerificarVersionProXSign.aspx` con
  `version`, `sitio`, `plataforma` y busca `actualizada`/`requerida` en la
  respuesta. Pruebas contra el endpoint público indicaron que `2.2.13.38`,
  `2.2.13`, `2.2.14`, `2.32` y `3.0.0` se aceptan como actualizados;
  `1.2.24` exige actualización. El puente informa `2.2.13.38`.

## Transporte local

- **[observado]** `proXSign.min.js` usa `XMLHttpRequest` directo:
  `d.open(method, good_port + path, true); d.send(JSON.stringify(body));`
  sin `setRequestHeader`. El navegador etiqueta el cuerpo como
  `text/plain;charset=UTF-8` (o sin `Content-Type` según el motor).
  El puente acepta `text/plain*`, `application/json*` o ausencia de
  `Content-Type`; rechaza formularios/multipart con HTTP 415.
- **[observado]** Solo considera éxito HTTP 200 y parsea la respuesta como JSON.
- **[observado]** Errores funcionales se devuelven como HTTP 200 con
  `{"error": <código>, "errorMessage": "..."}`.
- **[derivado]** El servicio debe escuchar solo en loopback (`127.0.0.1` y
  `::1`) con TLS local; Firefox puede resolver `localhost` a `::1` primero.
  El certificado local incluye SAN para localhost y ambas IP loopback.
- **[observado]** En SCBA el origen de página es
  `https://notificaciones.scba.gov.ar`. El puente admite CORS desde cualquier
  origen para permitir otros portales y aplicaciones.
- **[observado]** `proXSign.js` envía `Origin` automáticamente al hacer XHR
  cross-origin. El puente valida `Host` (`localhost`, `127.0.0.1`, `[::1]` y
  puerto exacto) y dirección remota loopback. No se filtra `Origin` con una
  allowlist; las comprobaciones CORS no sustituyen estos límites de red.
- **[observado]** CORS refleja cualquier `Origin` recibido y admite credenciales;
  para clientes sin `Origin` usa `*`. Los preflights admiten los encabezados
  solicitados y PNA cuando envían `Access-Control-Request-Private-Network: true`.
- Tras aceptar una firma desde un origen HTTP(S) exacto, ese origen queda
  autorizado para firmas automáticas futuras; se puede revocar desde el panel.
  Las solicitudes sin origen identificable siguen requiriendo confirmación.

## Endpoints

| Método | Ruta | Uso | Estado |
|---|---|---|---|
| GET | `/version?<ts>` | Identificador + versión | **[observado]** |
| POST | `/updateLicense` | Licencia embebida de SCBA | **[observado]** |
| POST | `/selectCertificate` | Lista/selección de certificados | **[observado en API proXSign]**; SCBA no lo invoca en los scripts descargados |
| POST | `/signXML` | Firma XML envolvente (XMLDSig) | **[observado]** |
| POST | `/signPDF` | Firma PAdES de PDF | **[observado]** |
| POST | `/verifyXML`, `/verifyPDF` | Verificación | **[observado en API proXSign]**; no usado por el flujo SCBA descargado |

### `GET /version`

Respuesta esperada:

```json
{"identifier":"f8e5f470-bcff-4c50-8fd6-ccfa2fea12d6","version":"2.2.13.38"}
```

### `POST /updateLicense`

SCBA envía `{"fileURL":"SupremaCorteAR2mc8.lic","forceUpdate":false,"fileContent":"..."}`
y solo alerta si `data.error != 1`. El puente responde `{"error":1}` como no-op
de compatibilidad, sin usar ni validar la licencia SETCCE. **[derivado]** El
flujo SCBA continúa; **[asumido]** que ninguna otra comprobación de licencia
del servidor SCBA dependa de este endpoint.

### `POST /selectCertificate`

- **[observado en API proXSign]** Cuerpo construido por
  `proXSign.XMLProperties(...)` / `PDFProperties(...)` con `contentType`,
  `files`, `bytes`, `lang`, `certificates`, `sigId`, `options`, `CAs`,
  `saveFileNames`, `displayMessage`, `securityToken`.
- **[observado]** Respuesta de proXSign: `{"error":1,"certificates":[certInfo]}`.
- **[observado]** `certInfo` tiene `certHash`, `certHashB64`, `serialNumber`,
  `subject`, `subjectDN`, `issuer`, `issuerDN`, `status`.
- **[observado/demo SETCCE]** `certHash` de proXSign es SHA-1 del certificado
  DER en hexadecimal minúscula separado por espacios; `certHashB64` es base64
  de ese SHA-1. El puente acepta además hex sin espacios/separadores, base64 y
  SHA-256 como coincidencia flexible.
- **[observado]** En los scripts SCBA descargados no hay llamada a
  `selectCertificate`: SCBA ya dispone de `certificadohash` (por ejemplo desde
  la sesión autenticada con certificado o el listado de la presentación) y lo
  pasa a `SignV2`/`SignPdfV2`. El puente implementa igualmente el endpoint para
  compatibilidad y diagnóstico.

### `POST /signXML` (SignV2)

Cuerpo observado (construido con `proXSign.XMLProperties("bytes", ["XML:" + xml])`):

```json
{
  "contentType": "bytes",
  "files": null,
  "bytes": ["XML:<?xml version=\"1.0\"?>..."],
  "lang": "XSIGN_LANG_SPANISH",
  "certificates": [{"certHash": "<sha1 hex con espacios>"}],
  "sigId": [],
  "options": [
    "SIG_TYPE_ENVELOPED",
    "XSIGN_OPTION_INCLUDE_CERT",
    "XSIGN_OPTION_UTF8_ENCODING",
    "XSIGN_OPTION_RETURN_BYTES",
    "XSIGN_OPTION_SET_DEFAULT_IDS",
    "XSIGN_REQUEST_SILENT",
    "XSIGN_OPTION_CHECK_CRL",
    "XSIGN_OPTION_SHA256"
  ],
  "CAs": [],
  "saveFileNames": [],
  "displayMessage": "",
  "securityToken": null,
  "URIId": [""],
  "hmacPassword": null,
  "xmlNodePaths": ["X;@"],
  "sigPlacementPaths": [],
  "IdAttributeName": null,
  "references": []
}
```

- **[observado]** SCBA pasa `algoritmoHash` (`SHA256`/`SHA384`/`SHA512`) y
  agrega la opción correspondiente; si falta, usa `XSIGN_OPTION_SHA256`.
- **[observado]** Si existe sesión previa, SCBA reemplaza `securityToken` por
  `{"token":"<token>","signature":"<firmaToken>"}` y agrega
  `XSIGN_REQUEST_SILENT`.
- **[observado]** Respuesta de éxito:
  `{"error":1,"result":"<xml firmado>","securityToken":{"token":"..."},"certificates":[...]}`.
- **[observado]** `result` es el XML firmado como texto (no base64), pese a
  `XSIGN_OPTION_RETURN_BYTES`; SCBA lo publica directo en el campo oculto y lo
  codifica luego con `base64EncodeUnicode` para el envío.
- **[derivado]** Firma esperada: XMLDSig envolvente, referencia al documento
  completo, certificado X.509 incluido en `KeyInfo`, canonicalización
  inclusiva (o exclusiva si `XSIGN_EXCLUSIVE_CANON`), transformada enveloped,
  digest y firma RSA PKCS#1 v1.5 con el hash solicitado.
- **[asumido]** El servidor SCBA acepta la firma XMLDSig producida por el
  puente y el certificado embebido; requiere prueba oficial.

### `POST /signPDF` (SignPdfV2)

SCBA admite dos variantes observadas:

1. **Bytes**: `PDFProperties("bytes", [<pdf base64>])`.
2. **URL**: `PDFProperties("files", [<url>])` con `prop.location = url`
   (cuando `pathArchivo` tiene longitud < 252 y parece URL). La URL se pasa
   como primer elemento de `files`; el documento puede ser un adjunto ya
   almacenado en SCBA.

Cuerpo típico en modo bytes:

```json
{
  "contentType": "bytes",
  "files": null,
  "bytes": ["JVBERi0xLjQK..."],
  "lang": "XSIGN_LANG_SPANISH",
  "certificates": [{"certHash": "<sha1 hex con espacios>"}],
  "sigId": [],
  "reason": "Documento adjunto a presentación electrónica",
  "options": [
    "XSIGN_OPTION_RETURN_BYTES",
    "XSIGN_REQUEST_SILENT",
    "XSIGN_OPTION_CHECK_CRL",
    "XSIGN_OPTION_SHA256"
  ],
  "CAs": [],
  "saveFileNames": [],
  "displayMessage": "",
  "securityToken": null,
  "location": null,
  "contact": null,
  "visuals": [],
  "TSAServer": null
}
```

En modo URL: `contentType: "files"`, `files: ["https://..."]`, `bytes: null` y
`location` igual a la URL.

- **[observado]** Respuesta de éxito:
  `{"error":1,"result":"<pdf firmado base64>","securityToken":{"token":"..."}}`.
- **[observado]** `SignPdfV2` espera `res.result` en base64 (opción
  `XSIGN_OPTION_RETURN_BYTES`).
- **[derivado]** Firma esperada: PDF con firma CMS/PAdES detached
  (`/SubFilter /adbe.pkcs7.detached`), SHA-256 por defecto, certificado del
  firmante embebido en el CMS, `signingTime`, `messageDigest` y
  `signingCertificateV2`; clave usada dentro del token.
- **[observado]** SCBA menciona compatibilidad PDF/A-1 (ISO 19005-1) en sus
  mensajes de error. El puente no valida PDF/A; **[asumido]** que los adjuntos
  SCBA se firmarán correctamente con `pdf-lib`/`@signpdf`.
- **[derivado]** Para `contentType: "files"` el puente solicita aprobación local
  antes de cada descarga HTTPS. Muestra el nombre del archivo y el origen; cada
  destino de redirección requiere una nueva aprobación. Cualquier origen HTTPS
  público se admite tras aceptar. No se envían cookies ni credenciales, y se
  bloquean destinos loopback, privados, link-local y reservados incluso tras
  resolver DNS. Se mantienen límites de tiempo/tamaño y la validación `%PDF-`.
  Si SCBA exige cookies de sesión para el adjunto, la descarga remota fallará y
  será necesario que SCBA envíe bytes.

## Flujo SCBA observado (sin enviar nada real)

1. **[observado]** Al cargar la página, `proXSign.js` inicializa la API,
   verifica `/version`, valida versión contra `VerificarVersionProXSign.aspx`
   y llama `updateLicense` con la licencia embebida de SCBA.
2. **[observado]** Al firmar un adjunto PDF, `SignPdfV2` llama `/signPDF` y
   sube el resultado a `POST /GuardarArchivoFirmado.aspx` con
   `archivo`, `nombre`, `imprimir`.
3. **[observado]** El escrito se firma con `SignV2` → `/signXML`.
4. **[observado]** Con el `securityToken.token` devuelto por la primera firma,
   SCBA llama `SignToken("/WS/wsFirma.asmx", token)` (o `SignTokenAsync`), que
   hace `POST /ajaxFirmarToken.aspx` con `token`. Luego envía
   `POST /ActualizarXMLPresentacion.aspx` con
   `modo=enviartoken`, `token`, `firmaToken`.
5. **[observado]** Las firmas siguientes en la misma sesión envían
   `securityToken: {token, signature}` a `/signXML` o `/signPDF`.
6. **[observado]** El XML firmado se envía finalmente a
   `POST /enviarPresentacionFirmada.aspx` con `xmlFirmado`. **No ejecutar este
   paso contra producción en pruebas.**
7. **[derivado]** El puente devuelve un token opaco aleatorio de 32 bytes en
   `securityToken.token`. El servidor SCBA (`ajaxFirmarToken.aspx`,
   `wsFirma.asmx`, `ActualizarXMLPresentacion.aspx`) decide si lo acepta.
   **[asumido/no verificado]** El token del puente es aceptado por SCBA; no se
   declara completo sin una firma de prueba aceptada oficialmente.

## Códigos de error observados en SCBA

| Código | Significado según `muestraErrorFirma` |
|---|---|
| `1` | Éxito (no es error) |
| `-3` | No se seleccionó un certificado |
| `-4` | No se encontró clave privada para el certificado |
| `-6` | Error del equipo durante el proceso de firma |
| `-7`, `-61` | No se pudo procesar el documento |
| `-20`, `-22` | Cadena de certificación inválida |
| `-30` | Certificado revocado |
| `-37` | No se instaló el certificado raíz de la CA |
| `-50` | Error de encriptación/desencriptación |
| `-53`, `-58` | Formato de documento no soportado |
| `-59` | El certificado no puede usarse para firmar |
| `-301` | Componente ocupado procesando otro requerimiento |

El puente mapea errores de token a `-6` (PIN incorrecto, token ausente, PIN
bloqueado, mecanismo no soportado, cancelación), `-3` (sin certificado),
`-4` (sin clave privada) y `-7` (documento inválido o descarga remota fallida).

## Verificación local implementada

- **[verificado con SoftHSM]** `/version`, CORS/PNA abierto, rechazo de Host,
  `/updateLicense`, `/selectCertificate`, `/signXML`, `/signPDF`,
  verificación XMLDSig y CMS/PAdES (parser propio y `openssl cms -verify`),
  límites de descarga remota y ausencia de secretos en logs.
- **[verificado con SoftHSM]** `diag` solo informa `tokenPresent: true` si
  `C_GetTokenInfo` tuvo éxito y el flag `CKF_TOKEN_PRESENT` está presente; si
  `C_GetTokenInfo` falla, informa `tokenStatus: "error"`.
- **[pendiente]** Token ePass2003 real: enumeración de certificado/clave,
  firma real con PIN y verificación independiente.
- **[pendiente]** Aceptación por SCBA de la firma y del `securityToken` del
  puente en un entorno oficial de prueba.
