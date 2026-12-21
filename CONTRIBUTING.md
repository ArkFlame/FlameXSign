# Contribuyendo a FlameXSign

FlameXSign es un proyecto open source de **AkFlame Studios** bajo licencia MIT.
Las contribuciones son bienvenidas; al enviar un cambio aceptás que se publique
bajo la misma licencia.

1. Usá certificados y documentos sintéticos y un token SoftHSM descartable.
   Nunca uses un escrito judicial real ni subas datos reales de usuarios o tokens.
2. Instalá dependencias con `npm ci`.
3. Ejecutá `npm run lint` y `npm test`; si tenés las herramientas SoftHSM,
   ejecutá también `scripts/test-softhsm.sh`.
4. Mantené el comportamiento del protocolo etiquetado como observado, derivado
   o asumido en `docs/PROTOCOL_SCBA.md`.
5. No debilites loopback, TLS, controles de Host/Origin, la confirmación visible
   de firma ni la política de no registrar secretos.

No envíes binarios de terceros, licencias propietarias, claves privadas,
material de CA TLS generado, logs ni estado SoftHSM. El driver
`drivers/libcastle.so` está excluido por `.gitignore`; ver
[`drivers/README.md`](drivers/README.md). Antes de reportar un problema de
seguridad, leé [`SECURITY.md`](SECURITY.md).
