# Política de seguridad de FlameXSign

## Versiones soportadas

Las correcciones de seguridad se aplican sobre la última versión. Actualizá
antes de reportar problemas en versiones anteriores.

## Reporte de vulnerabilidades

No abras un issue público para una vulnerabilidad sospechada. Contactá al
mantenedor de **AkFlame Studios** en privado mediante el canal de reporte de
seguridad configurado en el repositorio de GitHub. Incluí una reproducción
mínima y la versión afectada, pero no incluyas PINs, claves privadas,
documentos reales, números de serie completos de certificados ni logs sin
redactar.

## Límites de seguridad

El servicio está pensado para un único usuario local de escritorio. Escucha
solo en loopback, valida orígenes permitidos exactos y exige confirmación
visible antes de firmar. La caché opcional de PIN existe únicamente en memoria
del proceso y debe desactivarse en equipos compartidos o no confiables. La
interfaz web no es un sistema de cuentas y no protege contra malware que ya se
ejecuta como el mismo usuario de escritorio.

No uses el proyecto para eludir la autorización, licencia o política de firmas
de un portal. No expongas el servicio en una LAN ni agregues CORS comodín.
