# Driver PKCS#11 `libcastle.so`

`FlameXSign` usa un módulo PKCS#11 para comunicarse con el token ePass2003.
El binario `drivers/libcastle.so` es un componente privativo de terceros
(Feitian/Castle) y **no forma parte del código fuente open source de este
repositorio** ni está cubierto por su licencia MIT.

Para usar el proyecto en Linux:

1. Obtenga el driver PKCS#11 compatible con su token desde el instalador
   oficial del fabricante o del portal que lo provee.
2. Cópielo a `drivers/libcastle.so` o instálelo en
   `~/.local/lib/libcastle.so`.
3. Si usa otra ruta, indique `SCBA_BRIDGE_PKCS11=/ruta/al/modulo.so` o
   ejecute `bash install-feitian.sh` con `SCBA_FEITIAN_SOURCE`.

El instalador del USB incluye el driver solo para facilitar una instalación
en el equipo de destino; esa copia no se versiona en Git.
