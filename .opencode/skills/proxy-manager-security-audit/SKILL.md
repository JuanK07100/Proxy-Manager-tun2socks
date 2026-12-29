
---
name: Proxy Manager Security Audit
description: Audita la seguridad de Proxy Manager: credenciales, procesos, TUN, nftables, NetworkManager, privilegios, PolicyKit, propiedad de recursos y recuperación. Utilizar antes de implementar cambios sensibles o revisar una fase de seguridad.
---

# Proxy Manager — Auditoría de seguridad

## 1. Cuándo utilizar esta skill

Activar esta skill cuando una tarea afecte a:

- Credenciales SOCKS5, contraseñas WPA o secretos.
- Argumentos de procesos, archivos temporales o logs.
- TUN, tun2socks, rutas o DNS.
- nftables, kill switch o forwarding.
- NetworkManager y perfiles de conexión.
- Usuarios de sistema, UID/GID y capacidades Linux.
- Helper privilegiado, pkexec o PolicyKit.
- Manifiesto, propiedad de recursos, migración o rollback.
- Instalación, recuperación o desinstalación.

## 2. Procedimiento inicial

Antes de emitir conclusiones:

1. Lee las instrucciones pertinentes de AGENTS.md.
2. Comprueba la rama y el HEAD actuales.
3. Examina `git status` y preserva los cambios locales.
4. Inspecciona el código actual, no solamente el README ni auditorías anteriores.
5. Sigue el flujo de datos desde la entrada hasta el comando, archivo o proceso que lo utiliza.
6. Identifica los efectos secundarios y las condiciones de fallo.

No asumas que una descripción histórica sigue correspondiendo al código actual.

## 3. Superficies obligatorias de revisión

### 3.1. Credenciales

Buscar todos los caminos por los que puedan circular:

- Usuario y contraseña SOCKS5.
- URI completa del proxy.
- Contraseña WPA.
- Credenciales de descarga mediante curl.
- Configuraciones YAML de tun2socks.

Revisar:

- argv y `/proc/<pid>/cmdline`.
- Variables de entorno.
- stdout y stderr.
- Logs propios y journal.
- Archivos temporales.
- Archivos de configuración.
- Mensajes de error y diagnósticos.
- Parámetros pasados entre GUI, CLI, helper y procesos secundarios.

Usar exclusivamente secretos marcadores ficticios en pruebas de exposición.

No concluir que un secreto está protegido simplemente porque está percent-encoded, porque el archivo tenga permisos restrictivos o porque se haya reducido el nivel de logging.

Recordar que la autenticación SOCKS5 RFC 1929 no cifra por sí misma usuario y contraseña durante su transmisión por la red. Distinguir exposición local de exposición en tránsito.

### 3.2. tun2socks

Revisar:

- Versión real utilizada.
- Parámetros de ejecución.
- Configuración YAML.
- Nivel de logging.
- URI del proxy.
- Permisos del proceso.
- UID/GID.
- Acceso al dispositivo TUN.
- Acceso al archivo de configuración.
- Uso de SO_BINDTODEVICE.
- Herencia y persistencia de descriptores.

El YAML debe generarse mediante una estructura tipada y una lista blanca.

No permitir `tun-pre-up`, `tun-post-up` ni campos ejecutables no autorizados.

No asumir que una función de la versión actual existe o se comporta igual en otra versión.

### 3.3. TUN y privilegios

Comparar experimentalmente:

A. TUN creado por root y descriptor heredado mediante `fd://N`.

B. TUN persistente creado por root y asignado a un usuario dedicado mediante `TUNSETOWNER` o la opción equivalente de iproute2.

Verificar:
- Acceso del proceso sin root.
- Persistencia al cerrar el descriptor.
- Persistencia al terminar la GUI.
- Limpieza al desactivar.
- Funcionamiento real de tun2socks.
- Routing sin bucles.
- Capabilities estrictamente necesarias.

No elegir una alternativa por preferencia estética.

No conceder CAP_NET_RAW ni otras capabilities sin evidencia experimental.

### 3.4. SOCKS5 UDP

Revisar el intercambio UDP ASSOCIATE.

No asumir que BND.ADDR y BND.PORT coinciden con la IP y el puerto TCP del servidor SOCKS5.

La estrategia inicial prevista es:

- Usuario dedicado para tun2socks.
- Regla nftables limitada mediante `meta skuid`.
- Permitir puertos UDP variables únicamente hacia la IP configurada del proxy.
- Rechazar un relay cuya IP sea diferente, hasta disponer de un mecanismo de autorización dinámica seguro.

Comprobar que la prueba UDP representa el endpoint real devuelto por el servidor.

No permitir UDP indiscriminadamente desde todos los procesos del host.

### 3.5. nftables

Comprobar:

- Propiedad demostrable de tablas y cadenas.
- Generación de reglas.
- Orden relativo de las reglas.
- Interfaces upstream y clientes.
- Reglas de entrada y forwarding.
- IPv4 e IPv6.
- Excepciones de DHCP, DNS y conexiones establecidas.
- Interacción con firewalld.
- Atomicidad de cambios.
- Recuperación ante fallos.

No eliminar tablas desconocidas.

Un nombre coincidente o un `comment` no demuestra propiedad.

La validación debe revisar semántica y orden; no limitarse a buscar fragmentos de texto.

### 3.6. NetworkManager

Comprobar:

- UUID de cada perfil.
- Propiedad registrada en el manifiesto.
- Configuración original.
- Cambios posteriores realizados por el usuario.
- Autoconnect.
- Estado activo y dispositivo asociado.
- Migración de perfiles legacy.

No modificar un perfil solamente porque tenga el nombre esperado.

Un perfil hotspot que puede autoconectarse al arrancar necesita especial atención: la protección runtime del kill switch podría no estar activa durante ese arranque.

La reparación y la validación deben comprobar `connection.autoconnect=no` cuando corresponda.

### 3.7. Archivos y operaciones privilegiadas

Revisar:

- Directorios escribibles por usuarios.
- Symlinks.
- Permisos y propietarios.
- O_NOFOLLOW.
- fstat.
- Escrituras atómicas.
- Carreras entre validación y uso.
- Rutas proporcionadas por usuarios.
- Uso del PATH.
- Ejecución de comandos externos.

No confiar en rutas suministradas por GUI o CLI.

No aceptar comandos arbitrarios en el helper.

### 3.8. Rollback y propiedad

Para cada recurso modificado, identificar:

- Estado anterior.
- Propietario lógico.
- Operación de creación o modificación.
- Operación de compensación.
- Verificación posterior.
- Comportamiento ante fallo parcial.

No borrar recursos cuya propiedad sea dudosa.

Si falla una compensación, continuar únicamente con las demás compensaciones que sean seguras e independientes. Mantener el kill switch cuando retirarlo pueda provocar fugas.

El manifiesto root-owned no debe almacenar secretos.

## 4. Clasificación de hallazgos

Clasificar cada hallazgo:

- CRÍTICO: fuga directa de tráfico protegido, exposición grave de credenciales o destrucción de recursos ajenos.
- ALTO: escalada de privilegios, modificación no autorizada o recuperación insegura.
- MEDIO: debilitamiento de controles, exposición condicionada o fallo de disponibilidad.
- BAJO: endurecimiento o mantenimiento sin impacto directo demostrado.

Cada hallazgo debe incluir:

1. Archivo y ubicación exacta.
2. Comportamiento observado.
3. Condición necesaria para reproducirlo.
4. Impacto técnico.
5. Evidencia disponible.
6. Corrección mínima recomendada.
7. Prueba que permitiría verificar la corrección.

Distinguir entre:
- Confirmado en código.
- Confirmado por ejecución.
- Documentado por fuente primaria.
- Inferencia.
- Pendiente de prueba.

## 5. Restricciones de ejecución

- No modificar la red real del usuario durante una auditoría.
- No borrar tablas, perfiles o rutas para probar hipótesis.
- No usar credenciales reales para pruebas de exposición.
- No instalar servicios, reglas ni políticas sin autorización.
- No declarar seguridad demostrada mediante una inspección textual solamente.
- No presentar una hipótesis como vulnerabilidad confirmada.
- No hacer refactorizaciones no relacionadas.

Si se solicita implementar una corrección, trabajar únicamente dentro del alcance autorizado y ejecutar las pruebas aisladas pertinentes.

## 6. Informe

Entregar:

1. Resumen de riesgos encontrados.
2. Hallazgos ordenados por severidad.
3. Evidencia concreta.
4. Correcciones necesarias.
5. Pruebas ejecutadas.
6. Riesgos que permanecen abiertos.

No ocultar hallazgos que contradigan la arquitectura prevista.

