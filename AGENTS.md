# AGENTS.md — Proxy Manager

## 1. Propósito y alcance

Este documento establece las instrucciones obligatorias para analizar, modificar y mantener **Proxy Manager**, un gestor de proxy SOCKS5 mediante `tun2socks`, túnel TUN, firewall `nftables` y compartición de Internet mediante hotspot Wi-Fi y Ethernet.

Repositorio:

https://github.com/JuanK07100/Proxy-Manager-tun2socks

Plataformas objetivo actuales:
- Arch Linux y CachyOS.
- Fedora.

Arquitectura de aplicación:
- Rust 2021.
- GUI basada en `eframe/egui`.
- CLI con menú numerado.
- NetworkManager para interfaces y perfiles.
- nftables para el kill switch.
- systemd-resolved para DNS.
- tun2socks v2.7.0 como implementación SOCKS5/TUN actual.

Objetivo principal actual: conseguir una aplicación funcional, estable y segura para uso personal en el ThinkPad P51 con CachyOS. La compatibilidad objetivo se limita a Arch/CachyOS y Fedora, sin ampliar prematuramente la matriz de plataformas. El proyecto es de código abierto y la posibilidad de distribución a otros usuarios queda para una etapa posterior, condicionada a que exista interés real. No invertir prematuramente en empaquetado, instaladores múltiples ni arquitectura para escenarios de distribución no demostrados; las decisiones actuales deben preservar la posibilidad razonable de ampliar el proyecto más adelante.

Se permiten correcciones de bugs, nuevas funcionalidades y mejoras arquitectónicas. También se permite un rediseño profundo cuando exista evidencia de que la implementación actual es insegura o técnicamente inadecuada.

No realizar reescrituras completas por preferencia estilística.

### Fuente de verdad y documentación de referencia

- El código de la rama y el commit que se están modificando determinan qué está implementado realmente.
- `AGENTS.md` y la documentación de arquitectura definen las reglas, restricciones e invariantes que deben respetarse.
- No modifiques una regla de seguridad para hacerla coincidir con un comportamiento incorrecto del código.
- Si el código contradice una invariante, trátalo como un defecto que debe informarse y corregirse, no como una razón para debilitar la invariante.
- Si la documentación describe una función que el código no implementa, informa la discrepancia. No afirmes que la función existe.
- Distingue entre funcionalidad implementada, deuda técnica, limitaciones y propuestas futuras.
- No reutilices SHA, números de línea ni resultados de auditorías o pruebas antiguas sin verificarlos.
- No inventes hashes, rutas, archivos, comandos ni resultados de pruebas.

Documentación de referencia existente:
- `README.md`: descripción, instalación, configuración, uso, limitaciones y estructura general.
- `AGENTS.md`: reglas, invariantes y arquitectura objetivo.
- `docs/ROADMAP.md`: fases, unidades completadas, deuda técnica, pendientes, prioridades y estado de validación.
- `docs/BASELINE.md`, `docs/FASE_0_INFORME.md`, `docs/FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md` y `docs/prototypes/`: evidencias y prototipos históricos.
- `graphify-out/graph.json` y `graphify-out/GRAPH_REPORT.md`: artefactos versionados del análisis estructural.

Comprueba que las rutas existan antes de utilizarlas. No inventes ni dupliques documentos para resolver una discrepancia de rutas.

## 2. Estado actual del proyecto

Revisión comprobada el 2027-01-01:

- Rama actual: `main`.
- HEAD local: `0f3fefe550a2e40d579ae55c3f3176d1117593e6`.
- HEAD remoto (`origin/main` / `refs/heads/main`): `0f3fefe550a2e40d579ae55c3f3176d1117593e6`.
- Estado de sincronización: local y remoto sincronizados, sin divergencia.
- `Cargo.toml`: versión `2.0.0`, edición Rust 2021.
- Dependencias directas: `libc`, `sha2`, `zip` y `eframe`.

No se mantienen aquí números de línea ni SHA individuales de archivos porque quedan obsoletos rápidamente; el estado verificable debe obtenerse del repositorio y de `docs/ROADMAP.md`.

**Antes de cada tarea:**
1. Comprueba la rama y el commit actual.
2. Examina los archivos afectados en su versión actual.
3. Comprueba cambios locales del usuario antes de modificarlos.
4. No sobrescribas trabajo ajeno a la tarea.
5. No uses números de línea o conclusiones de auditorías antiguas como evidencia sin verificarlos.

### Estructura actual

```text
proxy-manager/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── AGENTS.md
├── LICENSE
├── build.sh
├── dump_context.sh
├── .gitignore
├── .graphifyignore
├── .opencode/skills/
├── docs/
│   ├── BASELINE.md
│   ├── FASE_0_INFORME.md
│   ├── FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md
│   ├── ROADMAP.md
│   └── prototypes/
├── graphify-out/
│   ├── graph.json
│   └── GRAPH_REPORT.md
└── src/
    ├── main.rs
    ├── lib.rs
    ├── cli.rs
    ├── gui.rs
    ├── pidfile.rs
    ├── process_identity.rs
    └── core/
        ├── mod.rs
        ├── config.rs
        ├── curl_config.rs
        ├── dns.rs
        ├── ethernet.rs
        ├── firewall.rs
        ├── firewall/
        │   ├── rules.rs
        │   ├── validation.rs
        │   └── ownership.rs
        ├── hotspot.rs
        ├── interfaces.rs
        ├── nm.rs
        ├── proxy.rs
        ├── socks5.rs
        ├── state.rs
        └── tun2socks.rs
```

La lógica pura reutilizable está extraída a la biblioteca compartida `src/lib.rs` bajo `src/core/`. `core::nm` contiene el modelo, serialización y evaluación pura de propiedad de perfiles NetworkManager (registro `nm-ownership`), el adaptador tipado (`NmBackend`/`NmRegistry`) y la lógica de creación, reparación, adopción legacy y recuperación conservadora; los adaptadores reales de `nmcli` y la persistencia segura permanecen en `main.rs`. `main.rs` conserva la coordinación de la aplicación, la persistencia, las operaciones del sistema (NetworkManager, `ip`, `nft`, `resolvectl`, `sysctl`, `/sys`, `/proc`, archivos y procesos), el ciclo de vida del proxy y de la compartición, el diagnóstico y las acciones internas. `cli.rs` contiene el menú interactivo y delega las operaciones en `main.rs`. `gui.rs` contiene la interfaz eframe/egui, el estado visual y la ejecución de tareas; sigue acoplada al binario mediante `use super::*`. Los módulos `pidfile.rs` y `process_identity.rs` permanecen como módulos auxiliares del binario.

La Fase 2 de modularización está completada según la auditoría de F2-18. Esta separación no implica que las operaciones privilegiadas estén desacopladas: el helper privilegiado, `ProxyBackend`, PolicyKit, `status.json` y la separación de privilegios descrita en este documento siguen pendientes en fases posteriores.

## 3. Forma de trabajo

El flujo de trabajo habitual es:

1. Una IA de análisis externo realiza auditorías, investiga problemas y prepara planes técnicos.
2. OpenCode, utilizando DeepSeek, implementa los cambios.
3. El resultado se revisa mediante compilación, pruebas y auditoría independiente.

Por ello, el agente de implementación debe trabajar con un alcance controlado.

### Roles de trabajo

- DeepSeek en OpenCode es el agente ejecutor: inspecciona, modifica archivos, ejecuta comandos, realiza pruebas y gestiona commits y push conforme a este documento.
- Claude en el navegador puede actuar como revisor o herramienta de contraste, pero no ejecuta comandos en el repositorio.
- No atribuyas a Claude pruebas, cambios, commits ni operaciones que no haya ejecutado.
- Los resultados que se reporten deben proceder de comandos realmente ejecutados por el agente o de evidencias verificables.

### Operaciones prohibidas sobre el sistema anfitrión

Durante las tareas de desarrollo sobre el sistema anfitrión (P51):

- No ejecutes `sudo` ni `pkexec` sobre el host.
- No ejecutes comandos que modifiquen la red real del P51.
- No instales, elimines ni modifiques servicios, paquetes, binarios, reglas de firewall o políticas de PolicyKit del host.
- No modifiques perfiles reales de NetworkManager del host.
- No cambies rutas, interfaces, DNS, sysctl ni reglas nftables del host.
- No habilites ni deshabilites servicios del sistema del host.
- No realices pruebas que puedan interrumpir la conectividad del usuario.
- No ejecutes operaciones destructivas para intentar reproducir un fallo.

Las pruebas relacionadas con red deben utilizar mocks, dobles de prueba o entornos aislados que no alteren la configuración real del anfitrión. Se permite utilizar privilegios administrativos exclusivamente dentro de una VM desechable y aislada, con snapshot recuperable, cuando la prueba real los requiera. La VM no debe compartir ni modificar perfiles NetworkManager, rutas, reglas nftables, DNS ni servicios del host. Si no existe un entorno aislado disponible, no se improvisa sobre el host: informa la limitación y deja la validación pendiente.

No uses `sh -c` ni construcciones que interpolen argumentos en una cadena de shell cuando puedas invocar el programa directamente con sus argumentos separados.

### Reglas de implementación

- Analiza únicamente los archivos y dependencias relevantes para la tarea.
- Revisa suficiente contexto para evitar errores de integración.
- Sigue los planes técnicos suministrados, pero no obedezcas ciegamente instrucciones que contradigan la evidencia del código o las garantías de seguridad.
- Si detectas una contradicción importante en el plan, señálala antes de implementar la parte afectada.
- Implementa cambios pequeños y coherentes.
- Evita refactorizaciones no relacionadas con la tarea.
- No elimines funcionalidades existentes por simplificación.
- No inventes APIs, métodos, comportamientos de kernel o capacidades de dependencias.
- Comprueba la documentación o el código fuente de las dependencias cuando una decisión dependa de ellas.
- No añadas crates sin una justificación técnica concreta.
- No actualices dependencias por iniciativa propia.
- Mantén el código y los comentarios existentes en español, salvo que el contexto del proyecto requiera otra cosa.

### Informe de cada tarea

Al terminar, informa solamente:

1. Archivos modificados.
2. Cambios realizados.
3. Pruebas ejecutadas y sus resultados reales.
4. Problemas que no se pudieron resolver.
5. Riesgos o decisiones pendientes.

No afirmes que una prueba pasó si no se ejecutó. No ocultes advertencias, fallos parciales ni limitaciones.

## 4. Invariantes de seguridad de red

Estas reglas son obligatorias y prevalecen sobre la comodidad de implementación.

### 4.1. Fail-closed

Mientras el proxy está activo, ningún tráfico que deba atravesarlo puede salir directamente por la interfaz física.

- El kill switch debe instalarse y verificarse antes de cambiar la ruta por defecto.
- Si tun2socks falla, no se debe permitir una salida directa.
- Si la activación falla parcialmente, debe ejecutarse una recuperación segura.
- Si no se puede comprobar el estado real de la protección, no se debe declarar activa.
- No se debe retirar una protección mientras todavía exista una ruta o modo de compartición que pueda filtrar tráfico.
- Un fallo de detección, configuración o recuperación no debe convertirse en una salida directa no protegida.
- Un estado indeterminado nunca debe tratarse como una operación exitosa.

Una red sin conectividad es preferible a una red expuesta accidentalmente.

### 4.2. Orden de activación

Preservar el principio actual:

1. Detectar upstream y gateway.
2. Comprobar conectividad SOCKS5.
3. Preparar la ruta directa al servidor SOCKS5.
4. Crear y configurar TUN.
5. Guardar el estado necesario para recuperación.
6. Iniciar y verificar tun2socks.
7. Instalar y validar nftables.
8. Cambiar la ruta por defecto hacia TUN.
9. Configurar y verificar DNS.
10. Comprobar el estado completo.

Los pasos pueden cambiar durante una refactorización únicamente si se demuestra que se preservan las garantías de seguridad.

### 4.3. Orden de desactivación

- Detener primero los modos de compartición.
- En desactivación explícita, ejecutar el preflight de propiedad nftables; una tabla ajena o indeterminada impide modificar recursos.
- Detener tun2socks verificando la identidad del proceso y limpiar el YAML asociado solo tras confirmar su terminación.
- Limpiar y verificar las rutas propias del túnel y, si existe, la ruta `/32` del servidor SOCKS5.
- Restaurar y verificar el DNS administrado por la aplicación en el enlace TUN.
- Retirar el recurso TUN propio y verificar su ausencia posterior.
- Retirar el kill switch únicamente después de confirmar la limpieza de red (solo en desactivación explícita); la recuperación residual nunca lo retira.
- Eliminar `PIDFILE` y `STATE` únicamente cuando todos los recursos y, en desactivación explícita, la protección han sido confirmados como limpios.

Si no se puede confirmar la limpieza o la restauración, conservar la protección, conservar `PIDFILE`/`STATE` para reintentar e informar de los recursos pendientes. La ausencia de un recurso se considera limpieza satisfecha; los fallos e indeterminaciones nunca se convierten en éxito.

### 4.4. Rollback

Toda operación que modifique el sistema debe:

- Registrar el estado anterior antes de modificarlo.
- Conocer qué recursos creó o modificó.
- Disponer de una compensación concreta.
- Verificar que la compensación funcionó.
- Ser idempotente cuando sea posible.
- Evitar revertir cambios realizados posteriormente por otro proceso o por el usuario.
- Continuar intentando recuperar otros componentes si una compensación falla.
- Informar de cualquier restauración incompleta.

No utilizar rollback ciego ni asumir que una secuencia de comandos exitosa implica restauración completa.

### 4.5. Aislamiento de clientes

Los clientes de hotspot y Ethernet deben poder acceder a Internet exclusivamente mediante el túnel.

El aislamiento de entrada al host debe aplicarse solo a interfaces que realmente reciban clientes.

No aplicar reglas de aislamiento de clientes a la interfaz upstream cuando también cumpla ese rol.

La validación del kill switch debe comprobar:
- Reglas necesarias.
- Interfaces asociadas a cada regla.
- Orden relativo de las reglas.
- Redes de origen esperadas.
- Excepciones de DHCP, DNS, ICMP y conexiones establecidas.
- Ausencia de reglas de clientes aplicadas al upstream.

No basta con encontrar fragmentos de texto en la salida de `nft list table`.

### 4.6. Propiedad de recursos y modificación/eliminación

- Solo se pueden modificar o eliminar recursos cuya propiedad haya sido verificada.
- La coincidencia por nombre de una tabla, cadena, perfil o interfaz no constituye por sí sola una prueba suficiente de propiedad.
- Antes de crear un recurso debe comprobarse que no existe un conflicto con recursos ajenos.
- No modifiques recursos de NetworkManager, nftables o del sistema que puedan pertenecer a otras aplicaciones o al usuario.
- No elimines recursos ante una identificación ambigua.
- Si no se puede demostrar que un recurso pertenece a la aplicación, conserva el recurso y reporta la situación.

### 4.7. Estado indeterminado

- Un estado indeterminado nunca debe tratarse como éxito.
- No elimines recursos cuya identidad, propiedad o estado no se pueda verificar.
- No elimines el estado persistente asociado a recursos cuya limpieza no se haya confirmado.
- No retires el kill switch mientras exista una condición indeterminada que pueda comprometer la protección.
- Solo se permite limpiar de forma independiente un recurso cuya identidad, propiedad y estado se hayan verificado sin depender de la información indeterminada.
- Distingue entre recurso ausente, recurso inactivo, error de consulta y estado desconocido.
- No conviertas cualquier código de salida distinto de cero en una confirmación de que un servicio o recurso está ausente.

### 4.8. Forwarding y output_guard

- El forwarding debe mantener una política restrictiva por defecto: `drop`.
- Las excepciones deben ser explícitas y limitarse al tráfico necesario.
- No introduzcas reglas de forwarding que permitan tráfico no previsto entre interfaces o redes.
- No añadas reglas de cliente sobre la interfaz upstream.
- `output_guard` respeta las excepciones necesarias para el funcionamiento del host: loopback, tráfico hacia el TUN, comunicación con el upstream SOCKS5, DHCPv4 y tráfico del host hacia las redes de clientes configuradas.
- El tráfico del host hacia las redes de clientes configuradas no debe describirse como exclusivamente respuestas: incluye tráfico iniciado por el host hacia esas redes, sin convertirlo en un permiso general de salida por la interfaz física.
- Con el proxy activo, el resto del tráfico que deba estar protegido no puede eludir el túnel.

### 4.9. Recuperación y persistencia

- La recuperación debe ser conservadora cuando no pueda determinar el estado real de los recursos.
- No borres `PIDFILE`, `STATE` ni otros elementos persistentes cuando todavía puedan ser necesarios para identificar o proteger recursos residuales.
- No declares una recuperación completa si solo se ha podido realizar una limpieza parcial.
- Un archivo `STATE` corrupto o incompleto no autoriza a retirar el kill switch.
- La limpieza basada en configuración puede ser parcial; informa exactamente qué recursos pudieron verificarse y cuáles quedaron pendientes.
- La recuperación residual nunca debe retirar el kill switch.
- La desactivación explícita solo puede retirar la protección después de limpiar y verificar los recursos de red correspondientes.

## 5. Protección de credenciales y secretos

Esta sección es de prioridad máxima.

Ningún secreto debe aparecer innecesariamente en argumentos de procesos, logs, diagnóstico, mensajes de error o archivos temporales accesibles a otros usuarios.

### 5.1. Credenciales SOCKS5

U1A-3 sustituyó el argumento `--proxy` por un archivo YAML tipado pasado mediante `--config`. La URI SOCKS5 con usuario y contraseña (percent-encoded) ya no se pasa por argv.

Comportamiento implementado:
- `Tun2socksYaml` se construye desde campos tipados y serializa únicamente `device`, `proxy`, `interface`, `loglevel` (`warn`) y `udp-timeout` (`60s`). Escapa escalares YAML entre comillas dobles y rechaza caracteres de control; excluye `tun-pre-up` y `tun-post-up`.
- El YAML se crea de forma exclusiva con propietario root y permisos `0600` dentro de `/run/proxy-manager/` (`0700`), sin usar `/tmp`.
- `tun2socks` se lanza únicamente con `--config <ruta_yaml>`; stdout/stderr siguen redirigidos al log privado.
- El YAML contiene credenciales SOCKS5 recuperables mientras el proceso está activo. Esto no equivale a cifrado: la protección es el propietario root y los permisos `0600` del directorio y archivo.
- El PIDFILE registra opcionalmente `config=<basename>`; se conserva compatibilidad con el formato legacy y con la identificación de procesos antiguos lanzados con `--device`/`--proxy`.
- El YAML permanece mientras `tun2socks` sigue activo, aunque se cierre la GUI o la CLI. Se elimina únicamente tras confirmar la terminación del proceso y comprobar que ningún otro proceso usa esa ruta `--config`. Si la terminación no se confirma o la identidad es dudosa, se conservan YAML, estado y protección, y no se declara la desactivación completada.

Requisitos que deben seguir preservándose:
- Generar la configuración a partir de una estructura tipada y lista blanca cerrada.
- Evitar concatenaciones inseguras y no re-codificar credenciales ya percent-encoded.
- No exponer credenciales en argv, diagnóstico, mensajes de error ni estado.
- No registrar el contenido del YAML ni la URI completa.

El uso de percent-encoding no es cifrado ni protección de almacenamiento.

La prueba con el binario `tun2socks` v2.7.0 instalado validó el parseo del YAML y alcanzó el paso de creación de TUN, pero no completó un túnel funcional porque esa operación falló por falta de permisos (`operation not permitted`).

### 5.2. Credenciales en logs de tun2socks

Auditoría de Fase 1 (ver `docs/FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md`):

tun2socks v2.7.0 contiene esta llamada en `engine/engine.go:250`:

```go
log.Infof("[STACK] %s <-> %s", k.Device, k.Proxy)
```

La URI del proxy puede contener usuario y contraseña. La exposición en nivel
`info` está confirmada con el binario real en namespace aislado. La auditoría
también confirmó una ruta `Fatal` que puede incluir la URI si una URI
malformada hace fallar `url.Parse`; el YAML validado de Proxy Manager no puede
generar esa URI, pero un YAML manipulado por root sí.

Garantías y reglas vigentes:
- U1A-3 configura `loglevel: warn` fijo en el YAML tipado; esta mitigación es
  la que mantiene los mensajes `warn`/`error` libres de credenciales en los
  caminos probados. No cambiar a `info` ni permitir niveles configurables.
- No asumir que `loglevel: warn` elimina todas las filtraciones posibles; las
  rutas de logging deben revisarse ante cualquier cambio de versión o flujo.
- No registrar el contenido del YAML ni la URI completa.
- El diagnóstico de la GUI no debe mostrar usuario, contraseña ni URI SOCKS5;
  la prueba `diagnostico_gui_no_expone_credenciales_socks5` lo cubre.
- No filtrar logs con sustituciones superficiales; si aparece una fuga nueva,
  evaluar el camino exacto y conservar diagnósticos útiles.

Cada corrección o cambio de este flujo debe probarse con credenciales ficticias identificables (`SOCKS_USER_MARKER_2026` / `SOCKS_PASSWORD_MARKER_2026`), verificando argv, stdout/stderr, log, diagnóstico y mensajes de error.

### 5.3. Credenciales de curl

El instalador actual pasa credenciales mediante `--proxy-user`.

Esto también debe corregirse.

Evaluar preferentemente:
- `curl -q --config -`.
- Configuración generada internamente y enviada mediante stdin.
- Escape correcto de la sintaxis de configuración.
- No interpolar secretos sin validar caracteres especiales.
- No permitir que se cargue inesperadamente un `.curlrc`.

Un archivo de configuración temporal privado es una alternativa válida, pero no debe elegirse sin comparar sus riesgos con stdin.

Fase 0 comprobó en una prueba local aislada que `curl -q --config -` acepta configuración por stdin e ignora `.curlrc`. Queda pendiente validar el escape completo de credenciales especiales y construir la configuración desde Rust sin interpolar secretos de forma insegura.

### 5.4. Contraseña WPA del hotspot

La contraseña WPA es un secreto y no debe viajar en argumentos de procesos ni en canales internos inseguros.

Estado implementado (SEC-01, validación automatizada con mocks; integración real con NetworkManager pendiente):

- La GUI transmite la contraseña al proceso `--internal-action repair-hotspot --secret-stdin` únicamente por stdin con el protocolo explícito `PM-WPA-V1 <len>\n<bytes>`; no la incorpora a `extra_args`. Limpia el campo de la GUI al enviar la operación.
- El parser de stdin limita el tamaño, valida cabecera/versión/longitud UTF-8, rechaza EOF prematuro, contenido adicional y entradas vacías o inválidas.
- La clave se valida como passphrase ASCII de 8 a 63 caracteres o clave hexadecimal de 64; no se eliminan caracteres silenciosamente y se rechazan controles/saltos de línea.
- `SecretoWpa` tiene `Debug` redactado y no se incluye en `SolicitudPerfil.add_args` ni `modify_args`; `SolicitudPerfil::validar()` rechaza claves `psk` en argumentos.
- La creación de perfil wifi con clave usa `nmcli connection edit` alimentado por stdin, descartando stdout/stderr del editor para no capturar su eco, sin usar `--show-secrets`. Se verifica después que el perfil conserva `key-mgmt`/estado de PSK antes de pasar a `owned`; si no puede confirmarse, permanece en `preparing`. La consulta normal de PSK sin `--show-secrets` puede devolver el secreto oculto (no ausencia): en ese caso se consulta D-Bus `GetSecrets` mediante `busctl` manteniendo el valor solo en memoria y distinguiendo `Present`/`Absent`/`Indeterminate`; nunca se imprime ni persiste el valor.
- La reparación de un perfil existente que no necesita clave nueva no solicita ni transmite secretos innecesariamente.
- La CLI solicita la clave de forma interactiva con eco desactivado si necesita crear el perfil, y la pasa en memoria a la capa de dominio sin crear argumentos de proceso.

Limitaciones y reglas que siguen vigentes:

- No se ha validado todavía el flujo end-to-end contra NetworkManager real (V-01/V-02 bloqueados/pendientes por entorno). No asumir que la verificación de PSK o el editor interactivo están comprobados en un sistema real.
- La verificación posterior a la creación no debe usar `--show-secrets` ni imprimir el valor; si no puede confirmarse de forma fiable, no se declara `owned`.
- La contraseña no debe aparecer en logs, historial de acciones, diagnósticos, manifiestos, registros `nm-ownership`, mensajes de error ni volcados de contexto.
- Limpiar un `String` en Rust no garantiza eliminación física del secreto de memoria; no se afirma zeroización.
- No reintroducir la contraseña en argv de GUI, acciones internas, `nmcli` ni otros procesos.

### 5.5. Configuración persistente

La configuración actual se guarda en `/etc/proxy-manager.conf`, con permisos previstos `0600`.

Esto reduce el acceso de otros usuarios, pero no cifra los secretos.

La futura implementación debe:
- Mantener permisos restrictivos.
- Validar propietario y permisos antes de leer.
- Evitar que archivos preexistentes inseguros sean aceptados silenciosamente.
- Separar preferencias no sensibles de la GUI/CLI (por ejemplo `~/.config/proxy-manager/`, propiedad del usuario) de la configuración protegida con credenciales y del manifiesto (propiedad de root, permisos restrictivos), sin duplicar secretos entre ambos.
- No copiar credenciales al manifiesto.
- No duplicar secretos en archivos de estado.
- Considerar la eliminación segura de temporales, sin prometer borrado físico garantizado en almacenamiento flash.

## 6. Archivos, logs y operaciones privilegiadas

### 6.1. Log actual

El log de `tun2socks` utiliza:

```text
/run/proxy-manager/proxy-toggle.log
```

El directorio `/run/proxy-manager/` debe ser propiedad de root con permisos `0700`; se abre con `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` y se valida con `fstat`. El archivo se crea con permisos `0600`, se abre relativamente al descriptor del directorio con `O_NOFOLLOW | O_CLOEXEC` y se valida con `fstat` (regular, propietario root, permisos `0600`, `nlink == 1`) antes de leer, escribir o truncar.

La aplicación ejecuta `umask(077)` al inicio de `main()`, pero no confía únicamente en ella.

La apertura segura está implementada mediante primitivas internas acotadas al directorio runtime privado. El log se trunca al iniciar una sesión nueva y puede vaciarse explícitamente desde la GUI mediante el mismo descriptor validado; no hay rotación automática ni límite de tamaño durante la sesión.

El archivo legacy `/tmp/proxy-toggle.log` ya no se utiliza: la aplicación no lo lee, escribe, sigue ni elimina automáticamente.

No abrir un archivo privilegiado dentro de un directorio temporal compartido sin una estrategia segura.

### 6.2. Archivos temporales

Los archivos temporales deben:
- Crearse de forma exclusiva.
- Tener permisos restrictivos desde su creación.
- Usar directorios privados.
- Rechazar rutas suministradas arbitrariamente por la GUI.
- Validar propietario, tipo y permisos.
- Evitar condiciones de carrera y sustitución.
- Limpiarse cuando ya no sean necesarios.

Para configuraciones temporales de tun2socks, evaluar `/run` y `/run/user/<uid>` según el usuario que ejecute el proceso. No escribir archivos root-owned `0600` que después deba leer un proceso sin privilegios.

`memfd_create` con sellado puede evaluarse como alternativa, pero no asumir que tun2socks puede leer directamente ese descriptor como archivo de configuración sin una prueba real.

## 7. tun2socks: configuración y ejecución

### 7.1. Versión actual

La versión de referencia es `v2.7.0`.

El proyecto verifica el SHA-256 del ZIP oficial antes de instalarlo.

No cambiar la versión, URL o hash sin comprobar la publicación oficial y su integridad.

No eliminar la validación SHA-256.

### 7.2. YAML: lista blanca obligatoria

tun2socks v2.7.0 admite campos como:
- `device`
- `proxy`
- `interface`
- `udp-timeout`
- `loglevel`

También existen:
- `tun-pre-up`
- `tun-post-up`

Estos últimos permiten ejecutar comandos externos.

Por tanto:
- No aceptar YAML arbitrario de la GUI.
- No aceptar archivos de configuración arbitrarios como entrada privilegiada.
- Generar YAML desde estructuras tipadas.
- Admitir únicamente campos explícitamente permitidos.
- Excluir `tun-pre-up` y `tun-post-up`.
- No habilitar automáticamente campos nuevos en futuras versiones.
- Validar todos los valores antes de serializar.

Implementación actual (U1A-3): el YAML se genera desde `Tun2socksYaml` con exactamente las cinco claves permitidas (`device`, `proxy`, `interface`, `loglevel: warn`, `udp-timeout: 60s`), se crea exclusivamente como root `0600` en `/run/proxy-manager/` (`0700`) y se pasa con `--config`. El archivo contiene credenciales SOCKS5 recuperables mientras `tun2socks` está activo (protección por permisos root, no cifrado), permanece al cerrar la GUI/CLI y solo se elimina tras confirmación de terminación y comprobación de que ningún proceso usa esa configuración. La prueba aislada con el binario v2.7.0 instalado alcanzó la creación de TUN, que falló por permisos (`operation not permitted`); no se completó un túnel funcional.

### 7.3. Proceso no privilegiado

El objetivo arquitectónico es ejecutar tun2socks como usuario normal siempre que sea viable, manteniendo el helper para preparar recursos que necesiten privilegios. Actualmente tun2socks sigue ejecutándose como root.

Fase 0 demostró viabilidad técnica en namespaces aislados de dos alternativas:
- **A:** el helper crea el TUN y pasa el descriptor a `tun2socks` con `--device fd://N`; el dispositivo desaparece cuando se cierra el último descriptor.
- **B:** TUN persistente con propietario no privilegiado y `--device <nombre>`; el dispositivo persiste tras la salida de `tun2socks` y exige borrado explícito y recuperación.

No asumir `fd://N` como única vía ni decidir la alternativa definitiva sin pruebas en VM/host aislado que cubran cierre de GUI, fallo de `tun2socks`, permisos y recuperación.

Se debe investigar y probar:
- Creación privilegiada de TUN y paso del descriptor abierto al proceso hijo (alternativa A).
- Uso de `fd://N` de tun2socks.
- Persistencia del descriptor durante `exec`.
- Uso de `dup2` y `fcntl` para gestionar `FD_CLOEXEC`.
- Propietario, colisiones y borrado explícito de un TUN persistente (alternativa B).
- Cambio de UID/GID del proceso hijo.
- Acceso a la configuración temporal.
- Terminación segura.
- Persistencia cuando se cierra la GUI.

Los descriptores de la biblioteca estándar Rust suelen utilizar `CLOEXEC`. No asumir que se heredan automáticamente.

### 7.4. SO_BINDTODEVICE

No conceder `CAP_NET_RAW` por defecto.

Desde Linux 5.7, la primera vinculación de un socket a una interfaz mediante `SO_BINDTODEVICE` puede realizarse sin esa capacidad.

tun2socks v2.7.0 utiliza `net.Dialer.Control` y `BindToDevice`.

Esto hace plausible que funcione sin `CAP_NET_RAW` en el uso habitual, pero debe comprobarse con el binario real y el kernel objetivo.

No:
- Añadir `setcap` preventivamente.
- Conceder capacidades adicionales sin evidencia.
- Eliminar `--interface` sin demostrar que el routing alternativo es correcto.
- Asumir que la ruta `/32` evita todos los bucles.

La prueba debe verificar que el tráfico del servidor SOCKS5 sale por la interfaz física correcta, sin loops por TUN ni fugas.

## 8. nftables y propiedad de recursos

### 8.1. Implementación de propiedad verificable (U1A-5)

La retirada de tablas no se basa solo en el nombre. U1A-5 mantiene un registro persistente de propiedad:

```text
/etc/proxy-manager/nft-ownership
```

- Directorio y archivo propiedad de root, con permisos `0700` y `0600`, validados mediante descriptor (`O_NOFOLLOW`, `fstat`), sin sobrescribir archivos preexistentes inseguros, inválidos o de otra instalación.
- Actualización atómica mediante temporal exclusivo + `fsync` del archivo + `renameat` + `fsync` del directorio comprobado. Un fallo de `fsync` del directorio reporta estado ambiguo y no elimina el registro.
- Esquema actual `schema=2`. Guarda `state` (`preparing` u `owned`), `installation_id`, `family=inet`, `table`, `owner_chain`, `tun`, `upstream`, `proxy_ip`, `proxy_port`, `hotspot_iface`, `hotspot_network`, `ethernet_iface` y `ethernet_network`. No almacena credenciales SOCKS5. Con estos campos se reconstruye `KillswitchSpec` para validar las reglas.
- Los registros `schema=1`, desconocidos, duplicados o corruptos se rechazan explícitamente y se conservan sin migración automática.
- Creación inicial y transición `preparing` → `owned` son operaciones distintas; las actualizaciones y eliminaciones comparan antes el registro esperado.
- La tabla generada incluye una cadena vacía de marca `pm_owner_<token>`.
- Una tabla solo se considera propia si registro, familia/nombre, `installation_id`, marca única y vacía, conjunto exacto de cuatro cadenas (tres funcionales + marca), especificación almacenada, reglas, orden y exclusión del upstream coinciden. Cualquier cadena o regla adicional invalida la propiedad.
- Las consultas usan `nft list tables` y `nft list table` con resultado explícito `Existe`/`Ausente`/`Indeterminada`; un error de ejecución, permisos o salida inesperada nunca se interpreta como ausencia.
- `preparing` solo permite recuperación si la tabla contiene la marca y supera la validación completa de la especificación persistida.
- La instalación sigue un ciclo transaccional: ausencia confirmada, registro `preparing`, batch, validación real, actualización a `owned` y confirmación final. Si el batch falla y la tabla está ausente se revierte únicamente el registro `preparing` exacto; si hay ambigüedad se conserva para recuperación.
- La retirada exige `owned`/`preparing` verificado, conserva la copia exacta del registro autorizante, ejecuta `nft delete table`, vuelve a confirmar ausencia con `nft list tables`, comprueba que el registro no cambió y solo entonces lo elimina.
- `desactivar_proxy()` y la abortación de activación ejecutan un preflight de propiedad antes de detener procesos, modos de compartición, YAML, PIDFILE, STATE, rutas, DNS o TUN. Si el preflight falla no se modifica ningún recurso.

Quedan pendientes para fases posteriores el manifiesto completo `/etc/proxy-manager/manifest.json`, los UUID de perfiles NetworkManager, el journal de operaciones y la migración/adopción explícita de tablas legacy.

Si una tabla existe pero no está identificada:
1. No borrarla.
2. Inspeccionar su estructura.
3. Informar del conflicto.
4. Ofrecer migración explícita cuando corresponda.

### 8.2. Mecanismo objetivo completo

Utilizar:
- Manifiesto propiedad de root.
- Validación estructural de las tablas.
- Identificación de recursos creados por la aplicación.
- Migración explícita de instalaciones legacy.
- Rechazo de tablas desconocidas.

Ubicación propuesta:

```text
/etc/proxy-manager/manifest.json
```

El manifiesto no debe contener secretos, debe ser propiedad de root con permisos restrictivos y actualizarse atómicamente.

Además del registro mínimo de propiedad nftables, el manifiesto completo deberá registrar al menos:
- Versión del esquema.
- Identificador de instalación.
- Recursos propios.
- Nombre de tabla nftables.
- UUID de perfiles NetworkManager.
- Estado de migración.
- Información necesaria para recuperación.

### 8.3. owner y persist

No utilizar `flags owner,persist` como mecanismo central de identidad o propiedad de Proxy Manager.

`owner` está ligado a la conexión Netlink creadora. `persist` permite que una tabla sobreviva al cierre de dicha conexión y pueda ser adoptada posteriormente.

No identifica por sí mismo a la aplicación ni impide que otro proceso root adopte la tabla.

La arquitectura inicial no mantiene una conexión Netlink permanente ni un daemon de propiedad.

No introducir estos flags sin una justificación y pruebas específicas.

## 9. input_guard y roles de interfaces

U1A-4 corrigió la generación y validación del kill switch para separar roles:

- Las reglas de clientes se generan para todas las interfaces configuradas de hotspot y Ethernet, deduplicadas y excluyendo siempre la interfaz upstream. Las redes CIDR se conservan por interfaz; si una misma interfaz aparece con redes incompatibles, la generación se rechaza.
- `input_guard` y `forward_guard` no incluyen reglas de clientes para el upstream. `output_guard` solo concede al upstream las excepciones SOCKS5 TCP/UDP y DHCPv4, sin heredar excepciones LAN por coincidir con hotspot/Ethernet.
- `forward_guard` usa `type filter hook forward priority -5; policy drop;`. Solo permite explícitamente IPv4 de las redes de clientes configuradas hacia el TUN y el retorno `ct state established,related ip daddr <red-cliente>` desde el TUN hacia la interfaz cliente correspondiente. Cualquier forwarding desde `veth*`, `docker0`, `virbr0`, interfaces desconocidas, el upstream o el TUN hacia una salida no autorizada queda descartado por la política por defecto; no se depende únicamente de nombres de interfaz para denegar.
- La validación comprueba la estructura por cadena, la cabecera exacta con `policy drop` y las reglas de retorno de `forward_guard`, el orden de las reglas por interfaz (incluido `ct state established,related` antes de `ip saddr != <CIDR> drop` en `input_guard`), la ausencia de reglas de clientes sobre el upstream y que el upstream registrado en `ProxyState` coincida con la ruta específica al servidor SOCKS5 (`ip -4 route get <proxy_ip>`), no con la ruta por defecto hacia TUN.
- El estado de protección distingue válido, ausente, degradado por discrepancia de upstream e indeterminado. Una discrepancia o incertidumbre no retira ni reemplaza la tabla existente.
- Activar hotspot o Ethernet sobre el upstream, o con upstream discrepante/indeterminado, se rechaza antes de ejecutar efectos secundarios (`nmcli`, `sysctl`, nftables o archivos de estado).
- La tabla se instala cubriendo desde el inicio todas las interfaces configuradas; activar o desactivar modos de compartición no reinstala nftables si la verificación ya es válida.

El registro mínimo de propiedad de la tabla nftables está implementado en U1A-5; quedan pendientes el manifiesto completo, la adopción/migración legacy y un parser semántico genérico de `nft list table`. La validación actual del formato de salida está probada con reglas generadas/mocks; la compatibilidad real del formato entre Arch/CachyOS y Fedora queda pendiente de validación en ambas distribuciones.

No declarar activo el kill switch si se han aplicado reglas de clientes sobre el upstream o si falta alguna regla crítica.

## 10. NetworkManager y propiedad de perfiles

Los perfiles actuales usan nombres como:
- `Proxy-Hotspot`
- `Proxy-Ethernet`

El código de reparación puede modificar perfiles existentes con esos nombres mediante `nmcli connection modify`.

El nombre no demuestra propiedad.

La arquitectura objetivo debe:
- Registrar UUID de los perfiles creados por Proxy Manager.
- No modificar perfiles desconocidos silenciosamente.
- No borrar perfiles ajenos.
- Validar `connection.autoconnect=no` en todos los perfiles gestionados (hotspot y Ethernet) antes de declararlos válidos o activarlos.
- Guardar la configuración anterior cuando se necesite restauración.
- Detectar cambios posteriores realizados por el usuario.
- Comparar la configuración actual con la esperada.
- Solicitar confirmación ante conflictos.
- Distinguir identidad, propiedad y estado de configuración.

El manifiesto debe registrar UUID, pero un UUID por sí solo no basta para asumir que el perfil sigue intacto.

Para perfiles legacy sin manifiesto, la migración debe ser explícita y reversible cuando sea posible.

## 11. Arquitectura objetivo: separación de privilegios

### 11.1. Objetivo

La GUI y la CLI deben ejecutarse como usuario normal.

Las operaciones administrativas deben realizarse mediante un helper pequeño, instalado en una ruta protegida y propiedad de root.

Ubicación propuesta:

```text
/usr/libexec/proxy-manager/proxy-manager-helper
```

El helper debe:
- Ser propiedad de root.
- No estar dentro de directorios modificables por usuarios normales.
- No depender del directorio actual.
- Utilizar rutas absolutas para herramientas externas.
- Validar cada argumento.
- Tener acciones cerradas.
- No ejecutar comandos arbitrarios.
- No aceptar rutas de configuración arbitrarias.
- No aceptar YAML arbitrario.
- No confiar en variables de entorno del llamador.

### 11.2. Comunicación

La primera implementación utilizará `pkexec` y PolicyKit.

No introducir D-Bus ni un daemon permanente en la primera etapa.

Definir una abstracción `ProxyBackend` para que la GUI no dependa directamente de la implementación del transporte. D-Bus podrá evaluarse posteriormente sin rediseñar la interfaz.

Las operaciones deben agruparse por acción lógica. Una activación completa debe requerir una autorización, no una autorización por cada comando interno.

### 11.3. Acciones cerradas

Ejemplos de acciones previstas:

```text
verify
activate-proxy
deactivate-proxy
activate-hotspot
deactivate-hotspot
activate-ethernet
deactivate-ethernet
repair-hotspot
repair-ethernet
install-tun2socks
uninstall
```

Esta lista es una propuesta inicial. La implementación puede subdividirla cuando exista una necesidad de autorización distinta.

No debe existir una acción genérica equivalente a ejecutar un comando del sistema.

### 11.4. PolicyKit

Utilizar políticas separadas por operación lógica.

- `verify`: solo lectura, potencialmente `allow_active=yes`.
- Operaciones que modifican el sistema: `auth_admin`.
- No utilizar `allow_any=yes`.
- No utilizar autorizaciones administrativas persistentes (`_keep`) si se requiere autenticación por operación.

Con `pkexec`, mapear correctamente el ejecutable y su subcomando mediante:

- `org.freedesktop.policykit.exec.path`
- `org.freedesktop.policykit.exec.argv1`

El helper debe validar independientemente:
- Número exacto de argumentos.
- Acción permitida.
- Tipos y rangos.
- Ausencia de argumentos extra.
- Ausencia de rutas o comandos arbitrarios.

`argv1` no valida los argumentos posteriores.

No usar `command_line` como mecanismo de autorización.

La acción `verify` no puede realizar modificaciones ni proporcionar acceso genérico a archivos o secretos.

Documentar el agente de autenticación requerido en Hyprland, por ejemplo `hyprpolkitagent`, y probar su funcionamiento real.

### 11.5. PATH y programas externos

El helper no debe confiar en `PATH` heredado.

Usar rutas absolutas para herramientas como:
- `ip`
- `nft`
- `nmcli`
- `sysctl`
- `resolvectl`
- `systemctl`
- `curl`
- `tun2socks`

Verificar que las rutas y binarios utilizados no sean sustituibles por usuarios sin privilegios.

No exagerar el riesgo actual de `find_in_path`: su impacto depende del entorno de elevación. Sí es obligatorio eliminar esa dependencia del helper futuro.

### 11.6. Comandos externos

Mantener:

```rust
Command::new("program").args([...])
```

No introducir `sh -c` ni interpolación de shell.

Toda entrada externa debe validarse antes de utilizarse como argumento.

No confiar en que usar `Command::new` basta para validar argumentos o evitar opciones peligrosas del programa invocado.

## 12. GUI, CLI y estado

### 12.1. GUI

La GUI se ejecuta como usuario normal.

No debe elevarse completa a root.

Debe invocar operaciones administrativas mediante el backend y el helper.

La interfaz debe seguir ofreciendo:
- Panel de estado.
- Proxy.
- Hotspot.
- Ethernet.
- Herramientas.
- Registro.
- Ajustes.
- Ayuda.

Preservar funcionalidades actuales, incluidos los controles de reparación de perfiles.

### 12.2. CLI

La CLI debe ejecutarse como usuario normal y delegar operaciones privilegiadas al helper.

Conservar la compatibilidad con:
- Menú numerado.
- Opciones actuales.
- `--doctor`.
- `--version`.
- Acciones internas durante la migración.

No cambiar números de opciones ni formatos sin una migración explícita.

### 12.3. --doctor y --version

Deben continuar funcionando sin root.

`--doctor` puede ofrecer un diagnóstico parcial sin privilegios.

Una futura verificación completa puede usar el helper de solo lectura, con una política estrictamente limitada.

`--version` no debe requerir helper ni autorización.

### 12.4. --internal-action

Actualmente la GUI utiliza `--internal-action` para invocar operaciones mediante subprocesos.

No asumir que invocarlo sin root concede privilegios: la ejecución hereda los permisos efectivos del proceso llamador.

Durante la migración:
- Mantener compatibilidad donde sea necesario.
- Trasladar operaciones administrativas al helper.
- Mantener acciones de usuario/solo lectura donde corresponda.
- No conservar un camino privilegiado sin PolicyKit.
- Deprecar gradualmente la interfaz cuando el helper esté probado.

### 12.5. status.json

Guardar la última instantánea de estado en:

```text
~/.local/state/proxy-manager/status.json
```

Debe:
- Pertenecer al usuario.
- Tener permisos privados.
- No contener credenciales.
- Actualizarse atómicamente.
- Incluir fecha/hora de la última verificación.
- Distinguir estado verificado de estado histórico/caché.

El helper devuelve datos estructurados y la GUI escribe la caché.

No hacer que el helper root escriba directamente en el directorio personal del usuario.

Al abrir la aplicación:
- Mostrar el último estado conocido como no verificado.
- Ofrecer verificación manual.
- Actualizar la instantánea si el estado real difiere.
- No ejecutar reparaciones automáticas durante la verificación.

**La caché nunca es fuente autoritativa para realizar operaciones.** Antes de modificar el sistema, el helper debe comprobar el estado real.

## 13. Sin daemon permanente inicialmente

La primera arquitectura no tendrá un supervisor o daemon permanente.

Comportamiento esperado:
- El helper ejecuta una operación privilegiada.
- Inicia los procesos necesarios.
- Registra el estado.
- Termina cuando la operación está completada.
- tun2socks continúa funcionando después.
- Cerrar la GUI no debe detener el proxy.

No habrá supervisión automática cuando tun2socks falle mientras la GUI está cerrada.

En caso de fallo:
- El kill switch debe seguir protegiendo la salida.
- La siguiente verificación manual debe detectar la inconsistencia.
- No reparar automáticamente durante una consulta de estado.

Un daemon o supervisor podrá evaluarse en una etapa futura, si existe una necesidad demostrada.

## 14. Modularización progresiva

Introducir `src/lib.rs` para compartir lógica entre GUI, CLI y helper.

Estructura orientativa:

```text
src/
├── main.rs
├── lib.rs
├── gui.rs
├── cli.rs
├── bin/
│   └── proxy-manager-helper.rs
└── core/
    ├── config.rs
    ├── state.rs
    ├── command.rs
    ├── interfaces.rs
    ├── socks5.rs
    ├── tun.rs
    ├── tun2socks.rs
    ├── firewall.rs
    ├── dns.rs
    ├── proxy.rs
    ├── hotspot.rs
    ├── ethernet.rs
    ├── manifest.rs
    └── transaction.rs
```

No es obligatorio usar exactamente esta estructura.

Crear módulos cuando existan límites funcionales claros.

Orden recomendado:
1. Extraer lógica pura y utilidades.
2. Separar configuración y estado.
3. Separar detección y validación de interfaces.
4. Separar SOCKS5 y tun2socks.
5. Separar firewall y DNS.
6. Separar proxy y compartición.
7. Separar GUI y CLI.
8. Incorporar helper como binario independiente.

No mezclar una extracción mecánica con cambios de comportamiento importantes.

Cada extracción debe compilar y preservar las funciones existentes.

## 15. Manifiesto, journal y recuperación

El manifiesto registra los recursos propios de Proxy Manager.

Debe distinguir:
- Recursos creados.
- Recursos modificados con copia de seguridad.
- Recursos legacy adoptados explícitamente.
- Recursos externos que no pertenecen a la aplicación.

Considerar un journal de operaciones para evitar inconsistencias entre la modificación del sistema y la escritura del manifiesto.

Casos que deben contemplarse:
- Se crea la tabla y falla la escritura del manifiesto.
- Se crea un perfil NM y falla el registro del UUID.
- El proceso termina entre dos pasos.
- El manifiesto está corrupto.
- El usuario modifica un recurso creado por Proxy Manager.
- Se encuentra un recurso legacy sin identificación.

No interpretar una inconsistencia como autorización para borrar recursos desconocidos.

La recuperación debe ser explícita, idempotente y verificable.

## 16. Instalación y desinstalación

### Instalación objetivo

Instalar una vez el helper en una ubicación protegida, junto con sus archivos de PolicyKit.

La GUI puede distribuirse en espacio de usuario.

El helper no debe ubicarse en directorios temporales o modificables por usuarios normales.

Comenzar con un empaquetado sencillo para las distribuciones objetivo. Valorar AppImage únicamente para la GUI, nunca para alojar el helper privilegiado.

### Desinstalación objetivo

La desinstalación completa debe eliminar únicamente los recursos de los que la aplicación pueda demostrar propiedad.

Orden:
1. Detectar modos activos.
2. Desactivar proxy y compartición de forma segura.
3. Restaurar DNS, rutas, interfaces, `ip_forward` y perfiles.
4. Verificar el estado local de la red.
5. Comprobar que los recursos propios se han retirado.
6. Eliminar manifiesto, configuración, archivos, políticas y helper cuando la recuperación sea segura.

No utilizar `curl google.com` como criterio obligatorio: la disponibilidad de Internet no demuestra que la configuración local esté restaurada.

Si no se puede demostrar un estado seguro:
- Detener la eliminación final.
- Conservar el helper de recuperación.
- Informar qué recurso impide completar la operación.
- No borrar protecciones por fuerza.

No eliminar paquetes del sistema ni un tun2socks preexistente si no se puede demostrar que fueron instalados por Proxy Manager.

Para recursos de versiones anteriores sin manifiesto, exigir migración o adopción explícita.

## 17. dump_context.sh

El script de volcado de contexto sigue siendo útil para auditorías, pero el volcado siempre debe revisarse antes de compartirse porque puede incluir configuraciones locales con secretos escritas en archivos no cubiertos por los patrones.

Protecciones ya implementadas en Fase 0:
- Excluir por defecto `.env`, claves, credenciales, `.curlrc` y `proxy-manager.conf`.
- Excluir cachés y artefactos de Graphify.
- Permitir patrones de exclusión adicionales mediante `DUMP_EXTRA_EXCLUDES`.
- Permitir la inclusión explícita de archivos sensibles solo con `DUMP_INCLUDE_SENSITIVE=1`, mostrando una advertencia.
- Aplicar `umask 077`, ajustar el archivo de salida a permisos `0600` cuando sea posible y rechazar un archivo de salida que sea enlace simbólico.
- Excluir el propio archivo de salida del volcado y advertir antes de generarlo, recomendando revisarlo antes de compartirlo.

Mejoras todavía pendientes:
- El árbol de directorios puede mostrar nombres de archivos sensibles aunque su contenido y resumen estén excluidos.
- No existe una garantía de que archivos con secretos no incluidos en los patrones por defecto sean detectados; la revisión humana previa sigue siendo obligatoria.

No eliminar el script.

## 18. Compatibilidad que debe preservarse

Salvo migración explícita, preservar:

- Opciones numeradas de la CLI.
- `--doctor`.
- `--version`.
- Compatibilidad temporal con `--internal-action`.
- Formato actual de `/etc/proxy-manager.conf`.
- Archivos de estado y compatibilidad con formatos legacy cuando sea viable.
- Nombre de tabla configurado por el usuario, incluida la tabla antigua `p51_proxy_guard`.
- Nombres de perfiles NetworkManager existentes.
- Parámetros de red configurables.
- Comportamiento de DNS UDP/DoT.
- Instalador y verificación SHA-256 de tun2socks.
- Funciones de diagnóstico y reparación de la GUI.

No renombrar automáticamente tablas o perfiles de usuario.

Si una decisión de seguridad requiere cambiar un formato, implementar migración y documentar compatibilidad.

## 19. Pruebas y calidad

### Baseline obligatorio

Antes de una fase significativa, registrar:

```bash
cargo fmt --check
cargo check
cargo test
cargo build --release
./proxy-manager --doctor
```

Si el binario no existe, compilarlo primero según el procedimiento del proyecto.

Registrar los resultados reales, incluidos fallos preexistentes. Si `cargo fmt --check` o `cargo clippy` no están disponibles porque faltan componentes del toolchain, documentarlo como limitación del entorno sin instalarlos sin autorización.

Diferenciar siempre:
- pruebas unitarias con mocks o lógica pura;
- pruebas de integración en entornos aislados;
- inspecciones o validaciones reales del sistema anfitrión.

Las pruebas con mocks no demuestran el comportamiento real de nftables, rutas, TUN, NetworkManager, DNS, conectividad ni suspensión/reanudación.

La comprobación individual de formato debe limitarse realmente a los archivos modificados por la unidad. No asumir que `skip_children=true` es una garantía estable de `rustfmt`; es una opción inestable. No reformatees archivos Rust ajenos a la unidad para hacer pasar una comprobación global.

Registrar el baseline de Clippy únicamente a partir de una ejecución real. Si no existe registro de ejecución, indicar que está pendiente de establecer y no clasificar advertencias como preexistentes sin evidencia.

### Pruebas unitarias

Priorizar lógica pura:
- Parseo de configuración.
- Validación de IP, CIDR, interfaces y nombres.
- Serialización.
- Generación de reglas nftables.
- Validación estructural y orden de reglas.
- Máquina de estados.
- Manifiesto y journal.
- Migración de formatos.
- Sanitización y manejo de secretos.

No depender de una red real para probar lógica pura.

### Pruebas de integración

Utilizar mocks, network namespaces, contenedores o máquinas virtuales cuando corresponda.

Probar:
- Éxito y fallo de comandos externos.
- Fallos parciales.
- Rollback.
- Terminación inesperada.
- Proceso tun2socks que muere.
- Descriptor TUN heredado.
- Cambio de UID/GID.
- Permisos de archivos.
- Argumentos adicionales maliciosos al helper.
- Políticas de autorización.
- Tablas nftables desconocidas.
- Perfiles NetworkManager ajenos o modificados.
- Interfaz upstream coincidente con una interfaz de clientes.
- Credenciales especiales y ausencia de secretos en logs/argv.

No modificar la red real del usuario en pruebas automatizadas.

### Calidad

- No introducir nuevas advertencias.
- No ignorar errores de comandos críticos.
- No asumir que una operación tuvo éxito porque el proceso terminó sin bloquear.
- Verificar estado real después de operaciones relevantes.
- No eliminar verificaciones de seguridad para hacer que una prueba pase.
- No afirmar que se ejecutaron pruebas de red si solo se hicieron pruebas unitarias.

Cuando sea viable, usar:

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

Diferenciar advertencias nuevas de las preexistentes. Si el baseline de Clippy no está establecido, registrar el commit, fecha, versiones de `rustc`/`cargo clippy`, comando y salida real antes de clasificar advertencias.

## 20. Dependencias y compatibilidad del sistema

No añadir crates sin demostrar:
- Qué problema resuelven.
- Por qué las APIs existentes no bastan.
- Coste de mantenimiento.
- Compatibilidad con Rust estable.
- Impacto en Arch/CachyOS y Fedora.

No cambiar versiones de dependencias por iniciativa propia.

Verificar las versiones del kernel y las herramientas del sistema cuando una característica dependa de ellas.

No asumir que una distribución ofrece exactamente la misma versión de nftables, NetworkManager, systemd o PolicyKit que otra.

## 21. Orden de implementación acordado

El siguiente orden es la referencia de trabajo. Puede cambiarse si una dependencia técnica lo justifica y se documenta.

### Secuencia operativa inmediata (prioridad actual)

Antes de ampliar la arquitectura:

1. V-01: validar en un entorno aislado la versión publicada actual, antes de cambiar código.
2. SEC-01: eliminar la exposición de la contraseña WPA en argv e IPC interno.
3. V-02: repetir las pruebas pertinentes después de SEC-01.
4. DNS-01: corregir la distinción entre servicio `systemd-resolved` inactivo y error de consulta.
5. QA-01: establecer baseline de calidad, revisar warnings, formato y disponibilidad de Clippy.
6. Estabilización personal: probar funcionamiento habitual, recuperación, persistencia, diagnóstico y seguridad en el P51 con CachyOS.

Las fases arquitectónicas 3 y 4 se mantienen como objetivos posteriores y no son el siguiente paso inmediato mientras existan problemas de seguridad y validación pendientes. La fase 5 se aplaza hasta que exista una necesidad técnica demostrada. La fase 6 se ampliará cuando la aplicación requiera formalmente manifiesto, journal, migración y desinstalación completa. La fase 7 se abordará cuando exista interés real en distribuir la aplicación. Estas fases no deben convertirse en trabajo inmediato solo porque estén descritas en la arquitectura objetivo.

### Fases históricas y arquitectónicas

### Fase 0 — Baseline y prototipos

- Confirmar commit y estado local.
- Ejecutar pruebas existentes.
- Identificar todos los secretos que pasan por argumentos o logs.
- Probar alternativas TUN aisladas: A (`fd://N` con descriptor heredado) y B (TUN persistente con propietario no privilegiado). No asumir `fd://` como única vía.
- Probar `SO_BINDTODEVICE` sin privilegios.
- Verificar routing en namespaces/VM aislados; no modificar la red real del host en baseline ni prototipos.
- Evaluar la transmisión de credenciales sin argv (configuración YAML privada de tun2socks, `curl -q --config -`, alternativa WPA sin argv para `nmcli`).
- Evaluar limitaciones de UDP ASSOCIATE (validación del endpoint de relay y estrategia de UID).
- Dejar documentados resultados, limitaciones y prototipos reproducibles saneados.

No es necesario invertir tiempo en `owner,persist` si ya se ha decidido que no serán el mecanismo de propiedad.

### Fase 1 — Correcciones inmediatas de seguridad

Prioridad:
1. Eliminar secretos de argv de tun2socks.
2. Eliminar secretos de argv de curl.
3. Eliminar la contraseña WPA de argv y de la comunicación interna.
4. Evitar que tun2socks registre la URI SOCKS5.
5. Proteger el log contra archivos preexistentes y enlaces simbólicos.
6. Impedir borrar tablas nftables desconocidas.
7. Corregir `input_guard`.
8. Validar orden y contenido de las reglas.

No mezclar estas correcciones con una gran refactorización.

### Fase 2 — Modularización

- Introducir `src/lib.rs`.
- Extraer módulos progresivamente.
- Añadir pruebas unitarias.
- Preservar comportamiento.

### Fase 3 — Helper privilegiado

- Helper mínimo en ruta protegida.
- Acciones cerradas.
- Políticas PolicyKit.
- Lectura y escritura separadas.
- Validación independiente de argumentos.
- Pruebas negativas de autorización.

### Fase 4 — GUI y CLI sin root

- Introducir `ProxyBackend`.
- Migrar operaciones administrativas al helper.
- Mantener compatibilidad temporal.
- Incorporar `status.json`.
- Añadir verificación manual del estado real.

### Fase 5 — tun2socks sin privilegios

Solo después de superar las pruebas técnicas:
- Transferencia de FD.
- Configuración tipada.
- Proceso no privilegiado.
- Gestión segura de credenciales.
- Persistencia al cerrar GUI.
- Rollback y fail-closed.

### Fase 6 — Manifiesto, migración y desinstalador

- Registro de recursos.
- UUID de perfiles.
- Propiedad de tablas.
- Journal.
- Migración legacy.
- Recuperación.
- Desinstalación segura.

### Fase 7 — Distribución

- Paquete Arch/CachyOS.
- Paquete Fedora.
- Instalación protegida del helper.
- Distribución independiente de GUI.

## 22. Criterios de aceptación globales

Estos criterios corresponden a la finalización de la migración arquitectónica completa (fases 3–7) y no son una exigencia para implementar prematuramente todas esas fases antes de estabilizar la aplicación personal. La migración no se considera terminada hasta cumplir:

1. GUI y CLI no requieren ejecutarse como root.
2. Las operaciones administrativas se autorizan mediante el helper.
3. El helper no acepta comandos ni rutas arbitrarias.
4. No hay credenciales en argv ni logs.
5. El YAML de tun2socks no puede ejecutar comandos externos suministrados por la GUI.
6. El kill switch conserva el comportamiento fail-closed.
7. `input_guard` no bloquea incorrectamente el upstream.
8. No se borran tablas nftables o perfiles NetworkManager ajenos.
9. El manifiesto permite identificar recursos de la aplicación y recuperarse de fallos parciales.
10. El proxy sigue funcionando al cerrar la GUI.
11. La verificación distingue estado real de caché.
12. La desinstalación restaura el sistema o conserva el helper de recuperación.
13. Las funciones CLI, GUI y diagnósticos existentes continúan disponibles o tienen una migración documentada.
14. Las pruebas de seguridad y recuperación se ejecutan sin modificar la red real del usuario.

## 23. Regla final de comportamiento del agente

La prioridad al implementar es:

**Seguridad de red y de credenciales > recuperación del sistema > compatibilidad > arquitectura limpia > comodidad de implementación.**

No sacrificar una garantía de seguridad para simplificar el código.

No asumir que una propuesta arquitectónica ya está implementada.

No convertir hallazgos históricos en hechos actuales sin revisar el repositorio.

No ampliar el alcance de una tarea sin necesidad.

Cuando una tarea esté terminada, entregar un informe breve, preciso y verificable.

## 24. Git: inspección, commits y publicación manual autorizada

El agente ejecutor realiza las validaciones y crea commits locales revisables al completar cada unidad aprobada. No publica automáticamente en `origin/main`: la publicación requiere solicitud o autorización expresa del usuario y no se asume que la autorización para crear un commit incluya la de publicarlo.

### 24.1. Inspección obligatoria antes de editar

1. Comprueba la rama actual.
2. Comprueba el HEAD actual.
3. Actualiza la referencia remota mediante `git fetch origin`.
4. Actualiza o verifica explícitamente la referencia de seguimiento de `main` con un refspec adecuado.
5. Comprueba el SHA remoto de `refs/heads/main`.
6. Comprueba si la rama local está sincronizada con `origin/main` y si existe divergencia.
7. Inspecciona `git status --short`, los cambios rastreados y los archivos sin seguimiento.
8. Inspecciona los diffs y el estado del índice (`git diff --cached`).

Antes de cualquier publicación autorizada, la rama debe ser `main` y deben revisarse los cambios locales y remotos. Si la rama local no está sincronizada con `origin/main`, existe divergencia, hay cambios ajenos mezclados o el remoto avanzó, no cambies de rama, no hagas pull, merge, rebase, reset ni force push; conserva el trabajo y detente informando la situación.

### 24.2. Protección de cambios ajenos

- Preserva todos los cambios preexistentes del usuario.
- No modifiques, elimines, muevas, leas ni añadas al staging el archivo sin seguimiento `reset`.
- No sobrescribas modificaciones que no pertenezcan a la tarea.
- Si un archivo que necesitas modificar contiene cambios previos ajenos, detente y reporta el conflicto.
- No incluyas archivos ajenos en el commit.
- Añade al staging únicamente rutas explícitas y revisadas.

Está prohibido utilizar `git add -A`, `git add .`, `git reset`, `git rebase`, `git commit --amend`, `git push --force` y `git push --force-with-lease`. No descartes cambios del usuario para conseguir un estado limpio.

### 24.3. Commit local

- Crea un commit local por cada unidad de trabajo completada.
- El commit debe incluir exclusivamente los archivos necesarios para esa unidad.
- Revisa el diff completo antes de añadir archivos al staging.
- Revisa el staging completo (`git diff --cached`) antes de confirmar.
- No incluyas archivos temporales, binarios accidentales, secretos ni archivos ajenos.
- Usa un mensaje de commit descriptivo y coherente con el cambio.
- No modifiques ni reemplaces commits anteriores.

### 24.4. Publicación manual autorizada y verificación

1. Crea commits locales revisables al completar cada unidad aprobada.
2. No hagas push automáticamente tras crear un commit.
3. Publica únicamente cuando el usuario lo solicite o autorice expresamente; la autorización para crear un commit no autoriza su publicación.
4. No alteres commits existentes (`amend`, `rebase`, `reset` ni force push).

Cuando exista autorización expresa de publicación:

1. Comprueba que el commit contiene únicamente los cambios de la tarea.
2. Comprueba que el árbol de trabajo no contiene cambios ajenos que comprometan la publicación.
3. Comprueba que la rama sigue siendo `main`.
4. Comprueba que el remoto corresponde al repositorio esperado y que `origin/main` no avanzó ni divergió.
5. Ejecuta un push normal a `origin/main`.
6. Comprueba el SHA remoto con `git ls-remote origin refs/heads/main`.
7. Verifica que el SHA remoto coincide exactamente con el commit local publicado.

No publiques si alguna validación obligatoria falla, hay cambios ajenos mezclados, el estado Git no es el esperado, el remoto avanzó o existe divergencia, no se puede comprobar el resultado o el commit contiene archivos no autorizados. Si el push es rechazado porque el remoto avanzó, no lo fuerces ni resuelvas la divergencia automáticamente: conserva el commit local e informa.

Nunca afirmes que el push fue exitoso sin comprobar que el SHA remoto coincide con el commit local.

## 25. Documentación, README y Graphify

- `README.md` debe actualizarse cuando cambie el comportamiento observable, la configuración, la instalación, la arquitectura, las limitaciones o la estructura del proyecto.
- `docs/ROADMAP.md` registra fases, unidades completadas, deuda técnica, prioridades, limitaciones, evidencias y estado de validación. No sustituye las invariantes de `AGENTS.md` y no debe confundir fases arquitectónicas generales con unidades concretas de trabajo.
- Los pendientes del ROADMAP deben indicar identificador, estado, prioridad justificada, descripción, evidencia (archivo/función), objetivo y criterio verificable de resolución.
- No marques como completado algo que solo compila o tiene pruebas simuladas.
- Graphify debe regenerarse cuando se añadan, eliminen, renombren o muevan archivos o módulos, o cuando cambien significativamente sus responsabilidades o dependencias. Utiliza el procedimiento documentado en `README.md`.
- Comprueba que `graphify-out/graph.json` y `graphify-out/GRAPH_REPORT.md` representan la estructura actual; incluye los artefactos generados en la unidad documental correspondiente.
- No es necesario regenerar Graphify por cambios funcionales que no alteren la estructura ni las relaciones arquitectónicas relevantes.
- Actualiza también el árbol de archivos y las responsabilidades de los módulos en `README.md`.
- No escribas manualmente `graph.json` ni `GRAPH_REPORT.md` ni sustituyas la herramienta por contenido inventado.
- Si Graphify no está disponible o falla, informa y no declares Graphify actualizado.
- El informe de Graphify puede registrar como referencia el HEAD anterior al commit documental que aún no existe; comprueba que se generó después de los cambios y sobre los archivos actuales.
