# ROADMAP — Proxy Manager

Estado de referencia: commit `0f3fefe550a2e40d579ae55c3f3176d1117593e6` (`feat(nm-01h): complete NM ownership recovery and documentation`), publicado en `origin/main` y verificado el 2027-01-01.
Fecha de revisión: 2027-01-01.

Este documento registra fases arquitectónicas, unidades funcionales completadas,
deuda técnica, limitaciones, prioridades y estado de validación.
No sustituye las invariantes de seguridad de `AGENTS.md`.

Las fases arquitectónicas generales descritas en `AGENTS.md` (sección 21) y las
unidades concretas de trabajo de seguridad (por ejemplo F3-00, F3-02 y F3-03)
son planificaciones distintas. Completar una unidad no implica dar por completada
una fase arquitectónica entera.

## 1. Unidades funcionales completadas

Los hashes siguientes fueron verificados en el repositorio local y en
`origin/main` durante esta revisión.

### F3-00 — Preservar el kill switch durante la recuperación

- Estado: COMPLETADO.
- Commit: `2fcfcf813bc8c9037319d878d611b086b9abba6b`.
- Resultado: la recuperación de sesiones residuales limpia restos sin retirar
  el kill switch existente; la actualización de reglas usa un único batch
  transaccional y contempla fallos entre nftables y la persistencia del registro
  de propiedad; la desactivación explícita mantiene la retirada protegida por
  verificación de propiedad.
- Validación: pruebas unitarias con `MockNft` y conectividad inyectada; no se
  ejecutaron pruebas contra nftables real.

### F3-02 — Bloquear forwarding no contemplado con policy drop

- Estado: COMPLETADO.
- Commit: `719ece28e5e7e817083f02e7558a2728afba21a2`.
- Resultado: `forward_guard` usa
  `type filter hook forward priority -5; policy drop;`, permite únicamente
  IPv4 de redes cliente configuradas hacia el TUN y el retorno
  establecido/relacionado hacia la red cliente, y bloquea forwarding desde
  interfaces no contempladas.
- Validación: tests del generador, validador estructural y evaluador de reglas
  con mocks. No se validó sobre nftables real.

### F3-03 — Limpieza verificable y recuperación ante fallos parciales

- Estado: IMPLEMENTADO Y PUBLICADO, PENDIENTE DE VALIDACIÓN REAL.
- Commit: `429d8bfc3d1102363a5b3a0f164bc0d5ed170b62`.
- Resultado:
  - resultados explícitos de limpieza (`Ausente`, `Limpiado`, `Fallo`,
    `Indeterminado`);
  - verificación posterior de rutas, TUN y DNS mediante `LimpiezaSistema`;
  - conservación de `PIDFILE`/`STATE` ante fallos o estados indeterminados;
  - la recuperación residual no retira el kill switch;
  - la desactivación explícita verifica la limpieza de recursos antes de
    retirar la protección y conserva el estado si la retirada falla;
  - las rutas de aborto no eliminan `PIDFILE` anticipadamente.
- Validación: 161 tests con mocks (`MockLimpieza` y `MockNft`), `cargo check`,
  `cargo test` y `cargo build --release` en el entorno de desarrollo.
- Limitación de validación: no se probaron rutas, TUN, DNS ni nftables sobre la
  red real del host.

### NM-01 — Propiedad de perfiles NetworkManager (A–H)

- Estado: IMPLEMENTADO Y PUBLICADO; VALIDACIÓN REAL DE NETWORKMANAGER PENDIENTE (V-01).
- Commit final NM-01H: `0f3fefe550a2e40d579ae55c3f3176d1117593e6`.
- Resultado: registro `/etc/proxy-manager/nm-ownership`, identificación por UUID, creación recuperable, reparación con deriva confirmada, adopción legacy explícita, protección del ciclo de vida, estado Ethernet v2 y recuperación conservadora.
- Validación: pruebas automatizadas con mocks (69 librería + 118 binario en la ejecución final de NM-01H), `cargo check`, `cargo build --release` y `git diff --check`. No se validó NetworkManager real ni se modificaron perfiles, rutas, DNS o nftables del host.

## 2. Incumplimientos y deuda técnica pendiente

### NM-01. Propiedad de perfiles NetworkManager

- Estado: COMPLETADA E IMPLEMENTADA (VALIDACION REAL DE NETWORKMANAGER PENDIENTE).
- Prioridad: ALTA.
- Descripción: creación, reparación, adopción, activación, desactivación,
  estado, rollback y diagnósticos de perfiles NetworkManager utilizan UUID
  verificado y el registro `/etc/proxy-manager/nm-ownership`; la coincidencia de
  nombre no demuestra propiedad.
- Evidencia: `src/core/nm.rs`, `src/main.rs`, `src/gui.rs`, `src/cli.rs`.
- Diseño final:
  - registro dedicado `schema=1` con roles hotspot/ethernet, estados
    `creating`/`preparing`/`owned`, `op_id`, UUID, nombre, nombre temporal,
    tipo, interfaz y huella SHA-256 de propiedades no secretas;
  - persistencia root `0600` en directorio `0700`, bloqueo `flock`, rechazo de
    symlink/no regular/permisos inseguros, escritura atómica con
    `fsync`/`renameat` y comprobación condicional;
  - adaptador tipado único (`NmBackend`/`RealNmBackend`) con selector explícito
    `uuid <uuid>`, ausencia confirmada distinta de error y rechazo de ambigüedad;
  - creación recuperable `creating` -> `preparing` -> `owned`; una interrupción
    en `creating` se conserva y requiere recuperación explícita (el nombre
    temporal no prueba propiedad);
  - adopción legacy explícita en CLI/GUI con confirmación vinculada al UUID y
    revalidación previa; sin ruta en `--internal-action`;
  - deriva externa detectada y reparación distinta, confirmada con
    `REPARAR <UUID>`;
  - estado Ethernet v2 con UUID/tipo/interfaz previos; estados legacy solo con
    nombre se conservan y exigen recuperación manual;
  - `run_doctor`, GUI y estados CLI distinguen propio, deriva, legacy, ajeno,
    ausente, desaparecido, pendiente e indeterminado.
- Subfases:
  - NM-01A: modelo puro de propiedad y registro en `src/core/nm.rs` (completado).
  - NM-01B: persistencia atómica con bloqueo exclusivo en `src/main.rs` (completado).
  - NM-01C: adaptador tipado `NmBackend`/`NmRegistry` y `RealNmBackend` (completado, probado con mocks).
  - NM-01D: proteccion del ciclo hotspot con UUID y registro (completado).
  - NM-01E: proteccion del perfil Ethernet reutilizando el modelo comun (completado).
  - NM-01F: adopcion legacy explicita con confirmacion en CLI/GUI y revalidacion previa al registro (completado, pruebas con mocks).
  - NM-01G: ciclo de vida por UUID verificado, estado Ethernet v2 y restauracion conservadora (completado, pruebas con mocks).
  - NM-01H: recuperacion conservadora de `creating`/`preparing`/`owned`, pruebas de regresion, README y Graphify (completado en `0f3fefe550a2e40d579ae55c3f3176d1117593e6`).
- Validación: pruebas automatizadas con mocks y directorios temporales
  (`cargo test`, 69 pruebas de librería y 118 del binario en la validación
  final); `cargo check` y `cargo build --release`; `git diff --check`.
  No se validó NetworkManager real ni se modificaron perfiles, rutas, DNS o
  nftables del host. Clippy no está disponible (`cargo-clippy` no instalado).

### SEC-01. Exposicion de la contraseña WPA en argv e IPC interno

- Estado: IMPLEMENTADO CON VALIDACIÓN AUTOMATIZADA (MOCKS); INTEGRACIÓN REAL CON NETWORKMANAGER PENDIENTE.
- Prioridad: ALTA.
- Evidencia original corregida (versión `0f3fefe550a2e40d579ae55c3f3176d1117593e6`):
  - `src/gui.rs` `run_action()` pasaba la contraseña en `extra_args` de `--internal-action repair-hotspot`.
  - `src/main.rs` `run_internal_action()` la recuperaba de `args`; `solicitud_hotspot()` añadía `wifi-sec.psk` a `add_args`.
  - `src/main.rs` `ejecutar_nmcli()` la pasaba en argv de `nmcli`.
- Alternativas investigadas (entorno con `nmcli 1.58.1-3`):
  - `nmcli --ask`: interactivo; `man nmcli` indica que no debe usarse en modo no interactivo y no se asumió que acepte secretos por stdin para `connection add`. Descartado para creación no interactiva.
  - `nmcli --passwd-file`: documentado para `connection up` (credenciales de activación), no para `connection add`; descartado para creación.
  - D-Bus/libnm: requeriría dependencia/implementación amplia no necesaria; descartado por ahora.
  - `nmcli connection edit` por stdin: editor interactivo documentado, permite `set` y `save`; se descarta su stdout/stderr porque ecoa las órdenes. Elegido para creación wifi con secreto, con verificación posterior conservadora.
- Solución implementada:
  - GUI → acción interna por stdin con protocolo `PM-WPA-V1 <len>\n<bytes>`; argumentos únicamente `--internal-action repair-hotspot --secret-stdin`; sin contraseña en argv; limpieza del campo GUI al enviar.
  - `parsear_secreto_wpa_stdin()` valida tamaño máximo, cabecera/versión/longitud, EOF prematuro, datos extra y UTF-8; rechaza vacío/inválido sin iniciar operación.
  - `SecretoWpa` con `Debug` redactado; validación WPA compatible: passphrase ASCII 8–63 o hexadecimal 64; sin recorte silencioso; rechazo de controles/saltos de línea.
  - `SolicitudPerfil::validar()` prohíbe claves PSK en `add_args`/`modify_args`; `nm-ownership` no almacena secretos.
  - `RealNmBackend::crear()` con secreto usa `nmcli connection edit` por stdin, stdout/stderr descartados (sin eco en logs/GUI), sin `--show-secrets`; errores genéricos sin secreto.
  - Verificación posterior `verificar_psk_establecida()` consulta `key-mgmt`, `psk-flags` y presencia sin `--show-secrets`; si no se confirma, el registro permanece en `preparing` y no pasa a `owned`.
  - CLI: si necesita crear perfil hotspot solicita la clave con terminal y eco desactivado y la pasa en memoria a la capa de dominio; reparación existente sin clave sigue funcionando sin secretos.
  - Archivos afectados: `src/core/nm.rs`, `src/main.rs`, `src/gui.rs`.
- Comprobaciones automatizadas ejecutadas:
  - protocolo stdin válido/erróneo/vacío/incompleto/extra/longitud;
  - marcador ficticio `WPA_SECRET_MARKER_SEC01_7F39` ausente de argv del `nmcli` falso, de mensajes de error y de serialización del registro;
  - escaping de passphrase con espacios, comillas, barra invertida, `;`, `$`, `#`, `!`, `&`, `|`; rechazo de controles/saltos y longitudes inválidas; clave hexadecimal 64;
  - `Debug` de `SecretoWpa` redactado; auditoría estática GUI/`--internal-action` sin contraseña por argv;
  - `cargo test`: 70 pruebas de librería + 122 del binario aprobadas en la ejecución de SEC-01; `cargo check` y `git diff --check` correctos.
- Limitaciones y validación real:
  - No se ejecutó integración real con NetworkManager ni se creó un hotspot real; V-01 sigue bloqueado por entorno y V-02 pendiente.
  - El comportamiento exacto de `nmcli connection edit` por stdin y de la verificación de PSK sin `--show-secrets` debe comprobarse en VM aislada con NetworkManager real. Si la verificación no es fiable en el sistema real, el perfil debe permanecer en `preparing`, nunca marcarse `owned`.
  - El editor podría requerir ajustes de sintaxis/prompt en versiones concretas de NetworkManager; queda incluido en V-02.
  - Limpiar `String` no garantiza borrado físico de memoria; no se afirma zeroización.

### SEC-01V. Verificacion de PSK tras crear el perfil NetworkManager

- Estado: IMPLEMENTADO CON PRUEBAS AUTOMATIZADAS; VALIDACION REAL PENDIENTE (V-02).
- Prioridad: MEDIA-ALTA.
- Problema investigado: `verificar_psk_establecida()` consultaba `nmcli -g 802-11-wireless-security.psk connection show uuid` sin `--show-secrets`. La documentación instalada de NetworkManager (`org.freedesktop.NetworkManager.Settings.Connection.xml`) confirma que `GetSettings` nunca incluye secretos y que `nmcli` sin `--show-secrets` oculta contraseñas; por tanto `--`, `<hidden>` o vacío no demuestran ausencia de PSK y podían producir una falsa negativa dejando el perfil en `preparing`.
- Semántica comprobada en documentación/XML instalados (no validada contra NetworkManager real):
  - `GetSettings`/`nmcli connection show` no devuelven secretos;
  - `GetSecrets(setting_name)` devuelve secretos de almacenamiento persistente o agente de la sesión sin pedir interacción;
  - `psk-flags` admite `none(0)`, `agent-owned(1)`, `not-saved(2)`, `not-required(4)`;
  - `nmcli --show-secrets` expone secretos y no se adopta.
- Alternativas evaluadas:
  - `nmcli --show-secrets` capturado por pipe privado: descartado por riesgo de exposición accidental del valor en memoria/salida y porque el requisito prefiere no recuperar el secreto.
  - D-Bus `GetSecrets` mediante `busctl` (herramienta de systemd ya asumida en el entorno, sin crates nuevos ni daemon): elegido únicamente como respaldo cuando la consulta normal devuelve oculto/`--`/vacío; el valor se inspecciona en memoria y nunca se imprime, registra ni persiste.
  - Archivo keyfile/agente permanente: descartados por acoplamiento a plugin/seguridad y complejidad.
- Máquina de estados implementada (`EstadoPsk`):
  - `Present`: solo permite `preparing` → `owned`;
  - `Absent`: impide completar y conserva `preparing`;
  - `Indeterminate(motivo sanitizado)`: impide completar y conserva `preparing`; errores de `nmcli`/`busctl`, permisos, respuesta incompleta o `psk-flags` de agente/not-saved quedan aquí.
- Flujo: comprobar `key-mgmt == wpa-psk`; comprobar `psk-flags == 0/none`; consultar PSK normal sin `--show-secrets`; si es visible no vacía → `Present`; si es oculta/`--`/vacío → `busctl --json=short` `GetConnectionByUuid` + `GetSecrets("802-11-wireless-security")` e inspeccionar solo presencia en memoria. No se usa `--show-secrets`.
- Archivos afectados: `src/core/nm.rs`, `src/main.rs`.
- Pruebas: parser de respuesta `GetSecrets` (presente, ausente, vacía, `{}`, malformada/truncada), máquina de estados `Present`/`Absent`/`Indeterminate`, conservación de `preparing`, y regresión SEC-01/NM-01. No se ejecutó contra NetworkManager real.
- Limitación pendiente: la estructura JSON exacta de `busctl --json=short` y el comportamiento de `GetSecrets` bajo root/permisos deben comprobarse en VM aislada; si la verificación no resulta fiable, el perfil permanece en `preparing` y no pasa a `owned`. No se declara validado NetworkManager real.

### V-01. Validacion real de la version publicada anterior a SEC-01

- Estado: BLOQUEADO POR ENTORNO.
- Prioridad: ALTA.
- Evidencia: revisión del entorno de desarrollo el 2027-01-01. No hay una VM desechable disponible: se detectó `systemd-nspawn` y `/dev/kvm`, pero no `virsh`/`virt-install`/`virt-manager`, `qemu-system-x86_64`/`qemu-img`, `VBoxManage`, `vagrant`, `docker`, `podman` ni `firecracker`, y no se localizó imagen/VM configurada. No se instalaron paquetes ni se modificó el host. `systemd-nspawn` no sustituye a una VM aislada con servicios reales y snapshot recuperable para validar NetworkManager/nftables/TUN.
- Objetivo: validar la versión publicada actual (`0f3fefe550a2e40d579ae55c3f3176d1117593e6`) en una VM desechable, aislada y con snapshot recuperable antes de implementar SEC-01.
- Escenarios previstos:
  - F3-02: política `forward_guard` `drop`, excepciones esperadas, tráfico autorizado hacia TUN, tráfico no contemplado bloqueado, retorno de conexiones establecidas y ausencia de reglas de aislamiento de clientes sobre el upstream.
  - F3-03: recuperación residual con kill switch previamente instalado, la recuperación residual nunca retira el kill switch, desactivación explícita solo tras confirmar limpieza, conservación de `PIDFILE`/`STATE` ante fallos parciales, estados indeterminados no tratados como éxito, fallo de `tun2socks` sin salida directa y restauración/verificación de rutas, TUN y DNS.
  - NM-01: creación de perfiles hotspot/Ethernet, registro de propiedad y UUID, activación/desactivación, reparación de perfil propio, rechazo de perfiles ajenos y conflictos de nombre, deriva externa, adopción legacy explícita, recuperación `creating`/`preparing`/`owned` y fallos parciales con persistencia.
  - Línea base SEC-01: comprobar con contraseña ficticia si aparece en argv de la acción interna, argv de `nmcli`, logs, historial, diagnósticos, mensajes de error o archivos de estado.
- Criterios de aceptación: cada escenario clasificado como PASS/FAIL/BLOCKED/NOT TESTED en VM real, con condiciones iniciales, acciones, resultados y recursos residuales; ninguna prueba real sobre el P51; credenciales exclusivamente ficticias; misma versión publicada sin modificar código.
- Restricciones del entorno: VM desechable y aislada con snapshot recuperable; privilegios solo dentro del invitado; sin compartir ni modificar perfiles NetworkManager, rutas, nftables, DNS o servicios del host. Mientras no exista VM, V-01 permanece BLOQUEADO POR ENTORNO y no se sustituye por pruebas unitarias/mocks ni por pruebas sobre el host.
- Nota: V-01 no se ha ejecutado; no hay resultados PASS/FAIL registrados.

### V-02. Regresion posterior a SEC-01

- Estado: PENDIENTE.
- Prioridad: ALTA.
- Objetivo: repetir en entorno aislado las pruebas de V-01 y los escenarios de creación/reparación hotspot/Ethernet afectados por SEC-01, tras corregir la exposición de la contraseña WPA.
- Evidencia: pendiente de SEC-01; debe cubrir argv de GUI/acción interna y `nmcli`, transporte de secretos, logs, diagnósticos, errores y funcionamiento real con NetworkManager.
- Criterios de aceptación: comportamiento funcional equivalente o mejor, ausencia verificable de la contraseña en argv/logs/diagnósticos/archivos temporales, y resultados reales registrados por escenario en VM aislada. No se considera aprobada por pruebas con mocks.

### DNS-01. Clasificación de errores al consultar systemd-resolved

- Estado: COMPLETADO CON PRUEBAS AUTOMATIZADAS; VALIDACIÓN REAL DE SYSTEMD PENDIENTE.
- Prioridad: MEDIA.
- Problema original: en `LimpiezaReal::consultar_dns()`, `systemctl is-active --quiet systemd-resolved` devolvía fallo tanto para servicio inactivo como para errores de ejecución/comunicación; cualquier código distinto de cero se interpretaba como inactivo y se convertía en `EstadoDns::Ausente`.
- Investigación y mecanismo elegido:
  - `systemctl show --property=LoadState,ActiveState --no-pager systemd-resolved.service` sustituye la consulta booleana en `consultar_servicio_resolved_con()`.
  - Se exige código de salida 0 y salida UTF-8 con `LoadState` y `ActiveState` presentes, únicos y no vacíos; la salida mal formada, ausente o con códigos de salida inesperados produce `Indeterminado`.
  - Clasificación:
    - `ActiveState=active`: servicio activo → continúa la inspección con `resolvectl status`.
    - `LoadState=not-found` o `ActiveState=inactive` (con unidad cargada): servicio inactivo confirmado (`InactivoConfirmado`), pero **no** demuestra que la configuración DNS del TUN haya sido restaurada; DNS-01R lo mapea a `EstadoDns::Indeterminada` (no a `Ausente`).
    - `ActiveState=failed`, `activating`, `deactivating`, `reloading`, `refreshing`, estados desconocidos, `LoadState=error`, error de ejecución/permisos/comunicación, timeout/ausencia de `systemctl`, salida vacía/malformada o propiedades duplicadas: `Indeterminado` → `EstadoDns::Indeterminada`.
  - Este mecanismo distingue el estado reportado por systemd de un error de consulta y evita convertir cualquier fallo en ausencia confirmada.
- Integración conservadora:
  - `EstadoDns::Indeterminada` se propaga como `EstadoRecurso::Indeterminado` en `limpiar_dns_con()` y acumula fallo; impide declarar limpieza total, conserva `PIDFILE`/`STATE`, no elimina el TUN si la restauración DNS necesaria no pudo verificarse y no retira el kill switch en desactivación explícita ni en recuperación residual.
  - No se modifica la configuración DNS de otros enlaces; `resolvectl` solo se consulta/revierte sobre el TUN gestionado cuando el estado es verificable.
- DNS-01R (semántica definitiva): `EstadoDns::Ausente` significa únicamente ausencia confirmada de configuración DNS atribuible a la aplicación en el enlace gestionado, nunca “servicio inactivo”. `parsear_systemctl_show_resolved()` conserva `InactivoConfirmado` como estado del servicio, pero `permitir_consulta_dns_segun_servicio()` lo convierte en `EstadoDns::Indeterminada` (igual que `Indeterminado`) porque un daemon inactivo o una unidad no encontrada no demuestran que una restauración DNS previa se completara. Solo tras `resolvectl status` exitoso y sin configuración de la aplicación se devuelve `EstadoDns::Ausente`. Así un servicio inactivo conserva `PIDFILE`/`STATE`, impide borrar el TUN con DNS no verificado y no permite retirar el kill switch. Pruebas añadidas: `dns01r_resolved_inactivo_o_unidad_ausente_no_demuestra_dns_restaurado` y `dns01r_dns_indeterminado_por_servicio_inactivo_conserva_tun_estado_y_proteccion`. DNS-02 sigue pendiente: no se reconstruye ni verifica la configuración DNS previa no persistida.
- Pruebas añadidas:
  - `systemctl_show_resolved_clasifica_estados_sin_confundir_errores_con_ausencia`: active, inactive, not-found, failed, activating, deactivating, reloading, refreshing, estado desconocido, LoadState=error, salida vacía, mal formada, propiedades faltantes/duplicadas/vacías.
  - `systemctl_show_falso_distingue_activo_inactivo_y_error_de_consulta`: ejecutable falso para active/inactive, código de salida inesperado, ejecutable inexistente.
  - Regresión F3-03 ejecutada: `f3_03_dns_fallo_resolvectl_y_verificacion_indeterminada_conservan_estado`, `f3_03_fallo_limpieza_impide_retirar_proteccion_y_conserva_estado`, `f3_03_fallo_retirada_proteccion_conserva_estado_y_reintento_coherente`, entre otras.
- Limitación pendiente: no se ejecutó contra systemd/systemd-resolved real del P51; el comportamiento de `systemctl show` y `resolvectl` en el host real queda para la fase de validación en VM al final de la estabilización. Los tests simulados no sustituyen esa validación.

## 3. Limitaciones conocidas

EST-01 y DNS-02 se conservan como limitaciones conocidas y pueden considerarse temporalmente aceptadas durante la estabilización personal mientras sigan visibles, no oculten sus riesgos y mantengan su criterio de revisión. Deben reabrirse si V-01 o el uso real revelan un problema relacionado. DNS-01 permanece pendiente en la ruta de trabajo y no se resuelve por considerarse aceptada.

### EST-01. STATE corrupto o incompleto durante la limpieza

- Estado: LIMITACIÓN CONOCIDA.
- Prioridad: BAJA.
- Descripción: cuando `STATE` no puede leerse o validarse, o falta con
  `PIDFILE` presente, la limpieza no escribe ni corrige `STATE`. El flujo
  registra el fallo en `fallos` y continúa intentando operaciones cuya
  identificación no depende de los campos corruptos.
- Comportamiento actual verificado en `limpiar_sesion_proxy_con()`:
  - intenta consultar/eliminar las rutas default IPv4 e IPv6 usando la
    interfaz TUN y la métrica de configuración (`tun_dev` y `route_metric`);
  - no construye ni elimina la ruta `/32` al servidor SOCKS5 porque los campos
    `ip`, `upstream_iface` y `upstream_gw` no son fiables o faltan;
  - consulta la existencia del TUN configurado; si no está ausente, intenta la
    restauración DNS sobre ese dispositivo con `LimpiezaSistema` y solo elimina
    y verifica el TUN si el DNS queda satisfactorio;
  - el fallo de `STATE` permanece acumulado, por lo que no se eliminan
    `PIDFILE`/`STATE` y, en desactivación explícita, no se retira el kill switch;
  - en desactivación explícita el preflight de propiedad nftables se ejecuta
    antes; una tabla ajena o indeterminada impide iniciar estas operaciones.
- Esta limitación no está demostrada como fuga de tráfico: la protección se
  conserva cuando el fallo impide declarar completada la limpieza. Queda
  pendiente evaluar si la identificación del TUN y las rutas default mediante
  configuración es suficiente o si se requiere un registro independiente de
  propiedad.
- Criterio de resolución: existe una estrategia verificable para identificar
  todos los recursos sin depender de un `STATE` corrupto, o una restricción
  explícita que impida tocar recursos no verificables, acompañada de pruebas
  sobre llamadas realizadas, archivos conservados y protección mantenida.

### DNS-02. Restauración DNS

- Estado: LIMITACIÓN CONOCIDA.
- Prioridad: MEDIA.
- Descripción: el formato actual de `STATE` no conserva toda la configuración
  DNS previa del enlace TUN.
- `LimpiezaReal::consultar_dns()` usa las marcas que expone `resolvectl status`
  para el enlace administrado y solo ejecuta la restauración si detecta
  configuración atribuible a la aplicación. La aplicación revierte las
  propiedades que administra en el TUN que crea y administra, pero no puede
  reconstruir configuraciones DNS ajenas o previas que no persistió.
- Si `resolvectl` no está disponible, `systemd-resolved` no está activo o la
  salida no permite verificar el estado, la limpieza no debe declarar una
  restauración completa. No se tocan otros enlaces.
- Criterio de resolución: si se decide conservar el estado DNS previo, debe
  documentarse compatibilidad con estados antiguos/corruptos y probarse la
  restauración sin modificar configuración ajena; mientras tanto debe
  mantenerse el comportamiento conservador y la limitación documentada.

## 4. Invariantes verificadas en la referencia

### 4.1. Forwarding restrictivo

- Estado: IMPLEMENTADO.
- Referencia: commit
  `719ece28e5e7e817083f02e7558a2728afba21a2` (F3-02).
- `forward_guard` utiliza:
  `type filter hook forward priority -5; policy drop;`.
- Evidencia: generador `generar_reglas_nft()` en
  `src/core/firewall/rules.rs`, validador en
  `src/core/firewall/validation.rs` y tests asociados.
- No existe un pendiente de cambio de `policy accept` en la referencia actual:
  esa política ya fue corregida por F3-02.

### 4.2. Limpieza verificable y recuperación residual

- Estado: IMPLEMENTADO Y PUBLICADO; pruebas simuladas.
- Referencia: commit
  `429d8bfc3d1102363a5b3a0f164bc0d5ed170b62` (F3-03).
- La recuperación residual no retira el kill switch; la desactivación explícita
  solo retira protección tras confirmar la limpieza de red y verifica propiedad;
  los fallos parciales conservan estado para reintentar.
- Evidencia: `LimpiezaSistema`, `LimpiezaReal`, `limpiar_sesion_proxy_con()` y
  tests F3-03 en `src/main.rs`.
- Las pruebas de red son con mocks; no sustituyen validación real del host.

## 5. Baseline de formato

- Estado: EXCEPCIÓN DOCUMENTADA.
- `cargo fmt --check` global presenta diferencias preexistentes en 13 archivos
  ajenos a las unidades F3-00/F3-02/F3-03:
  - `src/core/config.rs`
  - `src/core/curl_config.rs`
  - `src/core/dns.rs`
  - `src/core/ethernet.rs`
  - `src/core/firewall/ownership.rs`
  - `src/core/interfaces.rs`
  - `src/core/proxy.rs`
  - `src/core/socks5.rs`
  - `src/core/state.rs`
  - `src/core/tun2socks.rs`
  - `src/gui.rs`
  - `src/pidfile.rs`
  - `src/process_identity.rs`
- No formatear esos archivos como parte de una unidad que no los modifica.
- Las comprobaciones individuales deben limitarse realmente a los archivos
  objetivo. No asumir que `skip_children=true` es una garantía estable de
  `rustfmt`; es una opción inestable.

## 6. Baseline de Clippy

- Estado: PENDIENTE DE ESTABLECER.
- No hay salida verificable registrada para la referencia actual.
- Debe ejecutarse en una unidad adecuada:
  `cargo clippy --all-targets --all-features`.
- Deben guardarse commit, fecha, `rustc --version`,
  `cargo clippy --version`, comando exacto y salida completa.
- No clasificar advertencias como preexistentes sin esta ejecución de
  referencia.

## 7. Pruebas manuales y validación sobre el sistema real

- Estado: PENDIENTE.
- Las pruebas con mocks no demuestran el funcionamiento real de:
  - nftables;
  - rutas;
  - interfaces TUN;
  - NetworkManager;
  - systemd-resolved y configuración DNS;
  - conectividad a través de SOCKS5/tun2socks;
  - suspensión y reanudación.
- Debe validarse en un entorno aislado o equipo autorizado, sin convertir las
  pruebas simuladas en afirmaciones de validación real.

## 8. Criterio de actualización

Actualizar este documento cuando:
- Se resuelva un incumplimiento o limitación.
- Se descubra una discrepancia nueva entre código e invariantes.
- Cambie una limitación técnica.
- Se establezca o actualice un baseline real de validación.

No eliminar un pendiente solo porque una implementación nueva compile.
Verificar que la invariante correspondiente se cumple y que existen pruebas
adecuadas; no marcar como COMPLETADO algo que solo tiene pruebas simuladas
cuando la afirmación requiera validación real.
