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
  - creación recuperable `creating` -> `preparing` -> `owned`; EST-01A
    anticipa UUID y fingerprint en `creating` y recupera por UUID; los
    registros legacy sin UUID se conservan y requieren recuperación manual (el
    nombre temporal no prueba propiedad);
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

- Fecha de ejecución: 2027-01-01.
- HEAD local: `e3ec21047ed7a3bb648d3f8ccfb6320f4e3d204b` (rama `main`).
- Referencia publicada comparada (`origin/main`): `0f3fefe550a2e40d579ae55c3f3176d1117593e6`, en worktree temporal detached fuera del repositorio principal.
- Toolchain: `stable-x86_64-unknown-linux-gnu`; `rustfmt 1.12.0-stable (4fe83d837d 2026-12-22)`.
- Comando exacto: `cargo fmt --all -- --check`.
- Resultado HEAD: código de salida `1`; **15 archivos con diferencias de formato** y 193 bloques `Diff in` en la salida:
  - `src/cli.rs`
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
  - `src/main.rs`
  - `src/pidfile.rs`
  - `src/process_identity.rs`
- Resultado `origin/main`: código de salida `1`; **16 archivos con diferencias** y 177 bloques `Diff in`: los 15 anteriores más `src/core/nm.rs`.
- Comparación:
  - PRESENTE EN BASELINE PUBLICADO: los 15 archivos restantes siguen con diferencias; no se reformatearon archivos ajenos.
  - DESAPARECIDO: `src/core/nm.rs` tenía diferencias en `origin/main` y ya no las tiene en HEAD (fue formateado en unidad posterior).
  - SOLO EN HEAD ACTUAL: ninguno.
  - No comprobables: ninguno; el comando se ejecutó completo.
- Estado real: el repositorio **no cumple** `cargo fmt --all -- --check` global. Las comprobaciones individuales deben limitarse a los archivos objetivo; no se usa `skip_children=true` como garantía estable ni se formatea el repositorio completo en QA-01.

## 6. Baseline de compilación, Clippy y calidad general

- Fecha de ejecución: 2027-01-01.
- HEAD local: `e3ec21047ed7a3bb648d3f8ccfb6320f4e3d204b`.
- Referencia publicada comparada: `origin/main` = `0f3fefe550a2e40d579ae55c3f3176d1117593e6` (worktree temporal detached, mismo toolchain y flags).
- Entorno: CachyOS Linux, kernel `7.4.0-6-cachyos`, `x86_64`.
- Toolchain:
  - `rustc 1.101.0 (4fe83d837d 2026-12-22)` (`LLVM 23.1.8`).
  - `cargo 1.101.0 (6b5fa4792 2026-12-16)`.
  - `clippy 0.1.101 (4fe83d837d 2026-12-22)` (componente `clippy` instalado previamente con `rustup component add clippy`; retirada: `rustup component remove clippy`).
  - `rustfmt 1.12.0-stable (4fe83d837d 2026-12-22)`.
- Comandos ejecutados en HEAD:
  - `cargo check --locked --message-format=json` → código `0`.
  - `cargo test --locked` → código `0`; **71 pruebas de librería + 127 del binario = 198 aprobadas, 0 fallidas, 0 omitidas**; doc-tests 0.
  - `cargo build --release --locked --message-format=json` → código `0`, 5 advertencias de compilación.
  - `cargo clippy --all-targets --all-features --locked --message-format=json` → código `0`.
- Inventario de advertencias de compilación (`cargo check` y `cargo build --release`, idéntico en ambos, todas en target `proxy-manager`):
  1. `src/main.rs:53:60` `unused_imports`: `unused import: ResultadoPropiedadNm` — PRESENTE EN BASELINE PUBLICADO.
  2. `src/main.rs:5249:9` `unused_variables`: `unused variable: conn` — PRESENTE EN BASELINE PUBLICADO.
  3. `src/main.rs:1657:4` `dead_code`: `function eliminar_registro_nm_con is never used` — PRESENTE EN BASELINE PUBLICADO.
  4. `src/main.rs:1705:4` `dead_code`: `function eliminar_registro_nm_en is never used` — PRESENTE EN BASELINE PUBLICADO.
  5. `src/main.rs:1717:4` `dead_code`: `function escribir_registro_nm_actual is never used` — PRESENTE EN BASELINE PUBLICADO.
  - `origin/main`: mismas 5 advertencias en check/release; no aparecen nuevas ni desaparecen en compilación normal.
- Inventario Clippy (`cargo clippy --all-targets --all-features --locked`):
  - HEAD: **72 diagnósticos warning**, 0 errores.
  - `origin/main`: **71 diagnósticos warning**, 0 errores.
  - Agrupación HEAD (se cuentan apariciones por target; algunos diagnósticos de librería se repiten en targets normal/test):
    - `clippy::field_reassign_with_default`: 2× `src/core/config.rs`; 1× `src/core/socks5.rs`; 2× `src/gui.rs`; 13× `src/main.rs` (tests/estructuras con `Default::default()` y asignaciones posteriores).
    - `clippy::collapsible_if`: 12× `src/gui.rs`; 4× `src/main.rs`.
    - `clippy::io_other_error`: 2× `src/gui.rs`; 11× `src/main.rs`.
    - `clippy::doc_lazy_continuation`: 2× `src/main.rs:4890`.
    - `clippy::too_many_arguments`: 2× `src/main.rs:4891` (`limpiar_sesion_proxy_con`, 10 args).
    - `clippy::redundant_closure`: 2× `src/main.rs:4799`.
    - `clippy::match_like_matches_macro`: 2× `src/main.rs:1020`.
    - `clippy::manual_find`: 2× `src/main.rs`.
    - `clippy::suspicious_open_options`: 2× `src/main.rs:8538` (`file opened with create, but truncate behavior not defined`).
    - `clippy::manual_contains`: 1× `src/main.rs:9092`.
    - `clippy::manual_repeat_n`: 1× `src/main.rs:10717`.
    - `clippy::needless_as_bytes`: 1× `src/main.rs`.
    - `clippy::type_complexity`: 1× `src/main.rs:11464`.
    - `unused_imports`: 2× `src/main.rs` (`ResultadoPropiedadNm`, normal/test).
    - `unused_variables`: 2× `src/main.rs` (`conn`, normal/test).
    - `dead_code`: `eliminar_registro_nm_con` 1×, `eliminar_registro_nm_en` 1×, `escribir_registro_nm_actual` 2× en `src/main.rs`.
    - `unused_mut`: 1× `src/core/nm.rs:2372` (prueba `evaluacion_psk_...`, `let mut m = MockNm::default()` no requiere `mut`).
  - Comparación con `origin/main`:
    - PRESENTE EN BASELINE PUBLICADO: 71 diagnósticos equivalentes (mismos códigos/mensajes/archivos; las líneas pueden desplazarse).
    - SOLO EN HEAD ACTUAL: `unused_mut` en `src/core/nm.rs:2372` (1 aparición, en pruebas de SEC-01V/DNS-01).
    - DESAPARECIDO: ninguno.
- Clasificación y prioridad:
  - CRÍTICA: ninguna advertencia con impacto directo de seguridad/credenciales/fail-closed demostrado en el baseline.
  - ALTA: revisar en unidad independiente `clippy::suspicious_open_options` en `src/main.rs:8538` (apertura con `create` sin `truncate` explícito; verificar que sea una escritura/creación intencional y no un riesgo de contenido residual o condición de carrera). No se atribuye a un commit concreto sin auditoría adicional.
  - MEDIA: `dead_code` de funciones auxiliares de persistencia `nm-ownership` (`eliminar_registro_nm_con`, `eliminar_registro_nm_en`, `escribir_registro_nm_actual`), `unused_variables conn`, `unused_imports ResultadoPropiedadNm`, `clippy::too_many_arguments`/`type_complexity` y `doc_lazy_continuation`; conviene limpiarlas o justificar su retirada en una unidad de calidad independiente sin alterar comportamiento.
  - BAJA: `field_reassign_with_default`, `collapsible_if`, `io_other_error`, `manual_find`, `manual_contains`, `manual_repeat_n`, `needless_as_bytes`, `match_like_matches_macro`, `redundant_closure`; son mejoras de estilo/mantenimiento.
  - INFORMATIVA: `unused_mut` en prueba de `src/core/nm.rs`; corregirlo requiere solo quitar `mut` en una prueba, pero QA-01 no modifica código.
- Estado real de calidad (criterios distintos):
  - Compilación normal y release: correcta con 5 advertencias.
  - Tests: correctos (198 aprobados, 0 fallidos), con mocks; no son validación real.
  - Clippy: sin errores, **no limpio** (72 warnings en HEAD).
  - Formato global: **no cumple** `cargo fmt --all -- --check` (15 archivos con diferencias; 16 en `origin/main`, desaparece `src/core/nm.rs`).
- Herramientas no disponibles: ninguna necesaria para este baseline; `clippy` y `rustfmt` disponibles. No se instalaron herramientas nuevas en QA-01.
- Limitaciones: la salida JSON se analizó por diagnóstico estructurado (`compiler-message`, nivel `warning`), no por líneas de texto; la caché de compilación del worktree baseline reutilizó dependencias sin modificar `Cargo.lock`. El worktree temporal se eliminó tras la comparación. No se modificó red, servicios, NetworkManager ni systemd-resolved reales.
- Unidades posteriores recomendadas (no ejecutadas en QA-01):
  1. revisar `clippy::suspicious_open_options` en la apertura de archivo de `src/main.rs:8538`;
  2. retirar o justificar código muerto de persistencia NM y variable/import sin uso;
  3. corregir `unused_mut` de prueba en `src/core/nm.rs`;
  4. abordar formato global en una unidad dedicada si se decide normalizar el repositorio (sin mezclar con cambios funcionales).

### QA-02 — Resolución acotada de suspicious_open_options y unused_mut

- Fecha: 2027-01-01.
- `clippy::suspicious_open_options` confirmado en `acquire_lock()` de `src/main.rs`: abría `/run/lock/proxy-manager.lock` con `read(true)`, `write(true)`, `create(true)`, `mode(0o600)`. La intención es conservar el inode para `flock` sin truncar. Se añadió `.truncate(false)` y se extrajo `abrir_archivo_bloqueo(ruta)` para pruebas con ruta temporal; `acquire_lock()` mantiene el resto de comportamiento (creación del directorio, `FD_CLOEXEC`, `flock` no bloqueante).
- Prueba añadida `qa02_lockfile_no_se_trunca_y_conserva_exclusion_flock`: archivo inexistente se crea; archivo existente con contenido no se trunca; un segundo descriptor no obtiene `flock` mientras el primero lo retiene; al liberar el primero, el segundo obtiene el bloqueo; el contenido sigue intacto. No se tocó el lockfile real del sistema.
- `unused_mut` corregido en `src/core/nm.rs` eliminando `mut` innecesario en la prueba `evaluacion_psk_...` sin cambiar lógica.
- Validaciones QA-02: `cargo check --locked` correcto; `cargo test --locked` 71 librería + 128 binario = 199 aprobadas, 0 fallidas; `cargo build --release --locked` correcto (5 advertencias de compilación heredadas); `cargo clippy --all-targets --all-features --locked` código 0 con **69 warnings** (0 errores), 3 menos que QA-01: desaparecen 2 apariciones de `clippy::suspicious_open_options` y 1 `unused_mut`; permanecen los 69 diagnósticos de baseline (incluidos `dead_code`, `unused_imports`, `unused_variables` y lints de estilo/complejidad). No se declara Clippy limpio ni se corrigieron los warnings heredados.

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

## 8. STAB-01 — Auditoría funcional integral y matriz de cobertura

- Estado: COMPLETADA (auditoría de análisis y documentación; sin cambios de código).
- Fecha: 2027-01-01.
- HEAD auditado: `8380b52685eb3afacd22cbc096417cea754ba5ad`.
- Informe: [docs/STAB-01_AUDITORIA_FUNCIONAL.md](STAB-01_AUDITORIA_FUNCIONAL.md).
- Método: inspección de flujos GUI/CLI/dominio/adaptadores/persistencia, revisión de tests existentes y ejecución de `cargo check --locked` y `cargo test --locked` (71 librería + 128 binario = 199 aprobadas, 0 fallidas).
- Principales hallazgos:
  - implementación amplia y cobertura automatizada sólida para lógica pura, SOCKS5/curl simulados, YAML, persistencia segura, propiedad NM, adopción legacy, protocolo WPA, DNS conservador y limpieza/rollback con mocks;
  - falta validación de integración real en VM de red, NetworkManager, nftables, TUN, rutas, DNS/systemd-resolved, cierre de GUI, reinicio y caída de tun2socks;
  - no hay supervisor/daemon; una caída de tun2socks con GUI cerrada se detecta en verificación posterior;
  - no hay desinstalador completo;
  - `creating` interrumpido se conservaba conservadoramente y requería recuperación explícita/manual en el HEAD auditado; EST-01A resuelve los nuevos `creating` mediante UUID anticipado, mientras el legacy sin UUID sigue siendo manual;
  - DNS-02 y EST-01 siguen vigentes como limitaciones conocidas;
  - no se encontró una fuga crítica demostrada en el análisis estático; las garantías fail-closed están cubiertas con mocks, no validadas en servicios reales.
- Próximas unidades propuestas:
  - STAB-02: cerrar cobertura interna con adaptadores falsos para activación/desactivación, rollback, restauración y diagnóstico sin servicios reales;
  - STAB-03: preparar y ejecutar V-01/V-02 en VM aislada para validar servicios reales;
  - STAB-04 (posterior): evaluar DNS-02, EST-01, resolución explícita de `creating`, supervisión y desinstalador.
- V-01 sigue bloqueado por entorno y V-02 pendiente; DNS-02 y EST-01 no se declaran resueltos.

## 9. STAB-02 — Pruebas de orquestación de ciclo de vida y recuperación

- Estado: COMPLETADA (pruebas y punto de inyección mínimo; sin cambios de comportamiento).
- Fecha: 2027-01-01.
- Cambios realizados:
  - Extraída `restaurar_perfil_previo_ethernet_con(backend, eth, prev)` para ejercitar la orquestación real de restauración con `NmBackend` falso; `restaurar_perfil_previo_ethernet()` mantiene la llamada de producción con `RealNmBackend` y la interfaz configurada.
  - Añadido `MockRestoreNm` en tests de `src/main.rs`, con registro de llamadas, resultados de lista/activación y simulación de fallos.
- Tests nuevos:
  - `stab02_restauracion_ethernet_previa_usa_uuid_y_conserva_errores`: restauración por UUID sin modificar/crear/desactivar propiedades; UUID ausente; tipo inesperado; error de consulta; fallo de activación; activación no confirmada; estado legacy solo con nombre rechazado sin activar por nombre.
  - `stab02_diagnostico_perfiles_es_solo_lectura`: la inspección de propiedad/diagnóstico con `NmBackend` falso no ejecuta crear/modificar/activar/desactivar.
- Cobertura existente reutilizada: F3-03 para activación/limpieza/rollback/kill switch/indeterminados; NM-01 para propiedad, adopción y creación/preparing/owned; SEC-01/SEC-01V y DNS-01/DNS-01R.
- Validaciones STAB-02: `cargo check --locked` correcto; `cargo test --locked` 71 librería + 130 binario = 201 aprobadas, 0 fallidas; `cargo build --release --locked` correcto; `cargo clippy --all-targets --all-features --locked` sin errores y con warnings heredados (no se limpia Clippy); `git diff --check` correcto.
- Limitaciones: la validación real de NetworkManager/systemd-resolved/nftables/TUN/rutas/DNS sigue pendiente (V-01/V-02); `--doctor` completo depende de adaptadores de ejecución que no se refactorizaron en STAB-02; no se añadieron pruebas que toquen servicios reales.

## 10. STAB-03A — Laboratorio de integración aislado sin VM

- Estado: COMPLETADO CON RESULTADOS REALES EN NETNS DE USUARIO; VALIDACIÓN COMPLETA EN VM PENDIENTE.
- Fecha: 2027-01-01.
- Herramienta añadida: `scripts/stab03a_lab.py` (sin dependencias nuevas; usa Python 3 del sistema, `unshare`, `ip`, `nft`, `tun2socks` y `timeout`).
- Comando exacto: `python3 scripts/stab03a_lab.py` (auto-re-ejecuta el proceso interior con `unshare --user --map-root-user --net`; si `unshare` o el aislamiento fallan, no se ejecutan pruebas de red).
- Aislamiento comprobado: `readlink /proc/self/ns/net` exterior `net:[4026531833]` distinto del interior `net:[4026533427]`; el namespace interior solo contenía `lo`; un proceso hijo comprobó que hereda el mismo netns. Todas las operaciones de red se ejecutaron dentro del proceso interior; el namespace desaparece al terminar.
- Herramientas/versiones detectadas: `unshare` util-linux 2.42.4; `ip` iproute2 7.4.0; `nftables` v1.1.7; `tun2socks` v2.7.0 (`linux/amd64, go1.26.3`); Python 3.14.10; `/dev/net/tun` accesible (`crw-rw-rw-`); `kernel.unprivileged_userns_clone=1`.
- Resultados ejecutados:
  - Aislamiento: PASS.
  - TUN: PASS — creación de `stab03atun0` dentro del netns, inspección POINTOPOINT, `ip link set up`, dirección `198.18.0.1/30`, eliminación y verificación de ausencia.
  - Rutas: PASS — interfaz dummy temporal `stab03adummy0`, dirección `192.0.2.1/24`, ruta `192.0.2.2/32`, `ip route get` selecciona la dummy, borrado y verificación de ausencia.
  - nftables: PASS — tabla `inet stab03a_guard`, cadena `stab03a_input` con hook input, regla `iifname "lo" accept`, inspección con `nft list table`, eliminación exclusiva de la tabla y verificación de ausencia; sin `flush ruleset`.
  - tun2socks TCP: PASS — proceso real `tun2socks 2.7.0` sobre TUN y ruta de prueba hacia `203.0.113.10:80`, servidor SOCKS5 simulado local en `127.0.0.1`, handshake CONNECT real, intercambio TCP `PING`/`PONG` a través del túnel.
  - tun2socks UDP: SKIP — UDP ASSOCIATE real no implementado en STAB-03A; queda pendiente de una prueba acotada específica.
  - Limpieza: PASS — sin interfaces, tablas nftables ni procesos auxiliares residuales; verificación posterior en el host sin interfaces/tablas `stab03a` ni procesos `tun2socks` asociados.
- Limitaciones: no se validó el ciclo completo de Proxy Manager, NetworkManager, systemd-resolved, DNS, firewall completo de producción, ni tráfico UDP; no sustituye V-01/V-02 en VM. No se usó `sudo`/`pkexec` ni se modificó la red real del P51.

## 11. STAB-03B — Validación UDP real y comportamiento fail-closed

- Estado: COMPLETADO CON LABORATORIO AISLADO (IPv4; validación VM/NetworkManager/DNS completa sigue pendiente).
- Fecha: 2027-01-01.
- Herramientas: `scripts/stab03b_udp_lab.py` (auto-aislado con `unshare --user --map-root-user --net`), `examples/stab03b_probe.rs` (arnés mínimo que invoca `probar_proxy_tcp`, `probar_proxy_udp` y `generar_reglas_nft` reales sin leer configuración del usuario).
- Comando: `cargo build --example stab03b_probe --locked && python3 scripts/stab03b_udp_lab.py`.
- Resultados reales:
  - Aislamiento: exterior `net:[4026531833]` != interior `net:[4026532742]`; solo `lo` inicialmente; hijos en el mismo netns.
  - Compatible UDP: `probar_proxy_udp` sin auth y con auth usuario/password devolvieron `Ok(true)`; tun2socks 2.7.0 real transportó 3 datagramas `udp-one`/`udp-two`/`udp-three` por TUN → tun2socks → SOCKS5 UDP ASSOCIATE → relay UDP → echo local y respuestas de vuelta; canal de control permaneció abierto.
  - TCP-only: `probar_proxy_tcp` `Ok(true)`; `probar_proxy_udp` rechazo explícito REP `0x07` → `Ok(false)`; TCP real PING/PONG operativo a través de tun2socks; UDP de cliente quedó sin respuesta (timeout controlado), sin relay directo.
  - Indeterminado: negociación de método correcta y respuesta UDP incompleta → `probar_proxy_udp` devolvió `Err`, nunca `Ok(true)`.
  - Kill switch dinámico con reglas exactas de producción (`construir_spec_killswitch`/`generar_reglas_nft`): en netns con upstream dummy, tráfico UDP directo a `198.51.100.1:9999` fue bloqueado y el contador de la regla final `drop` de `output_guard` aumentó; UDP al endpoint SOCKS5 autorizado (`192.0.2.2:1080`) incrementó el contador de la regla `accept`; tabla de prueba eliminada al finalizar.
  - Limpieza: PASS; sin interfaces, tablas ni procesos auxiliares residuales. No se tocó el proceso tun2socks preexistente del usuario.
- Cambio de producción: `ProxyState` incorpora `proxy_port: Option<u16>` y el formato `STATE` pasa a `v2 ip iface gw ipv6 route_added udp_supported port`. `parse_proxy_state()` acepta el formato v2 y los formatos heredados de 5/6 campos; los heredados se interpretan con `proxy_port=None` y `udp_supported="0"` (un estado sin identidad de puerto no confirma UDP). `udp_soportado_para_endpoint(estado, ip, port)` exige IP y puerto coincidentes y `udp_supported=1`; `activar_proxy()` rechaza estado activo con IP distinta y `estado_proxy()` advierte si el estado corresponde a otro endpoint. Las credenciales no se almacenan en STATE: la capacidad UDP detectada pertenece a la sesión/túnel activo con las credenciales de su YAML; una nueva activación vuelve a ejecutar `probar_proxy_udp` con las credenciales actuales. El formato v2 conserva la compatibilidad de recuperación (los estados heredados siguen siendo válidos para limpiar recursos, solo no confirman UDP).
- Clippy: la advertencia adicional (70 vs 69) se identificó en `examples/stab03b_probe.rs` como `clippy::field_reassign_with_default` al construir `Config` con `Default::default()` y asignaciones posteriores; se corrigió usando inicialización de estructura (`Config { ..., ..Config::default() }`) y el total vuelve a 69 warnings heredados, 0 errores.
- Validaciones finales STAB-03B: `cargo check --locked` correcto; `cargo test --locked` 72 librería + 130 binario = 202 aprobadas, 0 fallidas; `cargo build --release --locked` correcto (5 warnings heredados); `cargo clippy --all-targets --all-features --locked` 69 warnings heredados y 0 errores; `git diff --check` correcto; STAB-03A y STAB-03B reejecutados con PASS en todos sus escenarios aplicables (UDP STAB-03A SKIP como estaba previsto); limpieza verificada sin recursos `stab03a`/`stab03b` residuales ni procesos auxiliares; no se tocó el proceso tun2socks preexistente del usuario.
- Limitaciones: pruebas solo IPv4, sin fragmentación ni IPv6; no valida ciclo completo de Proxy Manager, NetworkManager, systemd-resolved, DNS ni restauración en VM; V-01/V-02 siguen pendientes. No se usó `sudo`/`pkexec` ni se modificó la red real del P51.

## 11.1. EST-01A — UUID anticipado y recuperación segura de `creating`

- Estado: COMPLETADA LOCALMENTE CON PRUEBAS CON ADAPTADORES FALSOS; VALIDACIÓN CONTRA EL DAEMON REAL DE NETWORKMANAGER PENDIENTE (V-01/V-02).
- Fecha: 2027-01-01.
- Problema original: `creating` se persistía antes de crear el perfil sin UUID; tras una respuesta perdida o interrupción, el perfil podía existir sin una identidad inequívoca y la recuperación solo podía observar el nombre temporal, que no demuestra propiedad.
- Investigación de viabilidad (sin modificar NetworkManager ni la red del host):
  - `nmcli connection add` documenta `[-- ([+|-]<setting>.<property> <value>)+]` y `connection.uuid` es una propiedad RFC4122 del perfil;
  - `nmcli --offline connection add` con datos ficticios (Ethernet y Wi-Fi AP con PSK ficticia) conservó el UUID indicado en el keyfile generado;
  - una sonda C temporal sobre libnm comprobó que la propiedad GObject `uuid` de `NMSettingConnection` es escribible;
  - no se validó empíricamente contra el daemon real `nmcli connection edit uuid <uuid>` con PSK por stdin; esa comprobación queda para la VM final.
- Diseño implementado:
  - UUID v4 generado con `libc::getrandom` (sin dependencias nuevas) antes de crear, con comprobación de versión/variante, lector inyectable en pruebas y manejo de lectura parcial/EINTR/error; `op_id` sigue siendo distinto del UUID.
  - `schema=1` se conserva porque no hay campos nuevos: el nuevo `creating` usa `uuid` válido y `fingerprint` esperado; el `creating` legacy con ambos vacíos se reconoce y conserva sin recuperación automática; combinaciones intermedias se rechazan.
  - `crear_perfil_gestionado*` valida UUID y colisiones (registro y backend), calcula `huella_deseada()` antes de crear y persiste `creating` de forma condicional antes de invocar al backend. Si falla la persistencia no se llama a `crear`.
  - `NmBackend::crear` recibe el UUID previsto. Ethernet y Wi-Fi usan `connection add` con `connection.uuid <uuid>`; el hotspot con secreto crea primero el perfil sin PSK y después configura la PSK con `nmcli connection edit uuid <uuid>` por stdin (`set 802-11-wireless-security.key-mgmt/psk`, `save`, `quit yes`), sin PSK en argv, logs ni registro.
  - Tras crear se consulta exactamente el UUID (`leer_perfil_por_uuid`) y se verifica UUID, nombre temporal esperado, tipo, interfaz y fingerprint antes de escribir `preparing`.
  - Recuperación de `creating` por UUID: error de consulta conserva el registro; ausencia confirmada por consulta satisfactoria limpia condicionalmente y devuelve `CreatingSinPerfilLimpiado` (el flujo superior puede reintentar una creación nueva); perfil existente y verificado pasa a `preparing` y devuelve `CreatingAPreparing` (no se presenta como `owned` ni como conexión activada); discrepancias o cambio concurrente de registro conservan `creating`. Un UUID distinto o perfiles con el mismo nombre temporal nunca se adoptan ni modifican.
  - Los registros legacy sin UUID no se migran ni se adoptan por nombre; el resto de `preparing`/`owned` mantiene su semántica.
- Pruebas automatizadas añadidas (adaptadores falsos, almacenamiento temporal, sin daemon real):
  - generador UUID v4: versión/variante, bytes deterministas inyectados, error, lectura parcial, EINTR y unicidad;
  - persistencia previa y fallo de escritura sin llamada a creación; colisiones de UUID;
  - creación Ethernet y hotspot con UUID previsto, transición a `preparing` solo tras verificar y llegada a `owned` cuando procede;
  - PSK fuera de argv/logs/registro, configuración por editor seleccionado por UUID y error de PSK que conserva `preparing`;
  - respuesta perdida, recuperación por UUID, transición `creating -> preparing`, ausencia de duplicados e idempotencia;
  - ausencia confirmada frente a error de consulta, carrera de escritura condicional y fallo al persistir `preparing` con reintento;
  - rechazo de discrepancias de tipo, interfaz, nombre, fingerprint, perfil parcial y UUID observado distinto;
  - perfiles con mismo nombre temporal/UUID ajeno, roundtrip `schema=1` nuevo/legacy/preparing/owned y registros malformados;
  - fake `nmcli` verificando `connection add ... connection.uuid`, `connection edit uuid <uuid>`, PSK por stdin, ausencia en argv y fallo del editor.
- Validación final ejecutada:
  - `cargo check --locked`: correcto; 5 warnings de compilación del binario, coincidentes con el baseline.
  - `cargo test --locked`: 214 aprobados, 0 fallidos, 0 ignorados (82 de librería, 132 del binario, 0 doc-tests).
  - `cargo build --release --locked`: correcto; 5 warnings heredados.
  - `cargo clippy --all-targets --all-features --locked`: comparación estructurada con formato JSON entre HEAD y el árbol modificado; 69 diagnósticos reales de nivel warning en ambos árboles, 0 diagnósticos nuevos y 0 heredados desaparecidos.
  - `git diff --check`: correcto.
  - Formato: `rustfmt --edition 2021 --check src/core/nm.rs` correcto; en `src/main.rs` los bloques nuevos están formateados y las diferencias restantes corresponden únicamente a formato heredado de HEAD.
- Cierre: la unidad se materializa en un commit local revisable; no se realiza push. EST-01B se aborda en la sección 11.2. La validación contra el daemon real de NetworkManager (incluido el editor interactivo `connection edit uuid <uuid>`), la VM y las pruebas V-01/V-02 quedan aplazadas para la fase final. Las pruebas con adaptadores falsos y `nmcli --offline` no constituyen integración real validada.
- Limitaciones que permanecen (la recuperación de `preparing` y la verificación PSK en esa ruta se amplían en EST-01B):
  - recuperación integral de `preparing` e idempotencia profunda de la preparación (EST-01B);
  - verificación de PSK (`Present`/`Absent`/`Indeterminate`) durante todas las rutas de recuperación de `preparing` (EST-01B);
  - validación real del daemon de NetworkManager: `connection add` con `connection.uuid` y editor interactivo `connection edit uuid <uuid>`;
  - integración D-Bus `GetSecrets`, DNS-02, supervisión de tun2socks y validación final en VM;
  - los registros `creating` legacy sin UUID requieren intervención manual.

## 11.2. EST-01B — Verificación del PSK en la recuperación de `preparing`

- Estado: COMPLETADA LOCALMENTE CON PRUEBAS CON ADAPTADORES FALSOS; VALIDACIÓN CONTRA NETWORKMANAGER, D-BUS Y EDITOR REALES PENDIENTE (V-01/V-02).
- Fecha: 2027-01-01.
- Problema: la recuperación de `preparing` podía escribir `owned` tras aplicar y verificar las propiedades sin comprobar que el perfil hotspot conservaba un PSK verificable; además no verificaba la identidad/configuración previa antes de modificar el perfil.
- Rutas revisadas de escritura/transición a `owned`:
  - creación (`crear_perfil_gestionado*`): verifica perfil por UUID y exige `Present` para hotspot;
  - recuperación `preparing` (`recuperar_perfil_pendiente*`): verifica identidad/fingerprint antes de modificar, reverifica propiedades tras `modify_args` y exige `Present` para hotspot;
  - reparación (`reparar_perfil_gestionado`): exige `Present` para hotspot antes de reescribir `owned`;
  - adopción legacy (`adoptar_perfil_legacy`): exige `Present` para hotspot antes de registrar `owned`, sin configurar ni modificar propiedades.
- Implementación:
  - `verificar_identidad_base_nm()` reutiliza UUID, tipo, interfaz y fingerprint; `verificar_preparing_observado()` admite nombre temporal o final y `temp_name` vacío en registros legacy, sin identificar por nombre;
  - en `preparing` se consulta el perfil por UUID, se valida identidad/configuración antes de modificar, se aplica `modify_args`, se reverifican propiedades finales y luego se evalúa PSK;
  - `Present` permite escribir `owned`; `Absent` sin secreto e `Indeterminate` devuelven error y conservan `preparing`;
  - `Absent` con `SecretoWpa` disponible en memoria permite configurar el PSK por UUID mediante `NmBackend::configurar_psk_uuid()` y volver a consultar `verificar_psk_establecida()`; solo un segundo resultado `Present` permite `owned`. El secreto viaja por stdin en el editor `nmcli connection edit uuid <uuid>`, nunca por argv, logs, errores ni registro;
  - Ethernet no consulta ni exige PSK;
  - la escritura final de `owned` mantiene la comprobación condicional del registro; un cambio concurrente o fallo de persistencia conserva `preparing`.
- Pruebas añadidas (adaptadores falsos, sin daemon real):
  - `preparing` hotspot con `Present` completa e idempotencia; `Absent`/`Indeterminate` (timeout, permisos, respuesta malformada) conservan `preparing` y no duplican perfiles;
  - PSK `Present` de otro UUID no confirma el perfil actual;
  - discrepancias de tipo, interfaz, fingerprint, nombre, UUID ausente/ajeno y error de consulta no modifican ni escriben `owned`;
  - cambio concurrente al persistir `owned` conserva `preparing` y permite reintento;
  - reconfiguración con secreto en memoria: llamada al UUID exacto, verificación posterior obligatoria, fallo de configuración y reverificación `Absent`/`Indeterminate` conservan `preparing`, sin filtrar el marcador secreto;
  - Ethernet recupera `preparing` sin llamadas a PSK y conserva el registro ante fingerprint incorrecto;
  - creación/reparación/adopción hotspot no escriben `owned` con `Absent` o `Indeterminate`; adopción no configura PSK ni modifica propiedades;
  - `preparing` legacy con `temp_name` vacío se recupera por UUID con configuración y PSK presentes.
- Validación final ejecutada sobre el código final:
  - `cargo check --locked`: correcto; 5 warnings de compilación del binario, coincidentes con el baseline.
  - `cargo test --locked`: 220 aprobados, 0 fallidos, 0 ignorados (88 de librería, 132 del binario, 0 doc-tests).
  - `cargo build --release --locked`: correcto; 5 warnings heredados.
  - `cargo clippy --all-targets --all-features --locked`: comparación estructurada JSON contra EST-01A (`85e9319253bc735368b513f6ebf3d40349dd74d7`); 69 diagnósticos reales de nivel warning en ambos árboles, 0 nuevos y 0 heredados desaparecidos.
  - `git diff --check`: correcto.
  - Formato: `rustfmt --edition 2021 --check src/core/nm.rs` correcto; en `src/main.rs` no hay diferencias nuevas respecto al baseline de EST-01A (se conservan solo las heredadas).
- Limitaciones pendientes:
  - validación real contra el daemon de NetworkManager del editor `nmcli connection edit uuid <uuid>` con PSK por stdin;
  - validación real de D-Bus `GetSecrets` y permisos bajo root;
  - integración real y V-01/V-02 en VM;
  - DNS-02, supervisión de tun2socks y desinstalador siguen fuera de alcance.

## 12. Criterio de actualización

Actualizar este documento cuando:
- Se resuelva un incumplimiento o limitación.
- Se descubra una discrepancia nueva entre código e invariantes.
- Cambie una limitación técnica.
- Se establezca o actualice un baseline real de validación.

No eliminar un pendiente solo porque una implementación nueva compile.
Verificar que la invariante correspondiente se cumple y que existen pruebas
adecuadas; no marcar como COMPLETADO algo que solo tiene pruebas simuladas
cuando la afirmación requiera validación real.
