# STAB-01 — Auditoría funcional integral y matriz de cobertura

- Fecha: 2027-01-01.
- HEAD auditado: `8380b52685eb3afacd22cbc096417cea754ba5ad`.
- Referencia publicada (`origin/main`): `0f3fefe550a2e40d579ae55c3f3176d1117593e6`.
- Rama: `main` (7 commits locales por delante de `origin/main`, sin push).
- Alcance: auditoría de código, llamadas, persistencia, pruebas automatizadas y documentación existentes. No se modificó código fuente, configuración del host, red, NetworkManager, systemd-resolved, nftables, rutas, TUN ni DNS reales.
- Comprobaciones ejecutadas en HEAD:
  - `cargo check --locked`: código 0.
  - `cargo test --locked`: 71 pruebas de librería + 128 del binario = 199 aprobadas, 0 fallidas, 0 omitidas; doc-tests 0.
  - Clippy/formato: baseline QA-01/QA-02 (69 warnings Clippy, formato global con excepción documentada). No se repitió la auditoría completa de calidad.

## 1. Método y criterios

Se siguió cada flujo desde la entrada GUI/CLI/acción interna hasta la función de dominio, el adaptador de sistema, la persistencia y la verificación posterior. Se revisaron los tests reales y qué camino ejercitan, distinguiendo:

- implementación presente en el código;
- cobertura automatizada con mocks/ejecutables falsos;
- integración real con servicios del sistema, que en su mayoría sigue pendiente.

No se considera ninguna prueba con mocks como validación real de NetworkManager, nftables, rutas, TUN, DNS o systemd-resolved.

## 2. Matriz funcional

Leyenda de estado de implementación: IMPLEMENTADA Y CUBIERTA, IMPLEMENTADA CON COBERTURA PARCIAL, IMPLEMENTADA, INTEGRACIÓN REAL PENDIENTE, LIMITACIÓN CONOCIDA, INCOMPLETA, NO IMPLEMENTADA, NO VERIFICABLE.

| Área | Funcionalidad | Estado de implementación | Cobertura automatizada | Integración real | Evidencia | Pendiente |
|---|---|---|---|---|---|---|
| Configuración | Defaults, parseo, validación y serialización de `/etc/proxy-manager.conf` | IMPLEMENTADA Y CUBIERTA | Completa para lógica pura | No aplicable (archivo local); permisos/lectura real no probados | `src/core/config.rs` (`Config`, `aplicar_config_texto`, `serializar_config`), tests `config_*` | Validar propietario/permisos del archivo real y carga con archivo inseguro |
| Configuración | Credenciales SOCKS5 percent-encoded hacia YAML; ausencia en argv/logs/diagnóstico | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: percent-encoding, YAML, argv y diagnóstico GUI cubiertos; archivo real no | Pendiente | `src/core/socks5.rs`, `src/core/tun2socks.rs::Tun2socksYaml`, `crear_tun2socks_yaml`, tests `yaml_*`, `cmdline_real_*`, `diagnostico_gui_no_expone_*` | Prueba real de tun2socks con credenciales ficticias y YAML |
| Configuración | Edición en GUI y CLI; aplicación en sesión activa | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: lógica de edición/validación no tiene pruebas de UI; restricción de cambios con proxy activo en código | Pendiente | `src/gui.rs` (`apply_edits`), `cambiar_ip`, `actualizar_proxy` | Probar flujos GUI/CLI y comportamiento al cambiar configuración en caliente |
| SOCKS5 | Comprobación TCP y autenticación (incluye mock TCP local) | IMPLEMENTADA Y CUBIERTA | Completa con mock SOCKS5 local para éxito/credenciales incorrectas/timeout | Pendiente contra servidor real/personal | `src/core/socks5.rs`, `probar_proxy_tcp`, tests `probar_proxy_tcp_*`, `curl_autenticacion_incorrecta_*` | Validar con servidor SOCKS5 real en VM |
| SOCKS5 | UDP ASSOCIATE, negociación y errores | IMPLEMENTADA Y CUBIERTA | Completa con mock UDP local para respuestas/errores; sin validación de firewall real | Pendiente | `src/core/socks5.rs`, tests `udp_*` | Probar UDP real a través de tun2socks/TUN |
| tun2socks | Instalador, descarga, SHA-256, versión y no sobrescritura | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: SHA/lógica y validaciones probadas; descarga/instalación real no | Pendiente | `instalar_tun2socks`, `sha256_archivo`, tests `sha256_archivo_y_descarga_*`, `escanear_instalacion_*` | Probar instalación en VM y actualización/reversión |
| tun2socks | YAML tipado, lista blanca, permisos, basename y persistencia | IMPLEMENTADA Y CUBIERTA | Completa para serialización/validación/permisos/uso por procesos con mocks | Pendiente de comportamiento real de kernel/proceso | `src/core/tun2socks.rs`, `crear_yaml_privado_sesion`, `limpiar_yaml_en_con`, tests `yaml_*`, `spawn_fallido_*`, `yaml_activo_*`, `uso_yaml_*` | Validar ejecución real y cierre GUI con tun2socks |
| tun2socks | Lanzamiento, PID/starttime/cmdline, detección de identidad y detención | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial con dobles de proceso/PIDFILE; ejecución real no probada | Pendiente | `preparar_comando_tun2socks`, `pidfile.rs`, `process_identity.rs`, tests `pidfile_*`, `identidad_dudosa_*`, `cmdline_real_*` | Probar proceso real, caída inesperada y reutilización de PID |
| tun2socks | Supervisión con GUI cerrada / caída inesperada | LIMITACIÓN CONOCIDA | Parcial: no hay supervisor; detección solo en verificación posterior | Pendiente | Ausencia deliberada de daemon; verificación en `proxy_activo`, `estado_proxy` | Decidir si se requiere supervisión futura; validar comportamiento en VM |
| TUN y rutas | Creación/configuración TUN, default IPv4/IPv6, ruta `/32`, métricas | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: lógica de limpieza/parseo y mocks; activación real no | Pendiente | `preparar_activacion_proxy_con`, `limpiar_ruta_con`, `activar_proxy`, `limpiar_sesion_proxy_con`; tests F3-00/F3-03 | Validar activación/desactivación real y conflictos de rutas en VM |
| TUN y rutas | Limpieza verificable, conservación de estado y rollback parcial | IMPLEMENTADA Y CUBIERTA | Completa con `MockLimpieza` para rutas/TUN/DNS y fallos parciales | Pendiente | `limpiar_sesion_proxy_con`, tests `f3_03_*` | Verificar interfaces/rutas reales y suspensión/reanudación |
| nftables | Generación y validación estructural de reglas (`output_guard`, `input_guard`, `forward_guard`) | IMPLEMENTADA Y CUBIERTA | Completa con fixtures/mocks para reglas, orden, upstream y policy drop | Pendiente de efecto real | `src/core/firewall/rules.rs`, `validation.rs`, tests `forward_*`, `nft_*`, `validar_*` | Verificar filtrado real en VM |
| nftables | Aplicación transaccional y registro `nft-ownership` `preparing`/`owned` | IMPLEMENTADA Y CUBIERTA | Completa con `MockNft` para instalación, rollback, fsync y propiedad | Pendiente real | `instalar_killswitch`, `evaluar_propiedad_tabla`, tests `instalacion_*`, `registro_propiedad_*`, `propiedad_tabla_*` | Verificar nftables real y compatibilidad de salida Arch/Fedora |
| nftables | Preflight de propiedad, retirada protegida y conservación ante indeterminado | IMPLEMENTADA Y CUBIERTA | Completa con mocks para tablas ajenas/corruptas/indeterminadas | Pendiente real | `preflight_retirada_killswitch_con`, `eliminar_registro_propietario_*`, tests `retirada_*`, `desactivacion_explicita_*` | Validar con tablas reales ajenas/propias |
| nftables | Recuperación residual sin retirar protección | IMPLEMENTADA Y CUBIERTA | Completa con `MockNft`/`MockLimpieza` | Pendiente real | `asegurar_killswitch_activacion`, `preparar_activacion_proxy_con`, `limpiar_sesion_proxy_con`; tests `recuperacion_residual_*`, `f3_03_recuperacion_residual_*` | Probar fallo real de tun2socks y reinicio de sistema |
| DNS | Aplicación UDP/DoT, evaluación de `resolvectl status`, restauración y verificación | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: planificación DNS y parsers/mocks de limpieza; `resolvectl` real no | Pendiente | `src/core/dns.rs`, `configurar_dns_tunel`, `limpiar_dns_con`, tests DNS/F3-03 | Probar con systemd-resolved y TUN reales |
| DNS | Clasificación active/inactive/failed/transitorio/error y conservación ante indeterminado | IMPLEMENTADA Y CUBIERTA | Completa para parser/`systemctl show` falso y conservación con mocks (DNS-01/DNS-01R) | Pendiente real | `parsear_systemctl_show_resolved`, `permitir_consulta_dns_segun_servicio`, tests `systemctl_show_*`, `dns01r_*`, `f3_03_dns_*` | Validar `systemctl show`/`resolvectl` reales |
| DNS | Restauración de configuración DNS previa no persistida | LIMITACIÓN CONOCIDA (DNS-02) | Parcial: solo revierte propiedades administradas en TUN; no reconstruye configuración ajena previa | Pendiente | Documentado en ROADMAP DNS-02; `STATE` no guarda configuración DNS previa | Diseñar persistencia/migración si se decide conservar estado DNS previo |
| Hotspot NM | Detección interfaz, validación de perfil (AP/shared/IPv6), nombre/SSID | IMPLEMENTADA Y CUBIERTA | Completa para validación pura | Pendiente real | `src/core/hotspot.rs`, `src/core/interfaces.rs`, tests `validar_hotspot_*`, `seleccion_*` | Detección real Wi-Fi y capacidades AP |
| Hotspot NM | Creación/reparación con propiedad por UUID, rechazo de ajenos/conflictos/deriva, recuperación `creating`/`preparing` | IMPLEMENTADA CON COBERTURA PARCIAL | Completa para lógica/mocks de dominio y persistencia; EST-01A añade UUID anticipado y recuperación `creating`; EST-01B verifica identidad y PSK `Present`/`Absent`/`Indeterminate` en recuperación `preparing`, creación, reparación y adopción; flujos `nmcli` reales no | Pendiente real (V-01/V-02) | `src/core/nm.rs`, `reparar_hotspot_con_backend`, tests `nm::*`, `est01a_*`, `est01b_*` | Probar NetworkManager real, incluido `connection edit uuid` y PSK por stdin, y D-Bus GetSecrets real |
| Hotspot NM | Transporte WPA por stdin, `nmcli connection edit`, verificación PSK Present/Absent/Indeterminate | IMPLEMENTADA CON COBERTURA PARCIAL | Completa con ejecutable falso/parser/estado; D-Bus `busctl` y editor real no validados | Pendiente real (V-02) | `serializar/parsear_secreto_wpa_stdin`, `construir_creacion_wifi_editor`, `crear_wifi_por_editor_con_programa`, `verificar_psk_establecida_real`, tests SEC-01/SEC-01V | Validar creación real, formato JSON de `busctl` y permisos GetSecrets |
| Hotspot NM | Activación/desactivación por UUID, DHCP, clientes y concesiones | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: estado activo por UUID/modelos; activación real `nmcli up/down` no probada | Pendiente real | `activar_hotspot`, `desactivar_hotspot`, `estado_hotspot`, `inspeccionar_perfil` | Probar con NetworkManager real y clientes Wi-Fi reales |
| Hotspot NM | Adopción legacy explícita con confirmación GUI/CLI y sin bypass por `--internal-action` | IMPLEMENTADA Y CUBIERTA | Completa con mocks y auditoría estática de GUI/CLI/acciones | Pendiente real de diálogo/CLI con NM | `preparar_adopcion_legacy`, `adoptar_perfil_legacy`, GUI `pending_adoption`, CLI opciones 15/16, tests `adopcion_*`, `auditoria_*` | Probar adopción real en VM |
| Ethernet NM | Detección interfaz, validación de perfil, rango DHCP, nunca-default, autoconnect | IMPLEMENTADA Y CUBIERTA | Completa para validación pura | Pendiente real | `src/core/ethernet.rs`, tests `validar_ethernet_*` | Detección real de interfaz/upstream |
| Ethernet NM | Creación/reparación por UUID, rechazo ajenos/deriva, estado v2 y restauración por UUID | IMPLEMENTADA CON COBERTURA PARCIAL | Completa para lógica/mocks, parseo v2/legacy y orquestación de restauración con `NmBackend` falso (STAB-02: éxito por UUID, UUID ausente, tipo inesperado, error de consulta, fallo de activación/verificación y legacy solo con nombre); `nmcli` real no | Pendiente real | `reparar_ethernet_con_backend`, `activar_ethernet`, `desactivar_ethernet`, `restaurar_perfil_previo_ethernet_con`, tests `estado_ethernet_*`, `ethernet_ajeno_*`, `stab02_restauracion_ethernet_previa_usa_uuid_y_conserva_errores` | Probar NetworkManager real y restauración de conexión previa ajena |
| Ethernet NM | Compartición, exclusión hotspot/Ethernet, DHCP y rollback | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: reglas/validaciones y mocks; activación real y convivencia no | Pendiente real | `activar_ethernet`, `rollback_ethernet`, `comprobar_upstream_para_comparticion_con`, tests `comparticion_sobre_upstream_*`, `nft_*` | Probar activación/desactivación real y conflictos con hotspot |
| GUI | Paneles, edición, acciones internas, diagnóstico, registro e instalador | IMPLEMENTADA CON COBERTURA PARCIAL | Ninguna de UI automatizada; auditorías estáticas de credenciales/adopción | Pendiente | `src/gui.rs`, `run_action*`, `start_job`, `Status::gather`, `diagnostics_text`; tests `auditoria_gui_*`, `diagnostico_gui_no_expone_*` | Pruebas manuales/UI y cierre durante operación |
| GUI | Visualización de estado real vs caché | IMPLEMENTADA Y CUBIERTA | Parcial: `Status::gather` refresca estado real; no `status.json`/caché | Pendiente real | `Status::gather` invoca estado real; sin `status.json` | Validar refresco durante operaciones y tras fallo de tun2socks |
| CLI | Menú clásico, opciones 1–18, validación de entradas y delegación | IMPLEMENTADA CON COBERTURA PARCIAL | Ninguna de menú/entrada interactiva automatizada; handlers auditados estáticamente | Pendiente manual | `src/cli.rs`, `reparar_*_interactivo`, `leer_password_wpa_interactiva`; auditoría `--internal-action` | Probar opciones CLI y compatibilidad de numeración |
| Diagnóstico | `--doctor`/inspección de perfiles sin efectos secundarios | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: prueba de orquestación de inspección de perfiles con `NmBackend` falso sin llamadas de escritura (STAB-02) y diagnósticos puros; `--doctor` completo de servicios reales no | Pendiente real | `inspeccionar_perfil`, `diagnostico_perfil_texto`, tests `diagnosticos_distinguen_*`, `stab02_diagnostico_perfiles_es_solo_lectura` | Probar `--doctor` completo en VM y con comandos falsos si se abstrae el ejecutor |
| CLI/GUI | Rechazo de credenciales WPA por argv y limpieza de campo | IMPLEMENTADA Y CUBIERTA | Completa para protocolo/fake nmcli/auditorías estáticas; UI/terminal real sin prueba | Pendiente | `src/main.rs` protocolo/editor; `src/gui.rs` `run_action_secreto_wpa`; tests SEC-01/SEC-01V | Validar en VM con NetworkManager real |
| Diagnóstico | `--doctor`, estado proxy/hotspot/Ethernet, `--version`, `--internal-action` | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial: lógica de propiedad/diagnósticos y auditores; `--doctor` real no ejecutado contra red | Pendiente real | `run_doctor`, `estado_*`, `run_version`, `run_internal_action`, tests `diagnosticos_*` | Ejecutar `--doctor` en VM y revisar salida real |
| Recuperación | Limpieza verificable, idempotencia, fallos parciales, tablas/propiedad desconocida | IMPLEMENTADA Y CUBIERTA | Completa con mocks (`MockLimpieza`, `MockNft`) para rutas, TUN, DNS, estado y protección | Pendiente real | `limpiar_sesion_proxy_con`, `limpiar_dns_con`, tests `f3_03_*` | Validar fallos reales de comandos y reinicio |
| Recuperación | Estado `STATE` corrupto o incompleto | LIMITACIÓN CONOCIDA (EST-01) | Parcialmente cubierta la conservación conservadora | Pendiente | Documentado ROADMAP EST-01; tests `f3_03_estado_corrupto_*` | Definir registro de recursos independiente de STATE si se requiere |
| Recuperación | Registro `creating` interrumpido con UUID anticipado (EST-01A) | IMPLEMENTADA CON COBERTURA PARCIAL | Orquestación con `NmBackend`/`NmRegistry` falsos: persistencia previa, creación por UUID, respuesta perdida, ausencia confirmada, discrepancias, legacy conservado, idempotencia y roles | Pendiente real (V-01/V-02) | `crear_perfil_gestionado*`, `recuperar_perfil_pendiente`, `verificar_creado_creating`, tests `creating_*`, `respuesta_perdida_*`, `est01a_*` | Validar contra NetworkManager real el UUID en `connection add` y editor interactivo por UUID |
| Instalación | Instalador de tun2socks y comprobación SHA-256 | IMPLEMENTADA CON COBERTURA PARCIAL | Parcial con pruebas de lógica y SHA; ejecución real no | Pendiente en VM | `instalar_tun2socks`, `sha256_archivo`, tests `sha256_archivo_*`, `escanear_instalacion_*` | Probar descarga/instalación real y actualización |
| Desinstalación | Desinstalador completo de la aplicación y recursos | NO IMPLEMENTADA | Ninguna | No aplicable | No existe operación de desinstalación; solo limpieza de sesión/recursos | Diseñar en fase posterior; no bloquea uso personal actual |
| Persistencia | `LOCKFILE`, PIDFILE, STATE, YAML, logs y registros de propiedad | IMPLEMENTADA Y CUBIERTA | Completa con mocks/descriptores para permisos, symlinks, concurrencia y recuperación | Pendiente de validación de convivencia real | `pidfile.rs`, `process_identity.rs`, `crear_yaml_privado_sesion`, `registro_nm_*`, `registro_propiedad_*`, `qa02_lockfile_*` | Probar permisos y carreras en VM/sistema real |

## 3. Auditoría transversal de fallos

| Escenario | Detección y manejo | Rollback/estado conservado | Kill switch | Reintento | Cobertura y pendiente |
|---|---|---|---|---|---|
| Fallo durante activación del proxy | `preparar_activacion_proxy_con` verifica propiedad preflight, restos, upstream y TCP; `abortar_activacion_sin_pidfile`/`abortar_*` | Conserva PIDFILE/STATE/YAML según punto; no retira protección salvo explícito seguro | Permanece si ya estaba; no se retira en aborto inseguro | Sí tras corregir causa | Pruebas `preflight_*`, `abortar_activacion_*`, `recuperacion_*` con mocks; falta activación real en VM |
| Fallo al crear/configurar TUN | Errores de comandos/verificación en activación; `consultar_tun` | Rollback/limpieza conservadora; puede quedar estado para reintento | Permanece/instalado según fase | Sí | Parcial: lógica/mocks; falta VM |
| Fallo al iniciar tun2socks | Comprobación de proceso/PID/identidad; `spawn_fallido...` | YAML no se elimina si hay proceso activo o identidad dudosa; estado conservado | Permanece | Sí | Tests de identidad/YAML; falta proceso real |
| Fallo al instalar nftables | `instalar_killswitch`, validación posterior y registro `preparing` | Rollback condicional/registro conservado; no se cambia ruta default antes | No se retira protección previa | Sí | Completa con `MockNft`; falta nftables real |
| Fallo al modificar rutas | `limpiar_ruta_con`/verificación posterior; errores en activación | Limpieza independiente de otras rutas; STATE/PIDFILE si fallos | No se retira en desactivación explícita si fallo | Sí | Tests F3-03 con mocks; falta ip real |
| Fallo al configurar DNS | Verificación posterior/`consultar_dns`; DNS-01R devuelve indeterminado si no puede verificar | Conserva PIDFILE/STATE y no elimina TUN si DNS no verificado | No se retira en caso indeterminado | Sí | Tests DNS-01/DNS-01R/F3-03; falta resolvectl real |
| Fallo al crear perfil hotspot | `inspeccionar_perfil`, preflight de nombre, registro `creating`/`preparing` | Conserva registro y no marca `owned`; si PSK no verificable conserva `preparing` | No aplica / no se retira | Reintento conservador | Mocks/fake nmcli; falta NetworkManager real |
| Fallo al crear perfil Ethernet | Igual modelo NM-01 sin secreto | Conserva registro/estado pendiente | No aplica | Sí | Mocks; falta NM real |
| Cierre de GUI durante operación | GUI usa procesos hijos/acciones internas; no hay daemon supervisor | Proceso tun2socks puede seguir; estado persistente sigue | Permanece | Verificar en siguiente arranque | No hay prueba automatizada de cierre de GUI; pendiente |
| Interrupción del proceso principal | Estado en `/run` y PIDFILE; recuperación en siguiente ejecución | Conserva archivos/estado; limpieza residual no retira kill switch | Permanece | Sí | Tests mocks de interrupción `f3_03_interrupcion_*`; falta señal real |
| Reinicio del sistema durante sesión | `/run` se pierde; estado de nftables/propiedad puede persistir; `STATE`/PIDFILE pueden faltar | Depende de persistencia real de nftables/NetworkManager; EST-01/DNS-02 limitan | Protección previa puede persistir | Requiere verificación manual/`--doctor` | No probado; pendiente VM |
| Pérdida de conectividad SOCKS5 | `probar_proxy_tcp`/`proxy_activo`; tun2socks puede morir | Kill switch debe permanecer; detección en verificación posterior | Permanece; no hay supervisor | Sí | Parcial: lógica de estado/pruebas TCP mock; falta VM |
| Estado persistente corrupto | Detección y fallo conservador en `limpiar_sesion_proxy_con`; EST-01 | Conserva STATE/PIDFILE y no declara limpieza total | Permanece en recuperación/desactivación fallida | Reintento tras reparar | Tests `f3_03_estado_corrupto_*`; limitación EST-01 sigue |
| Perfil NetworkManager ajeno | `inspeccionar_perfil`, registro de propiedad y preflight de nombre | No modifica ni activa; estado indeterminado indicado | No cambia | Sí tras decisión manual | Tests core/mocks `perfil_ajeno_*`, `ethernet_ajeno_*`; falta NM real |
| Tabla nftables ajena o indeterminada | `verificar_propiedad_tabla_actual_con`, `preflight_*` | No modifica ni elimina tabla/registro | Protección existente se conserva | Requiere intervención | Tests `tabla_ajena_*`, `propiedad_indeterminada_*`; falta nftables real |

## 4. Limitaciones conocidas vigentes

- **DNS-02**: no se conserva la configuración DNS previa completa del enlace TUN; solo se revierte lo administrado por la aplicación. No se reconstruye configuración ajena previa.
- **EST-01**: un `STATE` corrupto/incompleto se conserva y bloquea la limpieza completa; no existe identificación independiente completa de rutas/TUN sin STATE.
- **V-01/V-02**: validación real end-to-end en VM aislada pendiente (bloqueada por entorno). No se ha validado NetworkManager, nftables, TUN, rutas, DNS ni systemd-resolved reales.
- **NetworkManager `creating` legacy**: los registros anteriores sin UUID/fingerprint se conservan para diagnóstico y recuperación manual; no se adoptan por nombre. Los nuevos `creating` de EST-01A usan UUID anticipado y recuperación por UUID, pero el flujo real contra el daemon (incluido `nmcli connection edit uuid <uuid>` con PSK por stdin) sigue pendiente de validación en VM.
- **Supervisión**: no hay daemon/supervisor; si tun2socks muere con la GUI cerrada, la detección ocurre en la siguiente verificación/manual.
- **Desinstalación**: no existe desinstalador completo; solo limpieza de sesión y recursos gestionados.
- **Validación WPA/NM real**: el editor `nmcli connection edit` y la verificación PSK vía `busctl`/GetSecrets están probados con ejecutables falsos/parser, pero no contra NetworkManager real.

## 5. Prioridades propuestas

No se encontró una fuga crítica demostrada en el análisis estático; las garantías fail-closed documentadas tienen pruebas con mocks. Las prioridades reales para estabilización personal son:

1. **STAB-02 — Cierre de cobertura automatizada de integración interna**: añadir pruebas con adaptadores falsos para activación/desactivación de hotspot y Ethernet, restauración de conexión previa, rollback y diagnóstico `--doctor` sin tocar servicios reales; la resolución del estado `creating` se implementó después en EST-01A para registros nuevos mediante UUID anticipado; los registros legacy sin UUID siguen requiriendo resolución manual.
2. **STAB-03 — Preparación y ejecución V-01/V-02 en VM aislada**: validar NetworkManager real (creación/reparación/adopción/recuperación, WPA stdin/editor/PSK), nftables real (forward/input/output), rutas/TUN/DNS/systemd-resolved, fallos reales y recuperación residual. Solo con esa evidencia se puede declarar estable el uso real.
3. **STAB-04 (cuando se decida) — Limitaciones estructurales**: evaluar persistencia DNS previa (DNS-02), identificación de recursos sin STATE (EST-01), procedimiento explícito para `creating` legacy sin UUID, y desinstalador. No son bloqueantes para la primera validación en VM si se mantienen las limitaciones documentadas.

Hallazgos de calidad heredados de QA-01/QA-02 (69 warnings Clippy y formato global) no se consideran bloqueantes funcionales; se mantienen como deuda separada.

## 6. Qué está demostrado y qué no

**Demostrado con pruebas automatizadas/mocks/fixtures:**

- lógica pura de configuración, percent-encoding, validación de interfaces/perfiles, reglas nftables y su validación estructural;
- protocolos SOCKS5 TCP/UDP y curl por stdin con servidores falsos locales;
- YAML tipado, permisos/uso de archivo y bajo nivel de identificación de procesos;
- persistencia segura/atómica de registros nft y NM, permisos y symlinks;
- máquinas de estado de propiedad NM, adopción legacy, deriva, estados `creating`/`preparing`/`owned`, UUID anticipado y fingerprint previo de EST-01A, recuperación de `creating` por UUID y rechazo de perfiles ajenos;
- protocolo WPA por stdin, editor nmcli con ejecutable falso y parser de PSK/estado, incluido el flujo EST-01A `connection add` con UUID y `connection edit uuid` con PSK por stdin;
- clasificación `systemd-resolved` y conservación conservadora de DNS indeterminado;
- limpieza verificable/idempotente y rollback de rutas/TUN/DNS/nftables/estado con mocks;
- lockfile no truncado y exclusión `flock` con ruta temporal.

**No demostrado / requiere servicios reales:**

- activación/desactivación real del proxy y de tun2socks;
- creación/configuración real de TUN, rutas y `ip`/sysctl;
- instalación/descarga real de tun2socks y verificación de versión;
- comportamiento real de nftables y de sus reglas de filtrado;
- operación real de NetworkManager, incluyendo `connection add` con `connection.uuid`, `nmcli connection edit uuid <uuid>` con PSK por stdin, verificación PSK/D-Bus, activación, adopción, restauración de Ethernet y conflictos de perfiles;
- `resolvectl`/systemd-resolved reales y restauración DNS previa;
- comportamiento tras cierre de GUI, interrupción del proceso principal, reinicio del sistema, caída de tun2socks y suspensión/reanudación.

## 6.1. Resultados STAB-03A (laboratorio aislado sin VM)

- Script reproducible: `scripts/stab03a_lab.py`; comando `python3 scripts/stab03a_lab.py`.
- Aislamiento verificado mediante `unshare --user --map-root-user --net`: namespace interior distinto del host (`net:[4026533427]` vs `net:[4026531833]`), solo `lo` presente, procesos hijos en el mismo netns y sin procesos residuales.
- Resultados reales: TUN PASS; rutas PASS; nftables PASS; tun2socks 2.7.0 TCP real a través de TUN y SOCKS5 local PASS; UDP SKIP (UDP ASSOCIATE no implementado); limpieza PASS.
- Esto mejora la evidencia de componentes reales aislados (TUN, rutas, nftables básico y tun2socks TCP), pero **no** valida producción completa, NetworkManager, systemd-resolved, DNS ni el ciclo de vida de Proxy Manager; V-01/V-02 en VM siguen pendientes.

## 6.2. Resultados STAB-03B (UDP aislado y fail-closed)

- Script reproducible: `scripts/stab03b_udp_lab.py` + `examples/stab03b_probe.rs`; comando `cargo build --example stab03b_probe --locked && python3 scripts/stab03b_udp_lab.py`.
- Resultados reales en netns aislado: UDP compatible PASS (3 datagramas ida/vuelta con tun2socks 2.7.0, SOCKS5 UDP ASSOCIATE y relay/echo local; auth usuario/password PASS); TCP-only PASS (TCP operativo, REP 0x07 → `Ok(false)`, UDP cliente sin respuesta); indeterminado PASS (`Err`, no `Ok(true)`); kill switch dinámico PASS con reglas exactas de producción (UDP directo no permitido bloqueado con contador `drop`; UDP al endpoint SOCKS5 autorizado contador `accept`); limpieza PASS.
- Cambio de estado: `STATE` v2 guarda `proxy_port`; `udp_soportado_para_endpoint()` exige IP y puerto coincidentes; los estados heredados de 5/6 campos no confirman UDP (`proxy_port=None`, `udp_supported="0"`) pero siguen siendo válidos para recuperación. Las credenciales no se guardan en STATE; la capacidad UDP pertenece a la sesión/túnel activo y se revalida en nueva activación. Clippy vuelve a 69 warnings heredados tras corregir `clippy::field_reassign_with_default` en `examples/stab03b_probe.rs`.
- Limitaciones: solo IPv4 y sin fragmentación; no valida NetworkManager/systemd-resolved/DNS ni ciclo completo; las pruebas de integración real de producción en VM siguen pendientes.

## 6.3. Resultados EST-01A (UUID anticipado de NetworkManager)

- Investigación: `nmcli connection add` admite `[-- ([+|-]<setting>.<property> <value>)+]`; `connection.uuid` es una propiedad RFC4122 documentada. Se comprobó con `nmcli --offline connection add` (Ethernet y Wi-Fi AP con PSK ficticia; sin daemon ni red del host) que el UUID indicado se conserva en el keyfile, y con una sonda C temporal sobre libnm que la propiedad GObject `uuid` de `NMSettingConnection` es escribible. No se validó contra el daemon real `nmcli connection edit uuid <uuid>` con PSK por stdin.
- Cambios implementados:
  - UUID v4 generado con `libc::getrandom` (sin dependencias nuevas, con inyección de lector y comprobación de versión/variante), antes de la creación.
  - `creating` conserva `schema=1` y usa los campos existentes: nuevo `creating` con UUID válido y `fingerprint` esperado; `creating` legacy con UUID y fingerprint vacíos se conserva y no se recupera automáticamente.
  - Persistencia condicional de `creating` antes de invocar al backend; si falla la escritura no se ejecuta la creación. Colisiones de UUID/registro/backend se rechazan antes de crear.
  - `NmBackend::crear` recibe el UUID previsto. Ethernet y Wi-Fi lo añaden como `connection.uuid` en `connection add`. Wi-Fi con secreto crea primero el perfil sin PSK y después configura la PSK con `nmcli connection edit uuid <uuid>` por stdin, manteniendo SEC-01 (sin PSK en argv/logs/registro).
  - Consulta posterior por UUID exacto, verificación de UUID, nombre temporal esperado, tipo, interfaz y fingerprint deseado; `preparing` solo se escribe tras superar la verificación.
  - Recuperación de `creating` por UUID: ausencia confirmada limpia condicionalmente y devuelve `CreatingSinPerfilLimpiado`; perfil verificado pasa a `preparing` con `CreatingAPreparing`; error de consulta, discrepancias o cambio concurrente conservan el registro. No se busca por nombre.
- Pruebas añadidas (adaptadores falsos, sin daemon real): generador UUID v4 (bits, lector inyectado, error, parcial, EINTR), persistencia previa/fallo de escritura, creación Ethernet y hotspot con UUID, secreto por canal separado, respuesta perdida, recuperación por UUID e idempotencia, ausencia confirmada frente a error, carreras en escritura condicional, discrepancias de tipo/interfaz/nombre/fingerprint, nombres coincidentes/UUID ajeno, roundtrip schema=1 y legacy, fallo de persistencia creating→preparing con reintento, y secuencia `connection add` + editor por UUID con fake nmcli.
- Limitaciones: la verificación PSK de `preparing` se amplía en EST-01B (sección 6.4). Persiste la validación real en VM del daemon y del editor interactivo. No se tocó NetworkManager ni la red real del P51.

## 6.4. Resultados EST-01B (verificación PSK en recuperación `preparing`)

- Estado: COMPLETADA LOCALMENTE CON PRUEBAS CON ADAPTADORES FALSOS; validación real con NetworkManager/D-Bus/editor pendiente (V-01/V-02).
- Rutas revisadas y corregidas: recuperación `preparing` (identidad/fingerprint previos, modificación, reverificación y PSK), creación hotspot, reparación de hotspot y adopción legacy; Ethernet no exige PSK. `NmBackend::configurar_psk_uuid` permite reconfigurar el secreto por UUID cuando existe un `SecretoWpa` en memoria, manteniendo SEC-01 (stdin, sin argv/logs/registro).
- Semántica: `Present` permite escribir `owned`; `Absent` sin secreto e `Indeterminate` conservan `preparing` y devuelven error; tras configurar un secreto se vuelve a exigir `Present`. Errores de consulta, discrepancias, UUID ajeno y cambios concurrentes conservan el registro.
- Pruebas añadidas: recuperación hotspot con `Present`/`Absent`/`Indeterminate`, PSK de otro UUID, discrepancias de tipo/interfaz/fingerprint/nombre, UUID ausente/ajeno, error de consulta, carrera de escritura, reconfiguración con secreto en memoria y reverificación obligatoria, ausencia del marcador secreto en llamadas/errores/registro, Ethernet sin consulta PSK, creación/reparación/adopción hotspot sin `owned` ante PSK no presente, y `preparing` legacy sin `temp_name`.
- Validaciones: `cargo check --locked` correcto; `cargo test --locked` 220 aprobados (88 librería + 132 binario + 0 doc-tests); `cargo build --release --locked` correcto con 5 warnings heredados; Clippy 69 diagnósticos reales en baseline EST-01A y 69 en EST-01B, 0 nuevos y 0 desaparecidos; `git diff --check` correcto; formato de `nm.rs` correcto y bloques nuevos de `main.rs` sin diferencias nuevas.
- Limitaciones: no se validó contra el daemon real NetworkManager ni D-Bus `GetSecrets` real ni `nmcli connection edit uuid <uuid>` con PSK por stdin; VM V-01/V-02 pendiente. No se tocó NetworkManager ni la red real del P51.

## 7. Conclusión

Proxy Manager tiene implementación amplia y una base de pruebas automatizadas sólida para lógica pura, persistencia segura, propiedad de perfiles, protocolos simulados y recuperación conservadora con mocks. No se puede declarar estable para uso personal todavía: falta la validación de integración real en una VM aislada de los flujos de red y de NetworkManager/systemd-resolved, y existen limitaciones conocidas (DNS-02, EST-01, resolución manual de `creating` legacy sin UUID, ausencia de supervisor y de desinstalador). El orden razonable es cerrar cobertura interna con adaptadores falsos (STAB-02), ejecutar la validación real en VM (STAB-03) y después decidir mejoras estructurales no bloqueantes.
