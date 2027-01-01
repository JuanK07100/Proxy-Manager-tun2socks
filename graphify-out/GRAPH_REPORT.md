# Graph Report - proxy-manager-rust  (2027-01-01)

## Corpus Check
- 29 files · ~96,434 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: (none) 3)

## Summary
- 1260 nodes · 4078 edges · 43 communities (40 shown, 3 thin omitted)
- Extraction: 87% EXTRACTED · 13% INFERRED · 0% AMBIGUOUS · INFERRED: 532 edges (avg confidence: 0.84)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `980b1748`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.rs
- activar_proxy
- ProxyApp
- menu
- uid_prueba
- validar_ip
- validation.rs
- MockLimpieza
- dump_context.sh
- RuntimeSettings
- valid_iface
- build.sh
- estado_uso_yaml_con
- proxy-manager
- tun_fd_isolated.py
- socks5.rs
- state.rs
- construir_curl_proxy_config
- dns.rs
- interfaces.rs
- runtime_settings_interfaces_y_autodeteccion_separadas
- NftBackend
- FuenteProcesos
- ethernet.rs
- serializar_curl_config
- hotspot.rs
- run_doctor
- .drop
- RegistroPerfilNm
- nombre_yaml_sesion
- validar_archivo_privado_fd
- File
- process_identity.rs
- RegistroPropiedadNm
- out_text
- crear_perfil_gestionado
- nm.rs
- NmBackend
- huella_propiedades
- tun2socks.rs
- .gather
- ResultadoPropiedadNm
- RecuperacionNm

## God Nodes (most connected - your core abstractions)
1. `uid_prueba()` - 57 edges
2. `RuntimeSettings` - 47 edges
3. `activar_proxy()` - 44 edges
4. `registro_propietario_prueba()` - 44 edges
5. `leer_registro_propietario_en()` - 38 edges
6. `ProxyApp` - 37 edges
7. `run_doctor()` - 36 edges
8. `dir_propiedad_test()` - 36 edges
9. `valid_iface()` - 35 edges
10. `Config` - 34 edges

## Surprising Connections (you probably didn't know these)
- `menu()` --calls--> `activar_ethernet()`  [INFERRED]
  src/cli.rs → src/main.rs
- `menu()` --calls--> `activar_hotspot()`  [INFERRED]
  src/cli.rs → src/main.rs
- `menu()` --calls--> `activar_proxy()`  [INFERRED]
  src/cli.rs → src/main.rs
- `menu()` --calls--> `desactivar_ethernet()`  [INFERRED]
  src/cli.rs → src/main.rs
- `menu()` --calls--> `desactivar_proxy()`  [INFERRED]
  src/cli.rs → src/main.rs

## Import Cycles
- 2-file cycle: `src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall/rules.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`
- 4-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`

## Communities (43 total, 3 thin omitted)

### Community 0 - "main.rs"
Cohesion: 0.01
Nodes (33): CONFIG_FILE, DEFAULT_HOTSPOT_GATEWAY_CIDR, ETHERNET_IFACE, ETHERNET_STATE, gateway_cidr_de_red(), hotspot_gateway_cidr(), HOTSPOT_IFACE, HOTSPOT_STATE (+25 more)

### Community 1 - "activar_proxy"
Cohesion: 0.17
Nodes (29): abortar_activacion_proxy(), abortar_activacion_sin_pidfile(), abortar_activacion_tras_preflight(), activar_ethernet(), activar_hotspot(), activar_proxy(), asegurar_killswitch_activacion(), Config (+21 more)

### Community 2 - "ProxyApp"
Cohesion: 0.07
Nodes (40): AMBER_FG, apply_theme(), big_state(), BLUE_FG, card(), chip(), GREEN_BG, GREEN_FG (+32 more)

### Community 3 - "menu"
Cohesion: 0.15
Nodes (31): menu(), pausa(), actualizar_proxy(), adoptar_ethernet_confirmado(), adoptar_ethernet_interactivo(), adoptar_hotspot_confirmado(), adoptar_hotspot_interactivo(), borrar_ip() (+23 more)

### Community 4 - "uid_prueba"
Cohesion: 0.08
Nodes (94): generar_batch_reemplazo_nft_con_marca(), generar_reglas_nft_con_marca(), NftOwnership, NftRoles, activacion_con_tabla_desconocida_no_limpia_ni_inicia_sesion(), actualizacion_f3_00_conserva_forward_policy_drop_y_propiedad(), actualizar_killswitch_con(), actualizar_killswitch_con_persistencia() (+86 more)

### Community 5 - "validar_ip"
Cohesion: 0.24
Nodes (15): aplicar_config_texto(), config_defaults_conservan_valores_esperados(), config_parsea_completo_parcial_duplicados_y_porcentajes(), config_serializa_formato_exacto_y_roundtrip_sin_perdida(), config_validadores_y_porcentaje_conservan_reglas(), config_valores_invalidos_avisan_y_conservan_valores(), percent_decode(), validar_cidr() (+7 more)

### Community 6 - "validation.rs"
Cohesion: 0.06
Nodes (75): cadena_propietario_valida(), es_hex_minusculas(), EstadoInstalacionNft, Owned, Preparing, NFT_OWNER_CHAIN_PREFIX, NFT_OWNER_SCHEMA, parse_registro_propietario() (+67 more)

### Community 7 - "MockLimpieza"
Cohesion: 0.05
Nodes (69): acumular_fallo_limpieza(), buscar_ruta_mock(), DatosLimpieza, ejecutar_ip(), ejecutar_resolvectl(), eliminar_archivo_estado(), escribir_estado_y_pidfile_validos(), EstadoDns (+61 more)

### Community 8 - "dump_context.sh"
Cohesion: 0.46
Nodes (7): human_size(), is_binary_ext(), is_binary_file(), is_excluded_dir(), is_sensitive_file(), is_text_ext(), dump_context.sh script

### Community 9 - "RuntimeSettings"
Cohesion: 0.03
Nodes (40): ethernet_address(), ethernet_conn(), ethernet_dhcp_range(), ethernet_iface_override(), ethernet_network(), hotspot_conn(), hotspot_iface_override(), hotspot_network() (+32 more)

### Community 10 - "valid_iface"
Cohesion: 0.23
Nodes (20): valid_iface(), comparticion_sobre_upstream_se_rechaza_antes_de_efectos(), comprobar_upstream_con(), comprobar_upstream_con_distingue_coincidencia_discrepancia_e_indeterminado(), comprobar_upstream_para_comparticion_con(), estado_proxy_prueba(), parse_ruta_upstream(), parse_ruta_upstream_interpreta_primera_linea_y_rechaza_invalidos() (+12 more)

### Community 12 - "estado_uso_yaml_con"
Cohesion: 0.16
Nodes (15): error_desaparicion(), escanear_procesos_con(), EscaneoProcesos, Encontrado, Indeterminado, Libre, estado_uso_yaml_con(), estado_uso_yaml_en() (+7 more)

### Community 14 - "tun_fd_isolated.py"
Cohesion: 0.13
Nodes (12): handle(), main(), loop(), free_port(), main(), require_disposable_namespaces(), free_port(), main() (+4 more)

### Community 15 - "socks5.rs"
Cohesion: 0.19
Nodes (17): Config, percent_encode(), serializar_config(), cfg_proxy(), construir_proxy_socks5(), construir_proxy_socks5_conserva_formato_y_codificacion(), leer_exacto(), leer_metodos() (+9 more)

### Community 16 - "state.rs"
Cohesion: 0.13
Nodes (20): DEFAULT_ETHERNET_ADDRESS, DEFAULT_ETHERNET_CONN, DEFAULT_ETHERNET_DHCP_RANGE, DEFAULT_ETHERNET_NETWORK, DEFAULT_HOTSPOT_CONN, DEFAULT_HOTSPOT_NETWORK, DEFAULT_HOTSPOT_SSID, DEFAULT_KILLSWITCH_TABLE (+12 more)

### Community 17 - "construir_curl_proxy_config"
Cohesion: 0.11
Nodes (23): args_curl_directos(), comando_curl(), construir_curl_proxy_config(), crear_tun2socks_yaml(), crear_tun2socks_yaml_valida_proxy_e_interfaces(), curl_autenticacion_incorrecta_falla_sin_imprimir_secretos(), curl_config_stdin_autentica_y_no_expone_marcadores_en_argv(), curl_config_stdin_soporta_caracteres_especiales_y_no_imprime_secretos() (+15 more)

### Community 18 - "dns.rs"
Cohesion: 0.16
Nodes (15): DNS_DEFAULT_ROUTE, DNS_DOMINIO_ENRUTAMIENTO, DNS_SERVIDORES, DnsEstadoResolved, DnsTransport, DotTcp853, Tcp53Fallback, Udp53 (+7 more)

### Community 19 - "interfaces.rs"
Cohesion: 0.23
Nodes (14): atributos_clasifican_ethernet_wifi_y_excluyen_no_elegibles(), AtributosInterfaz, attrs(), candidato(), CandidatoInterfaz, prioridad_conserva_operstate_y_carrier(), seleccion_filtra_por_tipo_prioriza_y_conserva_empates(), seleccionar_interfaz() (+6 more)

### Community 20 - "runtime_settings_interfaces_y_autodeteccion_separadas"
Cohesion: 0.14
Nodes (7): ethernet_iface_con_autodeteccion(), hotspot_iface_con_autodeteccion(), reset_ethernet_iface(), reset_hotspot_iface(), runtime_settings_interfaces_y_autodeteccion_separadas(), set_ethernet_iface(), set_hotspot_iface()

### Community 21 - "NftBackend"
Cohesion: 0.22
Nodes (3): nft_ejecutar(), NftBackend, NftReal

### Community 23 - "ethernet.rs"
Cohesion: 0.50
Nodes (8): EthernetProfile, normalize_dhcp_range(), normalize_dhcp_range_conserva_espacios_y_orden_sin_ordenar(), perfil_valido(), validar(), validar_ethernet_acepta_interfaz_vacia_y_never_default_validos(), validar_ethernet_conserva_orden_mensajes_y_rechazos(), validar_perfil_ethernet()

### Community 24 - "serializar_curl_config"
Cohesion: 0.39
Nodes (6): curl_config_serializa_escapa_y_rechaza_controles(), CurlConfigOption, Proxy, ProxyUser, escapar_valor_curl_config(), serializar_curl_config()

### Community 25 - "hotspot.rs"
Cohesion: 0.73
Nodes (5): HotspotProfile, perfil_valido(), validar_hotspot_acepta_perfil_correcto_e_interfaz_vacia(), validar_hotspot_conserva_orden_mensajes_y_rechazos(), validar_perfil_hotspot()

### Community 26 - "run_doctor"
Cohesion: 0.14
Nodes (25): command_exists(), configurar_dns_tunel(), doctor_gestor_paquetes(), doctor_iface_estado(), doctor_kernel(), doctor_os_nombre(), doctor_paquete(), elevate_and_run_gui() (+17 more)

### Community 27 - ".drop"
Cohesion: 0.27
Nodes (20): abortar_activacion_con_preflight_fallido_conserva_proceso_y_archivos(), abrir_directorio_privado(), archivo_privado_exclusivo_no_sobrescribe(), cmdline_real_no_expone_credenciales_ni_ruta_sensible(), crear_archivo_privado_exclusivo_en(), dir_temporal_u1a2(), directorio_privado_rechaza_archivo_regular(), directorio_privado_rechaza_symlink() (+12 more)

### Community 28 - "RegistroPerfilNm"
Cohesion: 0.14
Nodes (27): evaluar_propiedad_nm(), inspeccionar_perfil(), InspeccionPerfilNm, AjenoNombre, Ausente, Desaparecido, Indeterminado, Legacy (+19 more)

### Community 29 - "nombre_yaml_sesion"
Cohesion: 0.28
Nodes (14): cfg_tun2socks_sh(), detener_proceso_tun2socks_en(), escaneo_instalacion_detecta_nuevo_y_legacy_con_tokens_exactos(), leer_pidfile_en(), mock_proceso(), nombre_yaml_sesion(), pidfile_ausente_bloquea_desactivacion_si_hay_proceso_o_duda(), pidfile_legacy_con_start_ticks_permite_detener_proceso_verificado() (+6 more)

### Community 30 - "validar_archivo_privado_fd"
Cohesion: 0.21
Nodes (14): abrir_archivo_en_directorio(), abrir_log_lectura_en(), abrir_log_nueva_sesion_en(), fallo_de_validacion_no_modifica_el_log(), fstat_fd(), fsync_real_fd(), leer_contenido_registro_propietario_en(), log_rechaza_archivo_con_multiples_enlaces() (+6 more)

### Community 31 - "File"
Cohesion: 0.17
Nodes (16): abrir_directorio_runtime_existente(), abrir_log_lectura(), abrir_log_sesion_nueva(), acquire_lock(), args_config_en_runtime(), asegurar_directorio_runtime(), cmdline_usa_instalacion(), crear_archivo_privado_exclusivo() (+8 more)

### Community 32 - "process_identity.rs"
Cohesion: 0.16
Nodes (15): parse_pidfile(), pidfile_parsea_legacy_y_config_sin_romper_formato(), PidFileInfo, TUN2SOCKS_YAML_PREFIX, TUN2SOCKS_YAML_SUFFIX, validar_basename_yaml_pidfile(), cmdline_legacy_exige_device_coincidente_y_proxy(), cmdline_reconoce_config_yaml_y_rechaza_rutas_distintas() (+7 more)

### Community 33 - "RegistroPropiedadNm"
Cohesion: 0.12
Nodes (22): EstadoRegistroNm, Creating, Owned, Preparing, parse_registro_propiedad_nm(), registro_rechaza_schema_campos_duplicados_y_estados_incompatibles(), registro_se_serializa_parsea_y_es_determinista(), RegistroPropiedadNm (+14 more)

### Community 34 - "out_text"
Cohesion: 0.12
Nodes (21): estado_activo_uuid(), EstadoActivoNm, Activo, Inactivo, desactivar_ethernet(), diagnosticos_distinguen_propiedad_deriva_legacy_ajeno_ausente_indeterminado(), ejecutar_nmcli(), estado_activo_rol() (+13 more)

### Community 35 - "crear_perfil_gestionado"
Cohesion: 0.25
Nodes (17): AdopcionLegacy, adoptar_perfil_legacy(), creacion_interrumpida_creating_no_se_adopta_por_nombre_temporal(), crear_perfil_gestionado(), leer_perfil_por_uuid(), MemStore, NmRegistry, nombre_temporal() (+9 more)

### Community 36 - "nm.rs"
Cohesion: 0.15
Nodes (18): agregar_campo_huella(), args_con_nombre_temporal(), ConexionNm, NM_OWNER_SCHEMA, NM_TEMP_PLACEHOLDER, NM_TEMP_PREFIX, normalizar_tipo_nm(), parse_conexiones_activas() (+10 more)

### Community 37 - "NmBackend"
Cohesion: 0.11
Nodes (8): ConexionActivaNm, MockNm, NmBackend, adoptar_ethernet_con_backend(), adoptar_hotspot_con_backend(), capturar_conexion_previa(), generar_op_id(), solicitud_ethernet()

### Community 38 - "huella_propiedades"
Cohesion: 0.24
Nodes (17): adaptador_estado_activo_exige_uuid_y_rechaza_ambiguos(), adaptador_inspecciona_propio_deriva_legacy_y_errores(), adopcion_legacy_exige_confirmacion_uuid_revalidado_y_no_modifica(), ethernet_ajeno_y_uuid_desaparecido_no_permiten_modificar(), evaluacion_distingue_propio_deriva_ajeno_legacy_ausente_desaparecido_e_indeterminado(), huella_no_incluye_secretos_y_depende_de_propiedades(), huella_propiedades(), mock_con_hotspot() (+9 more)

### Community 39 - "tun2socks.rs"
Cohesion: 0.30
Nodes (8): escalar_yaml(), TUN2SOCKS_YAML_LOGLEVEL, TUN2SOCKS_YAML_UDP_TIMEOUT, Tun2socksYaml, yaml_tun2socks_escapa_escalares_y_rechaza_controles(), yaml_tun2socks_serializa_lista_blanca_exacta_sin_hooks_ni_fugas(), yaml_tun2socks_unicode_y_errores_sin_credenciales(), yaml_tun2socks_valida_device_interface_y_valores_cerrados()

### Community 40 - ".gather"
Cohesion: 0.22
Nodes (8): check_perfil_ethernet(), check_perfil_hotspot(), ethernet_en_interfaz_correcta(), hotspot_en_interfaz_correcta(), iface_is_up(), killswitch_activo(), validar_perfil_ethernet(), validar_perfil_hotspot()

### Community 41 - "ResultadoPropiedadNm"
Cohesion: 0.25
Nodes (8): ResultadoPropiedadNm, Ajeno, Ausente, Desaparecido, Indeterminado, Legacy, Propio, PropioConDeriva

### Community 42 - "RecuperacionNm"
Cohesion: 0.50
Nodes (4): RecuperacionNm, Completado, CreatingSinPerfilLimpiado, SinPendiente

## Knowledge Gaps
- **68 isolated node(s):** `proxy-manager`, `Proxy`, `ProxyUser`, `DotTcp853`, `Udp53` (+63 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 261 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `valid_iface()` connect `valid_iface` to `main.rs`, `activar_proxy`, `ProxyApp`, `validar_ip`, `validation.rs`, `state.rs`, `construir_curl_proxy_config`, `interfaces.rs`, `run_doctor`, `out_text`, `crear_perfil_gestionado`, `nm.rs`, `NmBackend`, `tun2socks.rs`?**
  _High betweenness centrality (0.083) - this node is a cross-community bridge._
- **Are the 11 inferred relationships involving `activar_proxy()` (e.g. with `menu()` and `validar_cidr()`) actually correct?**
  _`activar_proxy()` has 11 INFERRED edges - model-reasoned connections that need verification._
- **What connects `proxy-manager`, `Proxy`, `ProxyUser` to the rest of the system?**
  _68 weakly-connected nodes found - possible missing edges._
- **Should `main.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.014902363823227132 - nodes in this community are weakly interconnected._
- **Why does `RegistroPerfilNm` connect `RegistroPerfilNm` to `main.rs`, `RegistroPropiedadNm`, `crear_perfil_gestionado`, `nm.rs`, `NmBackend`, `huella_propiedades`, `RecuperacionNm`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._
- **Are the 23 inferred relationships involving `leer_registro_propietario_en()` (e.g. with `actualizacion_f3_00_conserva_forward_policy_drop_y_propiedad()` and `desactivacion_explicita_retira_solo_con_propiedad_verificada()`) actually correct?**
  _`leer_registro_propietario_en()` has 23 INFERRED edges - model-reasoned connections that need verification._
- **Should `ProxyApp` be split into smaller, more focused modules?**
  _Cohesion score 0.0691358024691358 - nodes in this community are weakly interconnected._