# Graph Report - proxy-manager-rust  (2027-01-01)

## Corpus Check
- 28 files · ~85,174 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: (none) 3)

## Summary
- 1051 nodes · 3352 edges · 36 communities (32 shown, 4 thin omitted)
- Extraction: 87% EXTRACTED · 13% INFERRED · 0% AMBIGUOUS · INFERRED: 450 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `429d8bfc`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.rs
- activar_proxy
- ProxyApp
- main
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
- .join
- pidfile_sin_start_ticks_no_permite_senales_ni_desactivacion
- validar_archivo_privado_fd
- File
- process_identity.rs
- EstadoUsoYaml
- restaurar_perfil_previo_ethernet
- ConfigRuntime

## God Nodes (most connected - your core abstractions)
1. `uid_prueba()` - 53 edges
2. `RuntimeSettings` - 47 edges
3. `activar_proxy()` - 44 edges
4. `registro_propietario_prueba()` - 44 edges
5. `leer_registro_propietario_en()` - 38 edges
6. `ProxyApp` - 37 edges
7. `run_doctor()` - 35 edges
8. `Config` - 34 edges
9. `dir_propiedad_test()` - 32 edges
10. `NftOwnership` - 31 edges

## Surprising Connections (you probably didn't know these)
- `menu()` --calls--> `estado_ethernet()`  [INFERRED]
  src/cli.rs → src/main.rs
- `launch_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `ProxyApp` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `run_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `construir_spec_killswitch()` --calls--> `validar_ip()`  [INFERRED]
  src/core/firewall/rules.rs → src/core/config.rs

## Import Cycles
- 2-file cycle: `src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall/rules.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`
- 4-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall/rules.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`

## Communities (36 total, 4 thin omitted)

### Community 0 - "main.rs"
Cohesion: 0.02
Nodes (32): args_config_en_runtime(), cmdline_usa_instalacion(), CONFIG_FILE, DEFAULT_HOTSPOT_GATEWAY_CIDR, ETHERNET_IFACE, ETHERNET_STATE, HOTSPOT_IFACE, HOTSPOT_STATE (+24 more)

### Community 1 - "activar_proxy"
Cohesion: 0.18
Nodes (42): menu(), pausa(), abortar_activacion_proxy(), abortar_activacion_sin_pidfile(), abortar_activacion_tras_preflight(), activar_ethernet(), activar_hotspot(), activar_proxy() (+34 more)

### Community 2 - "ProxyApp"
Cohesion: 0.07
Nodes (36): AMBER_FG, apply_theme(), big_state(), BLUE_FG, card(), chip(), GREEN_BG, GREEN_FG (+28 more)

### Community 3 - "main"
Cohesion: 0.40
Nodes (6): elevate_and_run_gui(), gui_env_vars(), hydrate_gui_env(), load_config(), main(), run_version()

### Community 4 - "uid_prueba"
Cohesion: 0.08
Nodes (91): generar_batch_reemplazo_nft_con_marca(), generar_reglas_nft_con_marca(), NftOwnership, NftRoles, activacion_con_tabla_desconocida_no_limpia_ni_inicia_sesion(), actualizacion_f3_00_conserva_forward_policy_drop_y_propiedad(), actualizar_killswitch_con(), actualizar_killswitch_con_persistencia() (+83 more)

### Community 5 - "validar_ip"
Cohesion: 0.26
Nodes (14): aplicar_config_texto(), config_defaults_conservan_valores_esperados(), config_parsea_completo_parcial_duplicados_y_porcentajes(), config_serializa_formato_exacto_y_roundtrip_sin_perdida(), config_validadores_y_porcentaje_conservan_reglas(), config_valores_invalidos_avisan_y_conservan_valores(), percent_decode(), validar_cidr() (+6 more)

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
Cohesion: 0.11
Nodes (34): valid_iface(), comparticion_sobre_upstream_se_rechaza_antes_de_efectos(), comprobar_upstream_con(), comprobar_upstream_con_distingue_coincidencia_discrepancia_e_indeterminado(), comprobar_upstream_para_comparticion_con(), estado_proxy_prueba(), parse_ruta_upstream(), parse_ruta_upstream_interpreta_primera_linea_y_rechaza_invalidos() (+26 more)

### Community 12 - "estado_uso_yaml_con"
Cohesion: 0.18
Nodes (15): cfg_tun2socks_sh(), error_desaparicion(), escanear_procesos_con(), escaneo_instalacion_detecta_nuevo_y_legacy_con_tokens_exactos(), EscaneoProcesos, Encontrado, Indeterminado, Libre (+7 more)

### Community 14 - "tun_fd_isolated.py"
Cohesion: 0.13
Nodes (12): handle(), main(), loop(), free_port(), main(), require_disposable_namespaces(), free_port(), main() (+4 more)

### Community 15 - "socks5.rs"
Cohesion: 0.17
Nodes (17): Config, percent_encode(), serializar_config(), cfg_proxy(), construir_proxy_socks5(), construir_proxy_socks5_conserva_formato_y_codificacion(), leer_exacto(), leer_metodos() (+9 more)

### Community 16 - "state.rs"
Cohesion: 0.19
Nodes (14): DEFAULT_ETHERNET_ADDRESS, DEFAULT_ETHERNET_CONN, DEFAULT_ETHERNET_DHCP_RANGE, DEFAULT_ETHERNET_NETWORK, DEFAULT_HOTSPOT_CONN, DEFAULT_HOTSPOT_NETWORK, DEFAULT_HOTSPOT_SSID, DEFAULT_KILLSWITCH_TABLE (+6 more)

### Community 17 - "construir_curl_proxy_config"
Cohesion: 0.09
Nodes (26): args_curl_directos(), comando_curl(), command_exists(), configurar_dns_tunel(), construir_curl_proxy_config(), crear_tun2socks_yaml(), crear_tun2socks_yaml_valida_proxy_e_interfaces(), curl_autenticacion_incorrecta_falla_sin_imprimir_secretos() (+18 more)

### Community 18 - "dns.rs"
Cohesion: 0.16
Nodes (15): DNS_DEFAULT_ROUTE, DNS_DOMINIO_ENRUTAMIENTO, DNS_SERVIDORES, DnsEstadoResolved, DnsTransport, DotTcp853, Tcp53Fallback, Udp53 (+7 more)

### Community 19 - "interfaces.rs"
Cohesion: 0.20
Nodes (16): atributos_clasifican_ethernet_wifi_y_excluyen_no_elegibles(), AtributosInterfaz, attrs(), candidato(), CandidatoInterfaz, prioridad_conserva_operstate_y_carrier(), seleccion_filtra_por_tipo_prioriza_y_conserva_empates(), seleccionar_interfaz() (+8 more)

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
Cohesion: 0.10
Nodes (37): check_perfil_ethernet(), check_perfil_hotspot(), connection_activa(), connection_en_interfaz(), doctor_iface_estado(), doctor_kernel(), doctor_os_nombre(), doctor_paquete() (+29 more)

### Community 27 - ".drop"
Cohesion: 0.20
Nodes (19): cmdline_real_no_expone_credenciales_ni_ruta_sensible(), crear_archivo_privado_exclusivo_en(), curl_config_stdin_autentica_y_no_expone_marcadores_en_argv(), escribir_curl_config_stdin(), estado_uso_yaml_en(), identidad_dudosa_no_mata_y_conserva_yaml(), limpiar_yaml_en_con(), limpiar_yaml_si_libre() (+11 more)

### Community 28 - ".join"
Cohesion: 0.34
Nodes (18): abortar_activacion_con_preflight_fallido_conserva_proceso_y_archivos(), abrir_directorio_privado(), abrir_log_lectura_en(), abrir_log_nueva_sesion_en(), archivo_privado_exclusivo_no_sobrescribe(), dir_temporal_u1a2(), directorio_privado_rechaza_archivo_regular(), directorio_privado_rechaza_symlink() (+10 more)

### Community 29 - "pidfile_sin_start_ticks_no_permite_senales_ni_desactivacion"
Cohesion: 0.23
Nodes (13): detener_proceso_tun2socks_en(), leer_pidfile_en(), pidfile_legacy_con_start_ticks_permite_detener_proceso_verificado(), pidfile_matches_info_en(), pidfile_matches_process_en(), pidfile_sin_start_ticks_no_permite_senales_ni_desactivacion(), preparar_desactivacion_en(), parse_pidfile() (+5 more)

### Community 30 - "validar_archivo_privado_fd"
Cohesion: 0.23
Nodes (8): abrir_archivo_en_directorio(), eliminar_archivo_yaml_en(), fstat_fd(), fsync_real_fd(), leer_contenido_registro_propietario_en(), validar_archivo_privado_fd(), validar_directorio_privado_fd(), validar_nombre_runtime()

### Community 31 - "File"
Cohesion: 0.29
Nodes (9): abrir_directorio_runtime_existente(), abrir_log_lectura(), abrir_log_sesion_nueva(), acquire_lock(), asegurar_directorio_runtime(), crear_archivo_privado_exclusivo(), crear_yaml_privado_sesion(), log_runtime_existe() (+1 more)

### Community 32 - "process_identity.rs"
Cohesion: 0.31
Nodes (9): cmdline_legacy_exige_device_coincidente_y_proxy(), cmdline_reconoce_config_yaml_y_rechaza_rutas_distintas(), cmdline_usa_config(), cmdline_usa_legacy(), parse_cmdline(), parse_cmdline_separa_nul_y_descarta_vacios(), parse_start_ticks(), parse_start_ticks_extrae_campo_22_y_rechaza_incompletos() (+1 more)

### Community 33 - "EstadoUsoYaml"
Cohesion: 0.50
Nodes (4): EstadoUsoYaml, EnUso, Indeterminado, Libre

### Community 34 - "restaurar_perfil_previo_ethernet"
Cohesion: 0.67
Nodes (3): nmcli_device_connection(), restaurar_perfil_previo_ethernet(), rollback_ethernet()

## Knowledge Gaps
- **48 isolated node(s):** `proxy-manager`, `Proxy`, `ProxyUser`, `DotTcp853`, `Udp53` (+43 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 215 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `valid_iface()` connect `valid_iface` to `main.rs`, `activar_proxy`, `ProxyApp`, `validar_ip`, `validation.rs`, `state.rs`, `construir_curl_proxy_config`, `interfaces.rs`, `run_doctor`?**
  _High betweenness centrality (0.079) - this node is a cross-community bridge._
- **Are the 11 inferred relationships involving `activar_proxy()` (e.g. with `menu()` and `validar_cidr()`) actually correct?**
  _`activar_proxy()` has 11 INFERRED edges - model-reasoned connections that need verification._
- **What connects `proxy-manager`, `Proxy`, `ProxyUser` to the rest of the system?**
  _48 weakly-connected nodes found - possible missing edges._
- **Should `main.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.01650793650793651 - nodes in this community are weakly interconnected._
- **Why does `validar_ip()` connect `validar_ip` to `main.rs`, `activar_proxy`, `ProxyApp`, `uid_prueba`, `validation.rs`, `MockLimpieza`, `valid_iface`, `state.rs`, `construir_curl_proxy_config`?**
  _High betweenness centrality (0.041) - this node is a cross-community bridge._
- **Are the 23 inferred relationships involving `leer_registro_propietario_en()` (e.g. with `actualizacion_f3_00_conserva_forward_policy_drop_y_propiedad()` and `desactivacion_explicita_retira_solo_con_propiedad_verificada()`) actually correct?**
  _`leer_registro_propietario_en()` has 23 INFERRED edges - model-reasoned connections that need verification._
- **Should `ProxyApp` be split into smaller, more focused modules?**
  _Cohesion score 0.0710868079289132 - nodes in this community are weakly interconnected._