# Graph Report - proxy-manager-rust  (2026-12-29)

## Corpus Check
- 28 files · ~71,481 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 3 file(s) not represented in the graph (top: (none) 3)

## Summary
- 908 nodes · 2677 edges · 39 communities (24 shown, 15 thin omitted)
- Extraction: 87% EXTRACTED · 13% INFERRED · 0% AMBIGUOUS · INFERRED: 355 edges (avg confidence: 0.85)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `1e801ed9`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- main.rs
- activar_proxy
- ProxyApp
- elevate_and_run_gui
- uid_prueba
- validar_ip
- validation.rs
- RuntimeSettings
- dump_context.sh
- runtime_settings_conserva_defaults_setters_resets_y_puerto
- valid_iface
- build.sh
- .join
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
- crear_tun2socks_yaml
- parsear_solicitud_curl_proxy
- .reset_ethernet_network
- .reset_tun
- .reset_tun_address
- .set_ethernet_conn
- .set_ethernet_network
- cmdline_usa_instalacion
- args_curl_directos
- ConfigRuntime
- ejecutar_si_preflight_ok
- leer_exacto
- terminar_hijo_confirmado

## God Nodes (most connected - your core abstractions)
1. `RuntimeSettings` - 47 edges
2. `activar_proxy()` - 38 edges
3. `uid_prueba()` - 38 edges
4. `ProxyApp` - 37 edges
5. `run_doctor()` - 34 edges
6. `Config` - 31 edges
7. `activar_ethernet()` - 29 edges
8. `run_internal_action()` - 29 edges
9. `valid_iface()` - 28 edges
10. `registro_propietario_prueba()` - 27 edges

## Surprising Connections (you probably didn't know these)
- `launch_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `ProxyApp` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `run_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/core/config.rs
- `construir_spec_killswitch()` --calls--> `validar_ip()`  [INFERRED]
  src/core/firewall/rules.rs → src/core/config.rs
- `ruta_upstream_para_ip_con()` --calls--> `validar_ip()`  [INFERRED]
  src/core/proxy.rs → src/core/config.rs

## Import Cycles
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 2-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/ownership.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`
- 3-file cycle: `src/core/firewall.rs -> src/core/firewall/validation.rs -> src/core/firewall/rules.rs -> src/core/firewall.rs`

## Communities (39 total, 15 thin omitted)

### Community 0 - "main.rs"
Cohesion: 0.02
Nodes (33): CONFIG_FILE, DEFAULT_HOTSPOT_GATEWAY_CIDR, doctor_os_nombre(), doctor_paquete(), ETHERNET_IFACE, ETHERNET_STATE, HOTSPOT_IFACE, HOTSPOT_STATE (+25 more)

### Community 1 - "activar_proxy"
Cohesion: 0.09
Nodes (82): menu(), pausa(), abortar_activacion_sin_pidfile(), activar_ethernet(), activar_hotspot(), activar_proxy(), actualizar_proxy(), borrar_ip() (+74 more)

### Community 2 - "ProxyApp"
Cohesion: 0.07
Nodes (38): AMBER_FG, apply_theme(), big_state(), BLUE_FG, card(), chip(), GREEN_BG, GREEN_FG (+30 more)

### Community 4 - "uid_prueba"
Cohesion: 0.08
Nodes (71): NftOwnership, serializar_registro_propietario(), parse_list_tables(), activacion_con_tabla_desconocida_no_limpia_ni_inicia_sesion(), actualizar_registro_propietario_en(), consultar_existencia_tabla_con(), crear_dir_propiedad(), crear_registro_propietario_en() (+63 more)

### Community 5 - "validar_ip"
Cohesion: 0.26
Nodes (14): aplicar_config_texto(), config_defaults_conservan_valores_esperados(), config_parsea_completo_parcial_duplicados_y_porcentajes(), config_serializa_formato_exacto_y_roundtrip_sin_perdida(), config_validadores_y_porcentaje_conservan_reglas(), config_valores_invalidos_avisan_y_conservan_valores(), percent_decode(), validar_cidr() (+6 more)

### Community 6 - "validation.rs"
Cohesion: 0.07
Nodes (65): generar_reglas_nft_con_marca(), cadena_propietario_valida(), es_hex_minusculas(), EstadoInstalacionNft, Owned, Preparing, NFT_OWNER_CHAIN_PREFIX, NFT_OWNER_SCHEMA (+57 more)

### Community 7 - "RuntimeSettings"
Cohesion: 0.06
Nodes (17): ethernet_address(), ethernet_conn(), ethernet_dhcp_range(), ethernet_iface_override(), ethernet_network(), hotspot_conn(), hotspot_iface_override(), hotspot_network() (+9 more)

### Community 8 - "dump_context.sh"
Cohesion: 0.46
Nodes (7): human_size(), is_binary_ext(), is_binary_file(), is_excluded_dir(), is_sensitive_file(), is_text_ext(), dump_context.sh script

### Community 9 - "runtime_settings_conserva_defaults_setters_resets_y_puerto"
Cohesion: 0.06
Nodes (18): reset_ethernet_address(), reset_ethernet_conn(), reset_ethernet_dhcp_range(), reset_hotspot_conn(), reset_hotspot_network(), reset_hotspot_ssid(), reset_killswitch_table(), reset_metric() (+10 more)

### Community 10 - "valid_iface"
Cohesion: 0.13
Nodes (28): valid_iface(), comparticion_sobre_upstream_se_rechaza_antes_de_efectos(), comprobar_upstream_con(), comprobar_upstream_con_distingue_coincidencia_discrepancia_e_indeterminado(), comprobar_upstream_para_comparticion_con(), estado_proxy_prueba(), parse_ruta_upstream(), parse_ruta_upstream_interpreta_primera_linea_y_rechaza_invalidos() (+20 more)

### Community 12 - ".join"
Cohesion: 0.05
Nodes (89): abortar_activacion_con_preflight_fallido_conserva_proceso_y_archivos(), abrir_archivo_en_directorio(), abrir_directorio_privado(), abrir_directorio_runtime_existente(), abrir_log_lectura(), abrir_log_lectura_en(), abrir_log_nueva_sesion_en(), abrir_log_sesion_nueva() (+81 more)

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
Cohesion: 0.19
Nodes (15): comando_curl(), construir_curl_proxy_config(), curl_autenticacion_incorrecta_falla_sin_imprimir_secretos(), curl_config_stdin_autentica_y_no_expone_marcadores_en_argv(), curl_config_stdin_soporta_caracteres_especiales_y_no_imprime_secretos(), curl_ignora_curlrc_con_q(), ejecutar_curl_capturando(), ejecutar_curl_config_stdin() (+7 more)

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

### Community 26 - "crear_tun2socks_yaml"
Cohesion: 0.50
Nodes (4): crear_tun2socks_yaml(), crear_tun2socks_yaml_valida_proxy_e_interfaces(), tun2socks_recibe_solo_ruta_yaml_sin_credenciales_en_argv(), yaml_tun2socks_serializa_cinco_claves_con_warn_y_timeout()

### Community 27 - "parsear_solicitud_curl_proxy"
Cohesion: 0.50
Nodes (4): leer_solicitud_curl_proxy_stdin(), parsear_solicitud_curl_proxy(), serializar_solicitud_curl_proxy(), solicitud_interna_curl_proxy_conserva_campos()

## Knowledge Gaps
- **37 isolated node(s):** `proxy-manager`, `Proxy`, `ProxyUser`, `DotTcp853`, `Udp53` (+32 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 201 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **15 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `valid_iface()` connect `valid_iface` to `main.rs`, `activar_proxy`, `ProxyApp`, `validar_ip`, `validation.rs`, `state.rs`, `interfaces.rs`, `crear_tun2socks_yaml`?**
  _High betweenness centrality (0.074) - this node is a cross-community bridge._
- **Are the 10 inferred relationships involving `activar_proxy()` (e.g. with `menu()` and `validar_cidr()`) actually correct?**
  _`activar_proxy()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **What connects `proxy-manager`, `Proxy`, `ProxyUser` to the rest of the system?**
  _37 weakly-connected nodes found - possible missing edges._
- **Should `main.rs` be split into smaller, more focused modules?**
  _Cohesion score 0.015873015873015872 - nodes in this community are weakly interconnected._
- **Why does `validar_ip()` connect `validar_ip` to `main.rs`, `activar_proxy`, `ProxyApp`, `validation.rs`, `valid_iface`, `state.rs`, `construir_curl_proxy_config`, `crear_tun2socks_yaml`, `parsear_solicitud_curl_proxy`?**
  _High betweenness centrality (0.042) - this node is a cross-community bridge._
- **Are the 3 inferred relationships involving `run_doctor()` (e.g. with `valid_iface()` and `token_after()`) actually correct?**
  _`run_doctor()` has 3 INFERRED edges - model-reasoned connections that need verification._
- **Should `activar_proxy` be split into smaller, more focused modules?**
  _Cohesion score 0.08515406162464986 - nodes in this community are weakly interconnected._