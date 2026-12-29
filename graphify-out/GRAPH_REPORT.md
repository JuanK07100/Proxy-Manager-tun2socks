# Graph Report - proxy-manager-rust  (2026-12-29)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 311 nodes · 975 edges · 14 communities (11 shown, 3 thin omitted)
- Extraction: 89% EXTRACTED · 11% INFERRED · 0% AMBIGUOUS · INFERRED: 112 edges (avg confidence: 0.84)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `fdea19f2`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Community 0
- Community 1
- Community 2
- Community 3
- Community 4
- Community 5
- Community 6
- Community 7
- Community 8
- Community 9
- Community 10
- Community 11
- Community 12
- Community 13

## God Nodes (most connected - your core abstractions)
1. `run_doctor()` - 42 edges
2. `ProxyApp` - 36 edges
3. `activar_proxy()` - 30 edges
4. `activar_ethernet()` - 30 edges
5. `Config` - 27 edges
6. `run_internal_action()` - 27 edges
7. `activar_hotspot()` - 23 edges
8. `tun()` - 22 edges
9. `menu()` - 21 edges
10. `desactivar_proxy()` - 17 edges

## Surprising Connections (you probably didn't know these)
- `ProxyApp` --references--> `Config`  [INFERRED]
  src/gui.rs → src/main.rs
- `launch_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/main.rs
- `run_gui()` --references--> `Config`  [INFERRED]
  src/gui.rs → src/main.rs
- `main()` --calls--> `run_gui()`  [EXTRACTED]
  src/main.rs → src/gui.rs

## Import Cycles
- None detected.

## Communities (14 total, 3 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.04
Nodes (30): CONFIG_FILE, DEFAULT_ETHERNET_ADDRESS, DEFAULT_ETHERNET_CONN, DEFAULT_ETHERNET_DHCP_RANGE, DEFAULT_ETHERNET_NETWORK, DEFAULT_HOTSPOT_CONN, DEFAULT_HOTSPOT_GATEWAY_CIDR, DEFAULT_HOTSPOT_NETWORK (+22 more)

### Community 1 - "Community 1"
Cohesion: 0.11
Nodes (53): activar_hotspot(), activar_proxy(), check_perfil_hotspot(), command_exists(), configurar_dns_tunel(), desactivar_hotspot(), desactivar_proxy(), detener_proceso_tun2socks() (+45 more)

### Community 2 - "Community 2"
Cohesion: 0.15
Nodes (14): apply_theme(), big_state(), card(), chip(), health_row(), kv(), leases_view(), ProxyApp (+6 more)

### Community 3 - "Community 3"
Cohesion: 0.12
Nodes (36): launch_gui(), run_gui(), actualizar_proxy(), borrar_ip(), buscar_tun2socks(), cambiar_ip(), cargar_ip(), Config (+28 more)

### Community 4 - "Community 4"
Cohesion: 0.08
Nodes (22): AMBER_FG, BLUE_FG, GREEN_BG, GREEN_FG, JobKind, Action, Tool, JobResult (+14 more)

### Community 5 - "Community 5"
Cohesion: 0.07
Nodes (26): reset_ethernet_address(), reset_ethernet_conn(), reset_ethernet_dhcp_range(), reset_ethernet_iface(), reset_ethernet_network(), reset_hotspot_conn(), reset_hotspot_iface(), reset_hotspot_network() (+18 more)

### Community 6 - "Community 6"
Cohesion: 0.19
Nodes (24): activar_ethernet(), check_perfil_ethernet(), connection_activa(), connection_en_interfaz(), desactivar_ethernet(), estado_ethernet(), ethernet_activo(), ethernet_address() (+16 more)

### Community 7 - "Community 7"
Cohesion: 0.14
Nodes (13): ETH_IFACE_RT, ETHERNET_ADDRESS_RT, ETHERNET_CONN_RT, ETHERNET_DHCP_RANGE_RT, ETHERNET_NETWORK_RT, HOT_IFACE_RT, HOTSPOT_CONN_RT, HOTSPOT_NETWORK_RT (+5 more)

### Community 8 - "Community 8"
Cohesion: 0.52
Nodes (6): human_size(), is_binary_ext(), is_binary_file(), is_excluded_dir(), is_text_ext(), dump_context.sh script

### Community 9 - "Community 9"
Cohesion: 0.67
Nodes (3): output_con_timeout(), salida_limpia(), version_tun2socks()

### Community 10 - "Community 10"
Cohesion: 0.67
Nodes (3): killswitch_input_guard_ok(), nft_regla_presente(), nft_tokens_sin_contadores()

## Knowledge Gaps
- **11 isolated node(s):** `proxy-manager`, `Action`, `Tool`, `About`, `Dashboard` (+6 more)
  These have ≤1 connection - possible missing edges. (Counts symbols only; 78 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `ProxyApp` connect `Community 2` to `Community 3`, `Community 4`?**
  _High betweenness centrality (0.133) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `run_doctor()` (e.g. with `ethernet_address()` and `ethernet_dhcp_range()`) actually correct?**
  _`run_doctor()` has 5 INFERRED edges - model-reasoned connections that need verification._
- **What connects `proxy-manager`, `Action`, `Tool` to the rest of the system?**
  _11 weakly-connected nodes found - possible missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.03508771929824561 - nodes in this community are weakly interconnected._
- **Why does `Config` connect `Community 3` to `Community 0`, `Community 1`, `Community 2`, `Community 5`, `Community 6`?**
  _High betweenness centrality (0.123) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `Config` (e.g. with `launch_gui()` and `ProxyApp`) actually correct?**
  _`Config` has 5 INFERRED edges - model-reasoned connections that need verification._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.1069182389937107 - nodes in this community are weakly interconnected._