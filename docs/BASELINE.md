# Baseline de Fase 0

Fecha de registro: 2026-12-29.

Este documento recoge únicamente resultados reales observados durante la
revisión de Fase 0. Los fallos de entorno se registran como limitaciones, no
como fallos del código.

## Estado del repositorio

- Rama: `main`.
- HEAD: `8920f575ae9f661ab138985abaa249b6915c2579` (`se añadio skills, Graphify y se añadio agents`).
- El grafo de Graphify fue construido desde `fdea19f2`; la comparación
  `git diff --stat fdea19f HEAD` mostró cambios únicamente en documentación,
  skills, `.gitignore` y artefactos de Graphify, sin cambios en `src/`.
- Cambios locales preexistentes del usuario: eliminación de una línea en
  blanco inicial en los dos `SKILL.md` de `.opencode/skills/`. Se conservaron
  sin modificaciones durante esta fase.
- Artefactos ignorados presentes: `target/` y el binario `proxy-manager`.
  `graphify-out/graph.json` y `graphify-out/GRAPH_REPORT.md` están
  versionados; las cachés y determinados archivos ocultos de Graphify (por
  ejemplo `graphify-out/cache/` y `graphify-out/.*`) están ignorados.

## Entorno observado

| Componente | Valor observado |
|---|---|
| Sistema | CachyOS, x86_64 |
| Kernel | `7.4.0-6-cachyos` |
| Rust / Cargo | `1.101.0` |
| `tun2socks` | `v2.7.0`, `linux/amd64`, `go1.26.3`, `8dda19e` |
| `nft` | `nftables v1.1.7 (Commodore Bullmoose #8)` |
| `nmcli` | `1.58.1-3` |
| `curl` | `8.24.0` |
| Python | `3.14.10` |
| Graphify | `0.9.137` en `~/.local/bin/graphify` |

No se instalaron componentes ni dependencias durante la fase.

## Comandos ejecutados y resultados

### Calidad y compilación

| Comando | Código | Resultado real |
|---|---:|---|
| `cargo fmt --check` | 1 | `error: 'cargo-fmt' is not installed for the toolchain 'stable-x86_64-unknown-linux-gnu'` |
| `cargo check` | 0 | `Finished dev profile` sin errores |
| `cargo test` | 0 | `running 0 tests`; `0 passed; 0 failed; 0 ignored` |
| `cargo clippy --all-targets --all-features -- -D warnings` | 1 | `error: 'cargo-clippy' is not installed for the toolchain 'stable-x86_64-unknown-linux-gnu'` |
| `cargo build --release` | 0 | Compilación release correcta |

`rustfmt` y `clippy` no están instalados en el toolchain; no se instalaron.
El proyecto no tiene pruebas unitarias todavía (`0 tests`).

### Diagnóstico de solo lectura de la aplicación

| Comando | Código | Resumen |
|---|---:|---|
| `./target/release/proxy-manager --version` | 0 | `proxy-manager 2.0.0` y `tun2socks-2.7.0` |
| `./target/release/proxy-manager --doctor` | 0 | 18 elementos correctos, 5 avisos, 0 errores críticos |

Antes de ejecutar `--doctor` se revisó `run_doctor()` en `src/main.rs` para
comprobar que su flujo es de lectura/metadata y no modifica rutas, DNS,
nftables, perfiles NetworkManager ni procesos del proxy.

Avisos observados en el host, sin modificar nada:

- `konsole` ausente (herramienta opcional).
- `/etc/proxy-manager.conf` existe con permisos `0600`, pero no es legible sin
  privilegios.
- `/run/proxy-toggle.state` existe pero no se pudo leer sin privilegios.
- UFW no se pudo consultar sin privilegios.
- El perfil `Proxy-Hotspot` no existe.

El diagnóstico también observó estado preexistente del host (por ejemplo,
`Proxy-Ethernet` activo y `wlan0` como interfaz de entrada detectada). No se
ejecutaron operaciones que modificaran ese estado.

### Verificación de Graphify

Se consultó el grafo existente con `graphify explain` y `graphify path` sobre
`graphify-out/graph.json`:

- 311 nodos, 975 aristas, 14 comunidades.
- 89 % de aristas `EXTRACTED`, 11 % `INFERRED` (112 aristas, confianza media
  0.84), 0 % `AMBIGUOUS`.
- Nodos más conectados: `run_doctor()` (42), `ProxyApp` (36),
  `activar_proxy()` (30), `activar_ethernet()` (30), `Config` (27),
  `run_internal_action()` (27).
- Se siguieron rutas de llamada de un salto (`main()` a `run_gui()`, `menu()`,
  `run_doctor()`, `run_internal_action()`; `activar_proxy()` a
  `instalar_killswitch()` y `configurar_dns_tunel()`; etc.).
- Las aristas `INFERRED` se trataron como hipótesis de análisis, no como
  llamadas confirmadas.

No fue necesario regenerar el grafo porque `src/` no cambió entre `fdea19f` y
el HEAD actual.

### Pruebas aisladas y análisis estático

Los prototipos se ejecutaron exclusivamente dentro de `unshare -Urn` sobre
namespaces de usuario/red desechables. Los resultados están en
`docs/FASE_0_INFORME.md` y los scripts saneados en `docs/prototypes/`.

Se realizó además análisis estático de `src/main.rs` y `src/gui.rs` sobre
credenciales, curl, WPA, logs, archivos temporales, nftables, NetworkManager y
UDP ASSOCIATE. No se ejecutaron pruebas de red real ni pruebas en máquina
virtual.

## Clasificación de la evidencia

- **Comprobado en este entorno:** `cargo check`, `cargo test`, `cargo build
  --release`, `--version`, `--doctor`, prototipos aislados de TUN A/B,
  `SO_BINDTODEVICE` sin capacidades dentro del namespace, ruteo sintético con
  servidor SOCKS5 simulado, respuestas simuladas de `probe-udp` y prueba local
  de `curl -q --config -`.
- **Análisis estático:** recorridos de credenciales en argumentos, logs y
  archivos temporales; reglas nftables; validación de perfiles NetworkManager;
  estructura de Graphify.
- **Limitado o pendiente:** `cargo fmt --check` y `cargo clippy` (componentes
  ausentes); ausencia de pruebas unitarias; prueba completa de fugas/rutas en
  red real o VM; flujo sin contraseña en argv para `nmcli`; escape exhaustivo de
  credenciales especiales; PolicyKit y concurrencia de GUI.
