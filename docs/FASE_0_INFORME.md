# Informe de Fase 0 — Baseline, auditoría estructural y prototipos

Fecha: 2026-12-29.

Alcance: únicamente Fase 0. No se corrigieron vulnerabilidades, no se
modularizó código, no se creó helper ni configuración PolicyKit, no se
modificaron rutas/DNS/nftables/perfiles reales del host y no se inició Fase 1.

## 1. Estado y estructura

- Rama `main`, HEAD `8920f575ae9f661ab138985abaa249b6915c2579`.
- `src/main.rs` sigue concentrando configuración, CLI, red, nftables, DNS,
  perfiles, diagnóstico y acciones internas.
- `src/gui.rs` contiene la GUI eframe/egui y ejecuta acciones internas mediante
  subprocesos `--internal-action`.
- No existe `src/lib.rs`, helper privilegiado ni manifiesto.
- Cambios locales del usuario en `.opencode/skills/*` (espacios en blanco)
  preservados.
- El grafo de Graphify revisado corresponde a `src/` sin cambios respecto al
  commit actual; se usó para localizar funciones y relaciones de llamada, no
  como sustituto de la revisión del código.

## 2. Baseline

El detalle de comandos, códigos y salidas está en `docs/BASELINE.md`.

Resumen:

- `cargo check` OK; `cargo build --release` OK.
- `cargo test` OK con 0 pruebas existentes.
- `cargo fmt --check` y `cargo clippy ... -D warnings` no pudieron ejecutarse
  porque los componentes `rustfmt` y `clippy` no están instalados. Quedan como
  limitación del entorno.
- `--version` y `--doctor` devolvieron 0. `--doctor` es de solo lectura y
  reportó 0 errores críticos y 5 avisos dependientes del host/permisos.

## 3. Hallazgos de credenciales y procesos (análisis estático y prueba aislada)

Todos los marcadores usados en pruebas fueron ficticios
(`SOCKS_USER_MARKER` / `SOCKS_PASSWORD_MARKER`). No se usaron ni mostraron
credenciales reales.

### 3.1. tun2socks recibe la URI SOCKS5 en argv

- `actualizar_proxy()` (`src/main.rs`) construye `cfg.socks` con usuario y
  contraseña percent-encoded.
- `activar_proxy()` pasa `--proxy &cfg.socks` y `--loglevel info` al proceso
  `tun2socks`.
- En una prueba aislada con marcadores ficticios, el nivel `info` escribió en
  el log de `tun2socks` una línea con la URI completa, incluyendo
  `SOCKS_USER_MARKER` y `SOCKS_PASSWORD_MARKER`. Con `--loglevel warn` no se
  observó salida de log en esa prueba.
- Conclusión: percent-encoding no evita exposición en argv ni en logs. El
  cambio a configuración tipada y nivel de log restringido pertenece a Fase 1.

### 3.2. Curl con credenciales en argv

- El instalador (`instalar_tun2socks`, método 2 vía SOCKS5) pasa
  `--proxy-user usuario:contraseña` como argumento de `curl` y no usa `-q`.
- La acción de GUI «IP pública vía proxy» también construye `--proxy-user` con
  la contraseña y lo pasa a `curl`; la llamada directa a `curl` tampoco usa
  `-q`.
- Prueba local aislada: `curl -q --config -` aceptó configuración enviada por
  stdin (`proxy = ...`) contra un servidor local y devolvió 200; con `-q`
  ignoró un `.curlrc` de prueba que apuntaba a un proxy inválido. No se probó
  todavía el escape exhaustivo de credenciales con caracteres especiales; esa
  validación queda pendiente para Fase 1.

### 3.3. Contraseña WPA del hotspot

- La GUI pasa la contraseña por `--internal-action repair-hotspot <pwd>`.
- `repair_hotspot_profile()` pasa `wifi-sec.psk <pwd>` en argv a `nmcli` al
  crear el perfil.
- La rama de reparación de perfil existente no usa la contraseña, pero el
  camino de creación sí la expone en argv y en la comunicación interna.
- `nmcli --help`/`man nmcli` mencionan `--ask` y la introducción de secretos sin
  línea de comandos; no se verificó todavía de extremo a extremo una alternativa
  sin argv. Queda pendiente para Fase 1/estudios posteriores.

### 3.4. Archivos de log, estado y temporales

- `LOG` es `/tmp/proxy-toggle.log`. `activar_proxy()` lo abre con
  `OpenOptions::new().create(true).append(true)` sin `O_NOFOLLOW` ni validación
  con `fstat` de tipo/propietario/permisos.
- La GUI vacía el log con `fs::write(LOG, "")`, que trunca siguiendo enlaces
  simbólicos.
- `write_private()` abre con `truncate(true)`, fija permisos `0600`, pero no
  rechaza enlaces simbólicos ni valida propietario/tipo antes de escribir; se
  usa para configuración (`/etc/proxy-manager.conf`), archivos de estado en
  `/run`, IP guardada y diagnóstico en `/tmp`.
- El batch nftables temporal sí usa `create_new(true)` con modo `0600` en
  `/run`; los temporales del instalador usan directorio en `/tmp` con permisos
  `0700` y archivo `create_new`.
- Conclusión: el endurecimiento de log, configuración y temporales pertenece a
  Fase 1.

> Nota posterior (Fase 1A): U1A-2 trasladó el log de `tun2socks` a
> `/run/proxy-manager/proxy-toggle.log` y añadió apertura, lectura y truncado
> validados. Las referencias a `/tmp/proxy-toggle.log` de este informe
> describen el estado auditado en Fase 0.

> Nota posterior (Fase 1A): U1A-3 sustituyó el argumento `--proxy` de
> `tun2socks` por `--config` con un YAML tipado de lista blanca cerrada
> (`device`, `proxy`, `interface`, `loglevel: warn`, `udp-timeout: 60s`; sin
> `tun-pre-up` ni `tun-post-up`). El YAML se crea de forma exclusiva con
> propietario root y permisos `0600` en `/run/proxy-manager/` (`0700`), contiene
> credenciales SOCKS5 recuperables mientras el proceso está activo (no es
> cifrado) y se elimina únicamente tras confirmar la terminación y que ningún
> proceso lo usa. La prueba con el binario instalado alcanzó el paso de creación
> de TUN, pero no completó un túnel funcional por falta de permisos
> (`operation not permitted`). Las referencias a `--proxy` de este informe
> describen el estado auditado en Fase 0.

## 4. Hallazgos de nftables e `input_guard` (análisis estático)

- `instalar_killswitch()` comprueba si existe la tabla configurada y, si existe,
  añade `delete table inet <nombre>` antes de instalar la plantilla. No valida
  propiedad ni estructura de una tabla preexistente.
- `quitar_killswitch()` elimina la tabla por nombre sin verificación de
  propiedad.
- La plantilla aplica reglas de `input_guard` para hotspot y Ethernet usando
  `@HOTSPOT_DEV@` y `@ETHERNET_DEV@` sin excluir la interfaz upstream.
- `killswitch_activo()` busca presencia de fragmentos y reglas con
  `killswitch_input_guard_ok()` para hotspot y Ethernet; no comprueba el orden
  relativo global de todas las reglas ni excluye que la interfaz upstream sea
  tratada como interfaz de clientes.
- Conclusión: tabla ajena, orden de reglas y rol upstream siguen siendo
  riesgos de Fase 1. No se instalaron ni modificaron reglas nftables reales en
  esta fase.

## 5. NetworkManager (análisis estático)

- `check_perfil_ethernet()` valida `connection.autoconnect=no` entre otros
  campos.
- `check_perfil_hotspot()` no valida `connection.autoconnect=no`.
- `repair_hotspot_profile()` modifica un perfil existente por nombre e incluye
  `connection.autoconnect no` en la reparación, pero no verifica UUID ni
  propiedad antes de modificar.
- Las funciones de reparación de perfiles existentes usan el nombre como
  identidad, sin registro de UUID ni comprobación de cambios del usuario.
- Conclusión: Fase 1 debe validar `connection.autoconnect=no` en todos los
  perfiles gestionados y no modificar perfiles ajenos; el manifiesto/registro
  de propiedad se abordará en fases posteriores.

## 6. Sonda UDP ASSOCIATE (análisis y prueba aislada)

`probar_proxy_udp()` (`src/main.rs`) realiza negociación SOCKS5 y
`UDP ASSOCIATE`, valida estructura de la respuesta (`RSV`, `ATYP`, longitud),
pero descarta los valores de `BND.ADDR`/`BND.PORT`.

Se ejecutó `./target/release/proxy-manager --internal-action probe-udp
127.0.0.1 <puerto>` contra servidores falsos locales con estos resultados:

| Respuesta simulada | Código | Salida observada |
|---|---:|---|
| `diff_addr` (`BND.ADDR=127.0.0.2`, puerto 5555) | 0 | `UDP ASSOCIATE soportado` |
| `same_addr_diff_port` (puerto 5555) | 0 | `UDP ASSOCIATE soportado` |
| `domain` (`relay.local:5555`) | 0 | `UDP ASSOCIATE soportado` |
| `ipv6` (`::1:5555`) | 0 | `UDP ASSOCIATE soportado` |
| `refused` (`REP=0x07`) | 1 | `UDP ASSOCIATE NO soportado` |
| `badrep` (`REP=0x02`) | 1 | error `UDP ASSOCIATE rechazado: REP=0x02` |

Conclusión: la sonda actual no puede rechazar una dirección/puerto de retorno
distinta de la esperada. Cualquier estrategia de túnel UDP debe validar el
endpoint de relay y el UID/aislamiento antes de usarse; queda pendiente para
fases posteriores.

## 7. Prototipos TUN aislados

Se ejecutaron prototipos dentro de `unshare -Urn`, sin tocar la red real del
host. Los scripts reproducibles están en `docs/prototypes/` (ver su README).
Se usó `tun2socks` v2.7.0 real con `setpriv --bounding-set=-all --inh-caps=-all
--ambient-caps=-all --no-new-privs` (sin capacidades efectivas) y un servidor
SOCKS5 local simulado.

Resultados reales:

| Prototipo | Resultado |
|---|---|
| Alternativa A: TUN creado con ioctl, descriptor heredado, `--device fd://N` | Proceso vivo con `CapEff=0`; tráfico a `1.1.1.1` generó `SOCKS5 CONNECT` en el mock; al cerrar la copia del helper y terminar `tun2socks`, el dispositivo desapareció |
| Alternativa B: TUN persistente con propietario no privilegiado, `--device tunB` | Proceso vivo con `CapPrm`/`CapEff=0`; tráfico alcanzó el mock; el dispositivo persistió tras terminar `tun2socks`; fue necesario `ip tuntap del` explícito y entonces desapareció |
| `SO_BINDTODEVICE` sin capacidades dentro del namespace | `setsockopt` funcionó sobre interfaz dummy válida; interfaz inexistente devolvió `ENODEV` (errno 19) |
| Ruteo sintético con veth + netns hija + TUN y `--interface` | Tráfico del túnel llegó al mock en dos topologías sintéticas (con y sin ruta `/32` al proxy en el namespace de prueba) |

Limitaciones de los prototipos:

- Los scripts probaron conectividad del proxy y del túnel en namespaces
  desechables, no ausencia total de fugas en una red real ni con NetworkManager,
  nftables y DNS del host.
- En el ensayo de ruteo sin ruta `/32` el mock también recibió la conexión; no
  debe interpretarse como prueba de que la ruta `/32` sea innecesaria, sino como
  evidencia de que `--interface` y las rutas del namespace requieren validación
  adicional en una topología más fiel/VM.
- No se probó persistencia tras cerrar la GUI, reinicio de `tun2socks`,
  recuperación ante caída ni convivencia con un daemon/supervisor (no existe en
  esta fase).
- `ip link add type tun` no funcionó dentro del namespace probado
  (`rtnetlink not supported`); `ip tuntap add` y ioctl `/dev/net/tun` sí.

### Comparación y recomendación provisional

- **Alternativa A (`fd://N`):** reduce el estado persistente y el riesgo de
  dejar un TUN huérfano; exige gestionar correctamente herencia de descriptor,
  `FD_CLOEXEC`/`dup2`, cierre ordenado y paso a un proceso sin privilegios.
- **Alternativa B (TUN persistente con propietario):** simplifica el acceso de
  `tun2socks`, pero mantiene un recurso visible y persistente que requiere
  propietario, detección de colisiones, borrado explícito y recuperación si el
  proceso muere.

Recomendación para Fase 5: seguir evaluando A como candidata principal por su
menor estado persistente, manteniendo B como alternativa de respaldo. La
decisión definitiva debe tomarse después de pruebas en VM/host aislado que
cubran transferencia de FD, cierre de GUI, fallo de `tun2socks`, permisos y
recuperación. No asumir todavía `fd://N` como única implementación.

## 8. Transmisión de credenciales sin argv (evaluación de Fase 0)

- **tun2socks v2.7.0:** `--help` expone `--config string` para archivo YAML; no
  se observó opción de configuración por stdin. La vía a diseñar en Fase 1/5 es
  un archivo YAML tipado con permisos y ciclo de vida controlados, sin campos
  `tun-pre-up`/`tun-post-up`, o una alternativa equivalente previamente probada.
  No se implementó ni se validó todavía el archivo YAML completo.
- **curl:** `curl -q --config -` funciona en una prueba local con configuración
  por stdin e ignora `.curlrc`; falta validar escape de caracteres especiales y
  construir la configuración desde Rust sin interpolar secretos de forma
  insegura.
- **nmcli:** pendiente de verificar un flujo sin contraseña en argv (`--ask` u
  otra vía compatible con NetworkManager); no se asumió que exista una opción
  concreta sin prueba real.

## 9. Evaluación de skills

- `proxy-manager-security-audit` y `proxy-manager-network-testing` existentes
  cubren auditoría de credenciales/privilegios y pruebas aisladas de red; se
  mantienen.
- Un skill específico de `nftables-and-routing-debug` se solaparía con los
  existentes; no se recomienda duplicarlo.
- `rust-modular-refactoring` sería útil para Fase 2 (modularización), pero no
  se creó ni modificó en esta fase.
- `eframe-wayland-root-ui` queda pospuesto hasta que se aborde concurrencia y
  threading de la GUI.

## 10. Riesgos y pendientes para Fase 1

No se corrigió ninguno en esta fase; se documentan como hallazgos pendientes:

1. Credenciales SOCKS5 en argv de `tun2socks` y URI expuesta en log `info`.
2. Credenciales SOCKS5 en argv de `curl` y ausencia de `-q`.
3. Contraseña WPA en argv de `--internal-action` y de `nmcli`.
4. Log `/tmp/proxy-toggle.log` sin `O_NOFOLLOW`/validación; truncado por GUI
   siguiendo enlaces simbólicos; `write_private` sin apertura segura/atómica.
5. Borrado de tablas nftables por nombre sin comprobación de propiedad.
6. `input_guard` sin exclusión del upstream y validación de reglas sin orden
   relativo.
7. `check_perfil_hotspot` no exige `connection.autoconnect=no`; perfiles
   modificados por nombre sin UUID/propiedad.
8. `probe-udp` no rechaza un `BND.ADDR`/`BND.PORT` distinto; estrategia UDP/UID
   pendiente de validación antes de asumir soporte.
9. `dump_context.sh` puede volcar configuraciones locales si el usuario copia
   secretos al árbol; se reforzaron exclusiones por defecto en esta fase, pero
   se debe revisar siempre el archivo antes de compartirlo.

## 11. Decisión de conservar prototipos

Sí se conservan versiones saneadas y reproducibles en `docs/prototypes/`:
`mock_socks5.py`, `tun_fd_isolated.py`, `tun_persistent_isolated.py` y
`udp_probe_replies.py`, más un README de uso aislado. No se copiaron los
scripts exploratorios temporales con rutas locales ni logs de ejecución.

## 12. Estado de la puerta de Fase 0

**PARCIALMENTE COMPLETADA.**

Se completaron baseline documentado, auditoría estructural, inventario de
credenciales/riesgos y prototipos aislados reproducibles con documentación
actualizada. Quedan como limitaciones explícitas: `cargo fmt --check` y `cargo
clippy` no ejecutables por componentes ausentes, ausencia de pruebas unitarias,
y pruebas de fuga/ruteo en red real o VM no realizadas. No se inició ninguna
tarea de Fase 1.
