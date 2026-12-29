# Fase 1 — Auditoría del logging de tun2socks v2.7.0

Fecha: 2026-12-29

Commit de referencia al iniciar la auditoría:
`ae1e12485596a48a8e2327cc9c4250b65b15dff7`
(`docs: record blocked NetworkManager WPA keyfile spike`)

## Resumen ejecutivo

Veredicto: **PARTIAL**.

- En los niveles efectivamente configurados por Proxy Manager
  (`loglevel: warn`) y en nivel `error`, el código de tun2socks v2.7.0
  auditado no mostró rutas que registren la URI SOCKS5, el usuario o la
  contraseña en los caminos de ejecución probados. Las pruebas reales
  aisladas con el binario instalado y credenciales ficticias tampoco
  detectaron los marcadores en argv, stdout/stderr, log capturado ni
  `/proc/<pid>/cmdline`.
- tun2socks v2.7.0 **sí contiene una ruta de exposición en nivel `info`**:
  `log.Infof("[STACK] %s <-> %s", k.Device, k.Proxy)` registra la URI completa
  con credenciales. Está confirmada con el binario real y el nivel `info`.
  Proxy Manager la mitiga manteniendo `loglevel: warn` fijo en el YAML tipado.
- Existe además una ruta `Fatal` de tun2socks (`main.go` / `engine.Start`) que
  puede incluir la URI si `url.Parse` falla con una URI malformada. Se reprodujo
  en un YAML de prueba inválido; el generador tipado de Proxy Manager valida IP,
  puerto, interfaces y percent-encoding, por lo que no puede producir esa URI
  malformada en el flujo normal. Un YAML manipulado por root podría provocarla.
- La revisión de Proxy Manager detectó una exposición local en el diagnóstico
  de la GUI: mostraba el nombre de usuario SOCKS5. Se corrigió eliminándolo
  del texto de diagnóstico y se añadió una prueba de regresión.
- El veredicto es **PARTIAL** y no **PASS** porque el flujo completo de
  `activar_proxy()` no se ejecutó sobre el host (habría modificado TUN, rutas,
  DNS y nftables reales), la prueba aislada cubre los caminos de dial TCP/UDP,
  rechazo de autenticación, cierre de conexión, fallo de handshake y arranque
  con URI malformada, pero no demuestra que tun2socks sea seguro en todos los
  escenarios posibles. No se declara el logging de tun2socks universalmente
  libre de secretos.

## 1. Binario y código fuente auditados

Binario instalado:

- Ruta: `/usr/local/bin/tun2socks`
- `--version`: `tun2socks-2.7.0` /
  `linux/amd64, go1.26.3, 8dda19e`
- SHA-256 del binario instalado:
  `98d545a663b790b4a4100d0c796e1d43d82c5442efdb6e9c4d82e2e32e99c031`

Release oficial descargada a `/tmp/opencode` para verificación (sin instalar
ni modificar el binario del sistema):

- URL:
  `https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip`
- SHA-256 del ZIP: `a612baa287a3b6de6221f74fd02b442a50888508227ecf51e1288a5ccbb77381`
  (coincide con `TUN2SOCKS_SHA256` en `src/main.rs`).
- El ejecutable extraído del ZIP tiene el mismo SHA-256 que el instalado y
  `cmp` indica que son idénticos byte a byte.

Código fuente examinado:

- Repositorio upstream: `https://github.com/xjasonlyu/tun2socks`
- Tag: `v2.7.0`
- Commit: `8dda19e8e4613e014f0b12f3e624fdff5e5f23b3`
  (`CI(workflows): bump action versions (#543)`)
- Copia de solo lectura para el examen:
  `/tmp/opencode/tun2socks-v2.7.0` (fuera del repositorio).
- El hash corto `8dda19e` de `--version` coincide con el commit del tag.

No se modificó el binario, no se recompiló, no se cambió URL/hash y no se
añadieron dependencias.

## 2. Configuración efectiva de Proxy Manager

En `src/main.rs`:

- Versión fijada: `TUN2SOCKS_VERSION = "v2.7.0"`.
- URL y SHA-256 oficiales conservados sin cambios.
- `Tun2socksYaml` serializa exactamente las claves permitidas:
  `device`, `proxy`, `interface`, `loglevel`, `udp-timeout`.
- `loglevel` está restringido a `warn` y `udp-timeout` a `60s`; no se
  serializan `tun-pre-up`, `tun-post-up` ni configuración arbitraria.
- El YAML se crea con propietario root, permisos `0600`, dentro de
  `/run/proxy-manager/` (`0700`) mediante archivo exclusivo.
- El proceso se ejecuta únicamente con `--config <ruta_yaml>`.
- `stdout` y `stderr` se redirigen al descriptor validado de
  `/run/proxy-manager/proxy-toggle.log` (root `0600`, directorio `0700`).
- Las credenciales SOCKS5 se percent-encodifican en la URI del YAML y no se
  pasan por argv.
- La GUI lee el log mediante el descriptor validado y lo muestra/permite
  vaciar; no ejecuta `tun2socks` con argumentos de credenciales.
- `run_doctor()` no muestra el contenido de `/etc/proxy-manager.conf`.

Corrección local realizada durante esta auditoría:

- `src/gui.rs`, `diagnostics_text()` mostraba:
  `Proxy configurado: ip:puerto (usuario: <proxy_user>)`.
  El nombre de usuario SOCKS5 es una credencial y no debe aparecer en un texto
  diagnóstico copiable/guardable. Se eliminó el campo de usuario; ahora solo
  muestra `ip:puerto`. No se muestran usuario, contraseña, URI ni contenido del
  YAML.

## 3. Rutas de logging de tun2socks v2.7.0

Revisión de todas las llamadas `log.*`, `glog.*`, `fmt.Print*` y errores
propagados a logs en el código fuente del tag `v2.7.0`. El nivel se indica
según la API de tun2socks/zap; Proxy Manager usa `warn`, por lo que
`debug`/`info` quedan filtrados y `warn`/`error`/`fatal` se emiten.

| Archivo/línea | Nivel | Mensaje/datos | ¿Puede incluir secreto? | Estado con `warn` |
|---|---|---|---|---|
| `engine/engine.go:250` | Info | `[STACK] <device> <-> <k.Proxy>` | **Sí**: URI con usuario/contraseña | Filtrado por nivel; confirmado con prueba real en `info` |
| `main.go:55,58` | Fatal | Error leyendo/parseando YAML: ruta + error | Ruta no sensible; el texto del error depende de `yaml.v3` | Se emite si el YAML no se puede leer/parsear; no se generó un caso con fuga de PSK/URI en formato válido |
| `engine/engine.go:48` | Fatal | `[ENGINE] failed to start: <err>` | **Condicional**: error de `url.Parse` de una URI malformada puede incluir la URI con credenciales | Confirmado en prueba real con URI inválida; no alcanzable con el YAML validado de Proxy Manager |
| `engine/engine.go:172` | Error | Error de arranque de REST API | REST API no habilitada por la lista blanca del YAML | No aplica en configuración de Proxy Manager |
| `engine/engine.go:175` | Info | URL de REST API con posible token | REST API excluida por la lista blanca | Filtrado/no habilitado |
| `engine/engine.go:189,191,199,201` | Info/Error | Comandos `tun-pre-up`/`tun-post-up` | Hooks excluidos por la lista blanca | No aplica; además Info filtrado |
| `engine/engine.go:134,139` | Info | Interfaz/fwmark | No | Filtrado |
| `tunnel/tcp.go:34` | Warn | `[TCP] dial <destino>: <err>` | No en los caminos de socks5: el error incluye dirección/host y mensajes genéricos de handshake (`rejected username/password`, sin valores) | Emitido; probado con auth rechazada/cierre/fallo de handshake, sin marcadores |
| `tunnel/udp.go:31` | Warn | `[UDP] dial <destino>: <err>` | No en los caminos de socks5, igual que TCP | Emitido; probado con fallo de auth, sin marcadores |
| `tunnel/udp.go:109` | Warn | NAT simétrico: direcciones origen/destino/paquete | No | Emitido; sin credenciales |
| `tunnel/tcp.go:42,61`; `tunnel/udp.go:47,64` | Info/Debug | Direcciones de conexión y errores de copia | No | Filtrado en `warn` |
| `core/tcp.go:56`; `core/udp.go:23` | Debug (gVisor) | Peticiones reenviadas y motivo | No incluye k.Proxy | Filtrado en `warn` |
| `log/emitter.go:24` | Según nivel gVisor | Emisor de logs gVisor a zap | No contiene secretos por sí mismo | Depende de los mensajes de gVisor |
| `transport/socks5/socks5.go` | Errores retornados | `rejected username/password`, etc. | No incluye valores de usuario/contraseña | Se propagan a Warn TCP/UDP sin secreto |

Flujo de datos relevante:

- `k.Proxy` se almacena en `engine.Key` y se pasa a `parseProxy(k.Proxy)`.
- `parseProxy` crea un `url.URL`; `proxy/socks5` separa `Host`, `Username` y
  `Password` en campos privados `addr`, `user`, `pass`.
- `Socks5.DialContext`/`DialUDP` solo usan `ss.addr` en mensajes de error
  (`connect to %s: %w`); los errores del handshake SOCKS5 son cadenas
  genéricas que no interpolan `user` ni `pass`.
- La única interpolación directa de la URI con credenciales en un mensaje de
  log normal es `engine/engine.go:250` en nivel Info.
- El error de `url.Parse` en `parseProxy` puede contener la URL completa y
  sube hasta `log.Fatalf("[ENGINE] failed to start: %v", err)`.

## 4. Pruebas reales aisladas con el binario v2.7.0

Entorno de ejecución:

- Binario real `/usr/local/bin/tun2socks` (hash verificado arriba).
- Namespace desechable de usuario y red: `unshare -Urn`.
- Se verificó que los inodos de `/proc/self/ns/net` y `/proc/self/ns/user`
  diferían de los del host antes de ejecutar las pruebas.
- Interfaz `lo` activada solo dentro del namespace.
- TUN de prueba `tunA7` creado por el propio `tun2socks` dentro del namespace y
  eliminado al terminar cada caso.
- Servidor SOCKS5 simulado escuchando únicamente en `127.0.0.1` dentro del
  mismo namespace.
- YAML temporal `0600` con:
  - `device: "tunA7"`
  - `proxy: "socks5://<USER_MARKER>:<PASS_MARKER>@127.0.0.1:<puerto>"`
  - `interface: "lo"`
  - `loglevel` variable (`warn`, `error`, `info`)
  - `udp-timeout: "60s"`
- Marcadores ficticios usados:
  `SOCKS_USER_MARKER_2026` y `SOCKS_PASSWORD_MARKER_2026`.
- `stdout` y `stderr` se redirigieron a un archivo temporal `0600` fuera del
  repositorio y se eliminaron al finalizar; no se usó la red real del host ni
  el log real `/run/proxy-manager/proxy-toggle.log`.
- No se reprodujo el contenido de los marcadores ni líneas completas de log.

Casos ejecutados y resultados observados:

| Caso | `loglevel` | Escenario | Proceso vivo | Marcadores en cmdline | Marcadores en salida/log | Líneas emitidas | Comentario |
|---|---|---|---:|---:|---:|---:|---|
| `warn_reject_auth` | `warn` | Auth SOCKS5 rechazada (`[1,1]`) para TCP y UDP | Sí | No | No | 2 | Se emitieron dos líneas JSON de nivel warn de dial TCP/UDP; sin URI/usuario/pass |
| `error_reject_auth` | `error` | Igual, filtrando warnings | Sí | No | No | 0 | Sin salida; sin marcadores |
| `warn_close` | `warn` | Servidor cierra conexión | Sí | No | No | 2 | Sin marcadores |
| `warn_connect_rejected` | `warn` | Servidor responde fallo a la petición SOCKS5 | Sí | No | No | 2 | Sin marcadores |
| `info_reject_auth` | `info` | Auth rechazada con nivel informativo | Sí | No | **Sí** (usuario, pass y `socks5://`) | 4 | Confirma la fuga upstream de `[STACK]` en nivel `info` |
| `bad_url_warn` | `warn` | YAML con URI malformada (`%ZZ` en puerto) | No (exit 1) | No aplica | **Sí** (usuario, pass y `socks5://`) | 1 | Confirma fuga en `Fatal` de `url.Parse`; no generable por `Tun2socksYaml` |

Comprobaciones adicionales:

- `/proc/<pid>/cmdline` mostró únicamente
  `/usr/local/bin/tun2socks --config <ruta_yaml>`; no contenía usuario,
  contraseña ni `socks5://`.
- El archivo YAML temporal sí contenía los marcadores, como se espera de la
  configuración privada de tun2socks; no se volcó en logs ni diagnósticos de
  Proxy Manager.
- `tun2socks --version` y el binario extraído del ZIP oficial coinciden con el
  binario instalado.

## 5. Pruebas y comprobaciones no realizadas

- No se ejecutó `activar_proxy()` completo sobre el host porque modifica TUN,
  rutas, DNS, nftables y `ip_forward`; la captura de stdout/stderr se realizó
  en un namespace aislado con el mismo binario y formato de YAML.
- No se usó un SOCKS5 externo ni credenciales reales; solo loopback aislado y
  marcadores ficticios.
- No se probó el log real `/run/proxy-manager/proxy-toggle.log` en una sesión
  completa de Proxy Manager por la misma restricción de red del host; su
  apertura/permisos/lectura ya están cubiertos por pruebas unitarias de
  U1A-2/U1A-3.
- No se ejecutó la GUI interactivamente para copiar/guardar diagnóstico; la
  corrección se verificó con prueba unitaria de regresión sobre
  `diagnostics_text()` (falla con el código anterior y pasa con el corregido).
- No se probaron logs de NetworkManager porque no son parte del flujo de
  `tun2socks` auditado.
- No se validó compatibilidad de formato de logs en Fedora en esta unidad.

## 6. Correcciones realizadas

1. `src/gui.rs` — `diagnostics_text()` dejó de incluir el nombre de usuario
   SOCKS5; solo muestra `ip:puerto`. No se tocó la contraseña ni el YAML ni el
   flujo de autenticación.
2. `src/main.rs` — nueva prueba de regresión
   `diagnostico_gui_no_expone_credenciales_socks5` que inspecciona el cuerpo de
   `diagnostics_text()` y rechaza referencias a `proxy_user`, `proxy_pass`,
   URI SOCKS5 o usuario. Se comprobó en rojo contra el código anterior
   (`RED_TEST_EXIT=101`) y en verde con la corrección.
3. `docs/FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md` — este informe.
4. `AGENTS.md` — actualización del estado técnico de la sección 5.2 con el
   resultado de la auditoría y la limitación residual.

No se cambió la versión, URL, SHA-256, binario, argumentos `--config` ni lógica
de recuperación de tun2socks.

## 7. Riesgos restantes y recomendación

- **Mitigación existente**: mantener `loglevel: warn` en el YAML tipado. No
  cambiar a `info` y no permitir que la GUI/CLI introduzca un nivel distinto.
- **Riesgo residual upstream**: `tun2socks` v2.7.0 registraría la URI completa
  si se ejecutara con `loglevel: info`; Proxy Manager debe conservar la lista
  blanca cerrada que lo impide.
- **Riesgo residual de URI malformada**: si root modifica manualmente el YAML
  privado para introducir una URI inválida, `tun2socks` puede emitir la URI en
  un `Fatal`. El archivo está en `/run/proxy-manager/` root `0600` y Proxy
  Manager solo genera URIs percent-encoded validadas; no se añadió filtrado de
  logs porque no cubriría todos los caminos y podría ocultar diagnósticos
  útiles. No se modifica tun2socks.
- **Recomendación**: aceptar el estado actual para los niveles usados por
  Proxy Manager (`warn`/`error`) con la evidencia documentada y mantener la
  regresión de diagnóstico. U1A-6/WPA sigue bloqueada por falta de VM AP; no
  se declara cerrada la Fase 1 completa.
