![Rust](https://img.shields.io/badge/rust-stable-orange)
![Platform](https://img.shields.io/badge/platform-linux%20x86__64-blue)
![License](https://img.shields.io/badge/license-MIT-green)


# Proxy Manager

Gestor unificado de proxy SOCKS5 con `tun2socks`, kill switch de `nftables` y compartición de Internet por hotspot Wi-Fi o Ethernet.

Pensado para escenarios donde un teléfono expone un proxy SOCKS5 (VPN, tethering) y el PC Linux necesita:

- navegar a través de ese proxy con el **kill switch activado** (fail-closed),
- o **compartir Internet** con dispositivos que no soportan SOCKS5 (Smart TV, etc.) usando el PC como gateway.

Incluye GUI (eframe/egui) y CLI. Detecta automáticamente el soporte `UDP ASSOCIATE` del proxy y elige la estrategia DNS óptima (UDP nativo o DoT).

---

## Tabla de contenidos

- [Qué hace](#qué-hace)
- [Características](#características)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Uso](#uso)
- [Configuración](#configuración)
- [Cómo funciona](#cómo-funciona)
- [Modos de uso](#modos-de-uso)
- [Diagnóstico y resolución de problemas](#diagnóstico-y-resolución-de-problemas)
- [Seguridad](#seguridad)
- [Compilar desde fuente](#compilar-desde-fuente)
- [Limitaciones conocidas](#limitaciones-conocidas)
- [Estado del proyecto y ROADMAP](#estado-del-proyecto-y-roadmap)
- [Fase 0 y documentación de desarrollo](#fase-0-y-documentación-de-desarrollo)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Licencia](#licencia)

---

## Qué hace

`proxy-manager` envuelve el tráfico del sistema a través de un proxy SOCKS5 usando un túnel virtual (`tun0`) gestionado por `tun2socks`. Mientras está activo:

- Todo el tráfico del host sale por `tun0` → `tun2socks` → `SOCKS5` → internet.
- Un **kill switch nftables** instalado antes de tocar las rutas garantiza que no haya fugas si el túnel cae.
- Opcionalmente, el host actúa como **gateway** para otros dispositivos: hotspot Wi-Fi y/o Ethernet compartida.

El diseño es **fail-closed**: si algo falla durante la activación, el sistema vuelve al estado anterior o queda sin conectividad (nunca expuesto sin tunelizar).

---

## Características

- **Autodetección de interfaces**: encuentra la interfaz Ethernet física y la Wi-Fi, con override manual desde la GUI o config.
- **11 parámetros de red configurables**: nombre del túnel, dirección, métrica, SSID del hotspot, subredes, rango DHCP, tabla nftables, etc.
- **Detección automática de UDP ASSOCIATE**: sondea el proxy SOCKS5 al activar y decide:
  - Si el proxy soporta UDP → DNS por UDP/53 nativo (sin DoT, más rápido).
  - Si no soporta UDP → DNS over TLS (TCP/853) para evitar los timeouts de 5 s del fallback TCP/53 de `systemd-resolved`.
- **Kill switch nftables fail-closed** con tres cadenas:
  - `output_guard`: filtra la salida del host.
  - `forward_guard`: política `drop` por defecto; solo permite IPv4 de las redes de clientes configuradas hacia el túnel y el retorno establecido/relacionado desde el túnel hacia esas mismas redes.
  - `input_guard`: aísla los servicios del host de los clientes LAN (con excepciones para DHCP, DNS, ICMP y conexiones establecidas). Las reglas de clientes se generan para todas las interfaces configuradas de hotspot/Ethernet deduplicadas, excluyendo siempre la interfaz upstream.
- **GUI con eframe/egui 0.37**: 8 pestañas (Panel, Proxy, Hotspot, Ethernet, Herramientas, Registro, Ajustes, Ayuda).
- **CLI clásico** con menú numerado.
- **`--doctor` y `--version`**: diagnóstico de solo lectura y versión, útiles para onboarding y soporte.
- **IPv6 bloqueado fuera de loopback** mientras el proxy esté activo (diseño actual: solo IPv4 tunelizado).

---

## Requisitos

### Sistema operativo

- **Linux x86_64** con `systemd`. Probado en CachyOS/Arch y compatible con Fedora.
- No es portable a Windows, macOS ni ARM en el binario publicado (se necesitaría recompilar).

### Dependencias del sistema

| Herramienta | Paquete en Arch | Paquete en Fedora | Necesaria para |
|---|---|---|---|
| `ip` | `iproute2` | `iproute` | rutas, interfaces, túnel |
| `nmcli` | `NetworkManager` | `NetworkManager` | perfiles hotspot/Ethernet |
| `nft` | `nftables` | `nftables` | kill switch |
| `sysctl` | `procps-ng` | `procps-ng` | `ip_forward` |
| `resolvectl` | `systemd` | `systemd` | DNS del túnel |
| `curl` | `curl` | `curl` | solo si hay que instalar `tun2socks` |
| `iw` | `iw` | `iw` | listar clientes Wi-Fi (opcional) |

### Servicios del sistema

- `systemd-resolved` activo (para `resolvectl` y DNS del túnel).
- `NetworkManager` activo (para perfiles hotspot/Ethernet).

### `tun2socks`

Se puede instalar desde la propia aplicación (opción 11 del CLI o botón en la pestaña Proxy de la GUI), que descarga la versión oficial `v2.7.0` y verifica su SHA-256. También puedes instalarlo manualmente:

```bash
sudo curl -L -o /tmp/tun2socks.zip \
  https://github.com/xjasonlyu/tun2socks/releases/download/v2.7.0/tun2socks-linux-amd64.zip
unzip -p /tmp/tun2socks.zip tun2socks-linux-amd64 | sudo tee /usr/local/bin/tun2socks >/dev/null
sudo chmod 0755 /usr/local/bin/tun2socks
```

---

## Instalación

### Desde release (recomendado)

1. Descarga `proxy-manager-linux-x86_64.tar.gz` desde la página de **Releases** del repositorio.
2. Extrae y ejecuta:

```bash
tar -xzf proxy-manager-linux-x86_64.tar.gz
sudo ./proxy-manager
```

La primera vez, instala `tun2socks` desde la propia app:
- GUI: pestaña **Proxy** → **Descargar e instalar tun2socks**.
- CLI: `sudo ./proxy-manager --cli` → opción **11**.

### Compilar desde fuente

Ver [Compilar desde fuente](#compilar-desde-fuente).

---

## Uso

### GUI (recomendado)

```bash
sudo ./proxy-manager
```

Requiere root para manipular rutas, nftables, NetworkManager y `tun2socks`.

Si arrancas sin root desde una terminal, la app se re-eleva automáticamente mediante `sudo` o `pkexec`. También intenta recuperar las variables de entorno gráficas del usuario original (`WAYLAND_DISPLAY`, `XAUTHORITY`, `DBUS_SESSION_BUS_ADDRESS`) para que la GUI funcione bajo `sudo`.

Pestañas principales:

- **Panel principal**: estado general, salud de la protección, resumen de hotspot y Ethernet.
- **Proxy SOCKS5**: IP, puerto, usuario, contraseña, IP guardada, instalador de `tun2socks`, botones de activar/desactivar/verificar.
- **Hotspot Wi-Fi**: estado, perfil NetworkManager, clientes conectados, concesiones DHCP.
- **Ethernet / Askey**: estado, perfil, activación de compartición, concesiones DHCP.
- **Herramientas**: pruebas de conectividad, IP pública, inspección del sistema (rutas, reglas nftables, puertos, ARP).
- **Registro y actividad**: historial de acciones + log de `tun2socks`.
- **Ajustes**: configuración del proxy, configuración de red avanzada (los 11 parámetros), rutas y archivos.
- **Ayuda / Acerca de**: flujo recomendado, notas de seguridad, modo terminal.

### CLI

```bash
sudo ./proxy-manager --cli
```

Menú numerado clásico:

```
1) Activar proxy (kill switch global)
2) Desactivar proxy y restaurar red normal
3) Consultar estado completo
4) Cambiar IP del proxy
5) Guardar IP actual
6) Cargar IP guardada
7) Eliminar IP guardada
8) Activar hotspot Wi-Fi (requiere proxy activo)
9) Desactivar hotspot Wi-Fi
10) Consultar estado del hotspot/clientes
11) Descargar / instalar tun2socks
12) Activar comparticion Ethernet (Askey)
13) Desactivar comparticion Ethernet
14) Consultar estado Ethernet/clientes
15) Adoptar perfil hotspot legacy (confirmacion explicita)
16) Adoptar perfil Ethernet legacy (confirmacion explicita)
17) Crear/reparar perfil hotspot
18) Crear/reparar perfil Ethernet
0) Salir
```

### Subcomandos de diagnóstico

```bash
./proxy-manager --version
```
Muestra la versión de `proxy-manager` y de `tun2socks` (si está instalado). **Siempre devuelve exit 0** aunque `tun2socks` no esté.

```bash
./proxy-manager --doctor
```
Diagnóstico completo de solo lectura (no requiere root):

- Versión, OS, arquitectura, kernel.
- Dependencias disponibles / ausentes.
- Servicios del sistema.
- Capacidades del kernel (`/dev/net/tun`, `nf_tables`, `nft_reject`).
- `tun2socks` (instalado, versión, ruta).
- Archivos de configuración y estado.
- Interfaces detectadas (entrada, Ethernet, hotspot).
- Firewall externo (UFW, firewalld) como advertencia.
- Diagnóstico por modo (proxy local vs compartir).
- Recomendaciones de instalación según distro (`pacman`/`dnf`/`apt-get`).

Exit 0 si todo lo crítico está OK; exit 1 si falta algo crítico.

### Acciones internas (usadas por la GUI)

```bash
./proxy-manager --internal-action <action> [args...]
```

Pensado para ser invocado por la GUI como subproceso. No está diseñado para uso interactivo directo, aunque es útil para scripting y debugging:

- `probe-tcp <host> <port>` — prueba TCP contra un host:puerto.
- `probe-udp <host> <port>` — prueba `UDP ASSOCIATE` contra un SOCKS5.
- `check-system` — comprueba dependencias.
- `doctor` — igual que `--doctor`.
- `activate-proxy`, `deactivate-proxy`, `save-ip`, `load-ip`, `delete-ip`.
- `activate-hotspot`, `deactivate-hotspot`, `validate-hotspot`, `repair-hotspot`.
- `activate-ethernet`, `deactivate-ethernet`, `validate-ethernet`, `repair-ethernet`.
- `install-tun2socks <method>` — método `1` (directo) o `2` (vía SOCKS5).

---

## Configuración

### `/etc/proxy-manager.conf`

Archivo principal de configuración, permisos `0600`, propietario `root:root`. Formato `clave=valor`, una por línea.

| Clave | Default | Descripción |
|---|---|---|
| `proxy_ip` | `10.221.171.82` | IP del servidor SOCKS5 |
| `proxy_port` | `1080` | Puerto del servidor SOCKS5 |
| `proxy_user` | *(vacío)* | Usuario SOCKS5 (percent-encoded) |
| `proxy_pass` | *(vacío)* | Contraseña SOCKS5 (percent-encoded) |
| `ethernet_iface` | *(vacío = autodetectar)* | Interfaz Ethernet para compartir |
| `hotspot_iface` | *(vacío = autodetectar)* | Interfaz Wi-Fi para hotspot |
| `tun` | `tun0` | Nombre del dispositivo `tun` |
| `tun_address` | `198.18.0.1/15` | Dirección CIDR del túnel |
| `metric` | `1` | Métrica de la ruta por defecto del túnel |
| `hotspot_ssid` | `P51-Proxy` | SSID de la red Wi-Fi creada |
| `hotspot_network` | `10.42.0.0/24` | Subred del hotspot |
| `hotspot_conn` | `Proxy-Hotspot` | Nombre del perfil NetworkManager |
| `ethernet_conn` | `Proxy-Ethernet` | Nombre del perfil NetworkManager |
| `ethernet_address` | `192.168.1.2/24` | IP/CIDR del host en Ethernet compartida |
| `ethernet_network` | `192.168.1.0/24` | Subred de Ethernet compartida |
| `ethernet_dhcp_range` | `192.168.1.117,192.168.1.254` | Rango DHCP para clientes Ethernet |
| `killswitch_table` | `p51_proxy_guard` | Nombre de la tabla nftables |

Una clave ausente o con valor inválido → se usa el default con aviso por `stderr`.

### `/run/proxy-toggle.state`

Archivo de estado volátil (se borra al reiniciar). Formato de **6 campos** separados por espacios:

```
<ip> <iface> <gw_o_-> <ipv6_flag> <route_added_flag> <udp_supported_flag>
```

Ejemplo:

```
10.88.192.200 wlan0 - 0 1 1
```

Significado:

- `ip`: IP del proxy que estaba activo.
- `iface`: interfaz upstream detectada por `ip -4 route get <ip>`.
- `gw_o_-`: gateway upstream o `-` si no aplica.
- `ipv6_flag`: `1` si había ruta IPv6 default al activar.
- `route_added_flag`: `1` si se añadió una ruta `/32` al proxy.
- `udp_supported_flag`: `1` si `probar_proxy_udp()` detectó soporte `UDP ASSOCIATE`.

Compatibilidad: un archivo con **5 campos** (formato antiguo) se acepta; el 6º campo se asume `"0"` (conservador → DoT).

### `/etc/proxy-toggle-ip`

IP del proxy guardada manualmente (opción 5 del CLI, botón "Guardar IP actual" en GUI). Permisos `0600`.

### Otros archivos de estado

- `/run/proxy-toggle.pid` — PID, start_ticks y, en sesiones nuevas, `config=<basename>` del YAML de `tun2socks` (para detectar reutilización de PID y asociar la configuración al proceso). El formato legacy `PID start_ticks` y los procesos antiguos lanzados con `--device`/`--proxy` siguen reconociéndose.
- `/run/proxy-manager/proxy-manager-<pid>-<contador>-<intento>.yaml` — configuración tipada de `tun2socks` pasada mediante `--config`, sin credenciales en argv. Solo admite las claves `device`, `proxy`, `interface`, `loglevel` (`warn`) y `udp-timeout` (`60s`); nunca `tun-pre-up` ni `tun-post-up`. Se crea de forma exclusiva con propietario root y permisos `0600` dentro de `/run/proxy-manager/` (`0700`). Mientras `tun2socks` está activo contiene la URI SOCKS5 con credenciales recuperables: **no es cifrado**, solo protección por permisos root. Permanece mientras el proceso está activo, aunque se cierre la GUI o la CLI, y se elimina únicamente después de confirmar la terminación del proceso y que ningún proceso usa ese YAML. Si la terminación o la identidad no pueden verificarse, se conserva junto con el estado y la protección.
- `/run/proxy-manager/proxy-toggle.log` — log de `tun2socks`. El directorio `/run/proxy-manager/` es propiedad de root con permisos `0700`; el archivo se crea con `0600` y se valida antes de leer, truncar o escribir. El archivo legacy `/tmp/proxy-toggle.log` ya no se utiliza ni se elimina automáticamente.
- `/run/proxy-hotspot-toggle.state` — `ip_forward` previo del hotspot.
- `/run/proxy-ethernet-toggle.state` — `ip_forward` previo y conexión previa de Ethernet. El formato v2 guarda `prev_uuid`, `prev_type` y `prev_iface`; solo se restaura por el UUID capturado. Los archivos legacy que solo contienen el nombre anterior se conservan y exigen recuperación manual (no se activa un perfil por nombre).
- `/etc/proxy-manager/nm-ownership` — registro persistente (`schema=1`) de propiedad de perfiles NetworkManager hotspot y Ethernet. Guarda rol, estado (`creating`, `preparing`, `owned`), `op_id`, UUID, nombre, nombre temporal, tipo, interfaz y huella SHA-256 de propiedades no secretas; nunca guarda contraseñas WPA ni credenciales SOCKS5. Es propiedad de root con permisos `0600` dentro de `/etc/proxy-manager/` (`0700`), se valida antes de leer/escribir, rechaza symlinks y archivos no regulares, usa bloqueo `flock` y escritura atómica con `fsync`/`renameat`.
- `/etc/proxy-manager/nft-ownership` — registro persistente de propiedad de la tabla nftables (`schema=2`). Incluye estado `preparing`/`owned`, `installation_id`, familia, tabla, `owner_chain`, TUN, upstream, IP/puerto SOCKS5, interfaces y CIDR de hotspot/Ethernet; no contiene credenciales. El directorio `/etc/proxy-manager/` y el archivo son propiedad de root con permisos `0700`/`0600`, se validan antes de leer o escribir y se actualizan atómicamente con comprobación de `fsync`. La tabla propia incluye una cadena vacía `pm_owner_<token>`; sin registro válido, especificación reconstruida, marca exacta y reglas/cadenas completas coincidentes, Proxy Manager no elimina ni reemplaza la tabla. Los registros `schema=1` o corruptos se conservan sin migración automática.
- `/run/lock/proxy-manager.lock` — lock para instancia única.

### Propiedad de perfiles NetworkManager

Proxy Manager identifica los perfiles NetworkManager que administra mediante su UUID y el registro `/etc/proxy-manager/nm-ownership`; el nombre configurado no se considera prueba de propiedad. Creación, reparación, activación, desactivación, estado activo, diagnóstico, rollback y restauración usan el UUID verificado. Un perfil ajeno, legacy sin registro, con UUID desaparecido, con deriva externa o en estado indeterminado no se modifica ni se activa automáticamente.

- **Creación**: comprueba conflictos de nombre, registra `creating` con un nombre temporal único, crea el perfil, obtiene y registra su UUID en `preparing`, configura por UUID y solo pasa a `owned` tras verificar identidad y propiedades. Si se interrumpe en `creating`, el nombre temporal no se considera prueba de propiedad: el registro se conserva y requiere recuperación explícita/manual.
- **Reparación**: un perfil propio sin deriva puede repararse por UUID. Una deriva externa exige confirmación explícita escribiendo `REPARAR <UUID>` en CLI/GUI y se revalida el perfil antes de modificar.
- **Adopción legacy**: un perfil existente sin registro nunca se adopta automáticamente. CLI (opciones 15 y 16) y GUI muestran UUID, nombre, tipo, interfaz y validación, exigen confirmación explícita vinculada al UUID mostrado y revalidan el perfil antes de registrar `owned` sin modificar sus propiedades. No existe una acción `--internal-action` que permita adoptar directamente.
- **Conexión previa de Ethernet**: puede pertenecer al usuario y no necesita figurar en `nm-ownership`; se restaura únicamente por el UUID capturado, sin modificar sus propiedades. Si el estado es legacy y solo contiene un nombre, no se activa por nombre.
- **Limitaciones**: la validación de NetworkManager se ha realizado con mocks y archivos temporales, no contra NetworkManager real. En `creating` no se puede demostrar automáticamente la procedencia de un perfil candidato; se prioriza conservar el registro antes que asumir propiedad.

---

## Cómo funciona

### Arquitectura general

```
                 ┌──────────────────────────────────┐
                 │  Host (P51)                      │
                 │                                  │
   [tun2socks] ──┤  tun0 (198.18.0.1/15)            │
        │        │    ↑                             │
        │        │    │ default route metric 1      │
   socks5://      │    │                             │
   proxy:1080     │  [nftables p51_proxy_guard]     │
        │        │   - output_guard: drop todo lo   │
        │        │     no sea lo/ipv6-tun0/dhcp/    │
        │        │     socks5/established           │
        │        │   - forward_guard: drop todo lo  │
        │        │     no sea clientes→tun0         │
        │        │   - input_guard: aislamiento     │
        │        │     de servicios del host         │
        │        │                                  │
        ▼        └──────────────────────────────────┘
   [interfaz física: enp0s31f6 / wlan0]
        │
   ┌────┴────────────────────┐
   │                         │
   ▼                         ▼
[Proxy SOCKS5]          [Router / Askey]  ← compartición Ethernet
(IP:1080)               [Clientes Wi-Fi]  ← compartición Hotspot
```

### Flujo de activación

Al pulsar "Activar proxy":

1. Comprobar si ya está activo (idempotente).
2. Si hay restos de sesión anterior, limpiar.
3. `ip -4 route get <proxy_ip>` → detectar interfaz upstream + gateway.
4. `probar_proxy_tcp()` — verificar que el proxy acepta TCP.
5. `probar_proxy_udp()` — handshake SOCKS5 completo y `UDP ASSOCIATE`.
6. Añadir ruta `/32` al proxy si no existe (para que `tun2socks` llegue al proxy **sin pasar por el túnel**).
7. Crear `tun0` con `TUN_ADDRESS`, marcarlo `up`.
8. Guardar estado en `/run/proxy-toggle.state` (6 campos).
9. Generar el YAML tipado privado (cinco claves permitidas, root `0600` en `/run/proxy-manager/`) y lanzar `tun2socks --config <ruta_yaml>` (daemonizado con `setsid`, `SIGHUP` ignorado; sin credenciales en argv).
10. Esperar 1 s + validar PID/starttime/exe y la ruta `--config` en `/proc/<pid>/cmdline`. Si el spawn falla o el proceso muere al arrancar, el YAML solo se elimina tras comprobar que ningún proceso lo usa; si no puede confirmarse, se conservan el YAML, el estado y los recursos.
11. **`instalar_killswitch`** (ANTES de tocar la ruta por defecto).
12. `ip -4 route add default dev tun0 metric <metric>`.
13. `configurar_dns_tunel(udp_supported)` — DNS por UDP o DoT según soporte.
14. Verificar `ruta_por_tunel()` y `killswitch_activo()`.

Si cualquiera de los pasos 11-14 falla → rollback completo con `desactivar_proxy()`.

### Kill switch nftables

Tabla `p51_proxy_guard` (nombre configurable) en `inet`. Tres cadenas con `policy accept` y terminación en `counter drop`:

**`output_guard`** — tráfico del host:
- `lo` aceptado
- IPv6 drop global
- `tun0` aceptado
- Respuestas LAN del hotspot y Ethernet (DHCP, DNS, admin)
- DHCP client en upstream
- SOCKS5 TCP+UDP al `proxy_ip:proxy_port` desde la iface upstream
- `counter drop` (todo lo demás)

**`forward_guard`** — tráfico enrutado (hook `forward`, prioridad `-5`, **`policy drop`**):
- Por defecto se descarta todo el forwarding no contemplado. No se usa `policy accept`.
- Hotspot (`wlan0` en el ejemplo): drop IPv6, drop si `saddr != 10.42.0.0/24`, accept solo si `oifname tun0`, drop del resto.
- Ethernet (`eth0` en el ejemplo): ídem con `192.168.1.0/24`.
- Retorno desde el túnel: para cada interfaz cliente se acepta únicamente `iifname tun0 oifname <cliente> ct state established,related ip daddr <red-cliente>`.
- Cualquier tráfico reenviado desde `veth*`, `docker0`, `virbr0`, otra interfaz no configurada, el upstream o el propio túnel hacia una salida no autorizada no coincide con ninguna regla y cae en la política `drop`.

**`input_guard`** — tráfico entrante al host:
- Para cada interfaz compartida (`@HOTSPOT_DEV@`, `@ETHERNET_DEV@`):
  1. IPv6 drop
  2. DHCP request (`udp sport 68 udp dport 67`) accept
  3. DHCP response (`udp sport 67 udp dport 68`) accept
  4. `ct state established,related` accept (**antes** de validar saddr — crítico)
  5. ICMP echo-request accept
  6. `ip saddr != @NETWORK@` drop (solo conexiones nuevas no autorizadas)
  7. DNS UDP/TCP 53 desde la subred accept (siempre que el host preste DNS)
  8. `counter drop` final
- `forward_guard` exige cabecera exacta `type filter hook forward priority -5; policy drop;` y el conjunto exacto y ordenado de reglas por cliente y retorno. Una regla adicional, duplicada, faltante, un `policy accept`, una excepción para una interfaz no configurada o una salida directa a upstream provoca rechazo de la validación. Las reglas de clientes se generan para las interfaces configuradas de hotspot/Ethernet que no sean el upstream. Si una interfaz configurada coincide con el upstream, se excluye de `input_guard`, `forward_guard` y de las excepciones LAN de `output_guard`; el upstream conserva solo las excepciones SOCKS5 TCP/UDP y DHCPv4.
- `input_guard` mantiene `policy accept` con las reglas explícitas de aislamiento para las interfaces compartidas; no pretende filtrar tráfico entrante desde `lo` ni desde interfaces no compartidas.
- La validación comprueba el orden de las reglas por interfaz (incluido `ct state established,related` antes del descarte por origen en `input_guard`), la política `drop` y las reglas de retorno de `forward_guard`, la ausencia de reglas de clientes sobre el upstream y la coincidencia entre el upstream registrado en el estado y el obtenido con `ip -4 route get <proxy_ip>`. Una discrepancia o incertidumbre deja el estado como degradado/indeterminado sin retirar ni reemplazar la tabla. La compatibilidad del formato de salida de `nft list table` entre Arch/CachyOS y Fedora queda pendiente de validación real en ambas distribuciones; las pruebas de forwarding usan reglas generadas, un evaluador de pruebas y mocks, no nftables real.

### Estrategia DNS

Al activar, `probar_proxy_udp()` sondea el proxy con un handshake SOCKS5 completo (method negotiation + auth opcional + `UDP ASSOCIATE`). Según el resultado:

| Escenario | DoT | DNS Servers | Por qué |
|---|---|---|---|
| `udp_supported=1` | `-DNSOverTLS` | `1.1.1.1 8.8.8.8` | UDP/53 nativo viaja por el proxy, rápido y sin overhead TLS |
| `udp_supported=0` | `+DNSOverTLS` | `1.1.1.1 8.8.8.8` | DoT (TCP/853) evita el timeout de 5 s del fallback TCP/53 de `systemd-resolved` |

El estado `udp_supported` se persiste en `/run/proxy-toggle.state` para que la verificación/reparación (`activar_proxy` sobre un proxy ya activo) no tenga que re-sondear.

### Restauración al desactivar y limpieza verificable (F3-03)

`desactivar_proxy()` y la recuperación residual usan un flujo de limpieza con resultados explícitos:

- **Ausente**: el recurso ya no existe o el DNS ya no está configurado por la aplicación.
- **Limpiado**: el recurso existía y se confirmó su eliminación o restauración posterior.
- **Fallo**: existe evidencia de que el recurso continúa presente o de que la restauración no se completó.
- **Indeterminado**: no se pudo consultar o verificar el estado final.

Orden de operaciones:

1. Detener hotspot/Ethernet si están activos.
2. Verificar el preflight de propiedad nftables en desactivación explícita; una tabla ajena o una propiedad indeterminada impide iniciar modificaciones.
3. Detener `tun2socks` mediante la lógica de identidad existente (SIGTERM, timeout 4 s, SIGKILL si resiste; revalidando PID/starttime/exe/`--config` antes y sin enviar señales si la identidad es dudosa).
4. Limpiar el YAML únicamente tras confirmar la terminación y que ningún proceso lo usa.
5. Limpiar y verificar las rutas administradas: default IPv4, default IPv6 y, si `route_added=1`, la ruta `/32` al proxy con `via`/`dev` registrados. Una ruta ausente se considera satisfecha; tras eliminarla se vuelve a consultar su estado.
6. Restaurar y verificar el DNS del enlace TUN de la aplicación: solo se actúa si el estado de `resolvectl` muestra configuración atribuible a Proxy Manager (`1.1.1.1` y `8.8.8.8`, dominio `~.` o `+DNSOverTLS`). Se ejecutan `resolvectl dnsovertls <tun> no` y `resolvectl revert <tun>` y se vuelve a consultar el estado. No se tocan otros enlaces ni configuraciones DNS ajenas.
7. Consultar el TUN, eliminarlo si existe y verificar después su ausencia mediante una nueva consulta de enlaces. No se confía solo en el código de salida de `ip link del`. Si el DNS no se pudo restaurar, no se elimina el TUN para conservar la posibilidad de reintento.
8. Solo si todos los recursos de red están confirmados como ausentes/restaurados:
   - recuperación residual (`retirar_proteccion=false`): no se llama a `quitar_killswitch` ni se modifica la tabla nftables;
   - desactivación explícita (`retirar_proteccion=true`): se retira la protección con verificación de propiedad y se confirma la retirada.
9. Solo tras confirmar también el paso 8 se eliminan `PIDFILE` y después `STATE`. Si falla la retirada de protección o la limpieza de red, ambos archivos (o la información disponible para reintentar) se conservan.

Cualquier fallo o estado indeterminado conserva `PIDFILE`/`STATE`, impide retirar el kill switch en desactivación explícita y permite repetir la limpieza. Un recurso ya ausente no se vuelve a eliminar y una limpieza ya satisfecha se puede repetir sin errores falsos. Las consultas fallidas de rutas, TUN o DNS se tratan como indeterminadas, nunca como éxito.

Limitaciones de la verificación: la restauración DNS se apoya en las marcas que expone `resolvectl status` para el enlace TUN; si `resolvectl` no está disponible, el servicio no está activo o la salida no permite confirmar el estado, el resultado es indeterminado y se conserva el estado persistente. El formato antiguo de `STATE` no almacena la configuración DNS previa del enlace; la aplicación revierte únicamente las propiedades que ella configura en el TUN que crea y administra, sin asumir que `resolvectl revert` reconstruye configuraciones ajenas. Un `STATE` corrupto o un `PIDFILE` sin `STATE` se conservan y no se declaran limpiados automáticamente. Las pruebas de F3-03 usan un backend simulado (`MockLimpieza`) y `MockNft`; no verifican operaciones reales sobre la red del host.

### Recuperación de sesiones residuales (F3-00)

- Si `proxy_activo()` detecta que `tun2socks` ya no está activo pero quedan archivos de estado, PIDFILE, tabla nftables o registro de propiedad, `activar_proxy()` intenta recuperar la sesión **sin retirar el kill switch existente**.
- La limpieza de la sesión residual elimina proceso, YAML, rutas, DNS, TUN y archivos de estado, pero conserva la tabla nftables. Si la limpieza es parcial o indeterminada, conserva `PIDFILE`/`STATE` para reintentar. La prueba TCP contra el proxy se realiza después de verificar/actualizar la protección; si falla, la tabla existente permanece instalada.
- Si cambió la IP del proxy o la especificación de la protección, las reglas se actualizan mediante un **único batch transaccional `nft -f`**. El batch vacía la tabla, elimina las cuatro cadenas propias verificadas (ya vacías) y reconstruye la tabla con las reglas nuevas dentro de la misma transacción; no se llama a `delete_table` ni se elimina la tabla de protección.
- Una interrupción entre la aplicación del batch y la persistencia del registro de propiedad se reconoce en el siguiente intento: si la tabla coincide exactamente con el candidato derivado del registro anterior y de la configuración actual, se completa la persistencia sin volver a aplicar el batch. Tablas ajenas, registros corruptos o propiedad indeterminada se rechazan sin modificar la protección.
- La desactivación explícita conserva su comportamiento anterior: preflight de propiedad y retirada de la tabla únicamente cuando la propiedad ha sido verificada.
- Las pruebas de esta recuperación usan `MockNft` y conectividad inyectada; **no se han ejecutado pruebas contra nftables real** en esta fase.

---

## Modos de uso

### Modo 1: Proxy SOCKS5 local

El PC usa el proxy del teléfono para su propio tráfico. Los clientes LAN no participan.

```bash
sudo ./proxy-manager --cli
# Opción 1: activar proxy
# Opción 0: salir
```

Resultado:
- `tun0` creado, `tun2socks` corriendo, ruta default por `tun0`.
- `output_guard` bloquea cualquier salida no tunelizada.
- `input_guard` aplica el aislamiento a las interfaces configuradas como hotspot/Ethernet para proteger los servicios del host (SSH, dnsmasq, etc.) desde la LAN, excluyendo la interfaz upstream.
- `forward_guard` activo pero sin tráfico (no hay clientes que compartan).

### Modo 2: Compartir Internet (hotspot / Ethernet)

Requiere el proxy ya activo. El P51 actúa como gateway para otros dispositivos.

#### Hotspot Wi-Fi

```bash
sudo ./proxy-manager --cli
# Opción 8: activar hotspot (crea/usa perfil NetworkManager)
```

El perfil `Proxy-Hotspot` se crea/repara automáticamente con:
- Modo AP, SSID configurable (default `P51-Proxy`).
- `ipv4.method=shared` (NetworkManager arranca `dnsmasq` en 10.42.0.1).
- `ipv6.method=disabled`.
- `connection.autoconnect=no`.

#### Ethernet (hacia router Askey u otro)

```bash
sudo ./proxy-manager --cli
# Opción 12: activar compartición Ethernet
# Escribir "DESACTIVADOS" cuando pida confirmación
```

**Importante**: antes de activar, los pools DHCP del router Askey deben estar desactivados (índice 0 `TEF_IPTV`, índice 1 `DHCP general`). Si siguen activos pueden entregar un gateway incorrecto y evitar que el túnel se use.

El perfil `Proxy-Ethernet`:
- `ipv4.method=shared` (dnsmasq en 192.168.1.2).
- `ipv4.addresses=192.168.1.2/24`.
- `ipv4.shared-dhcp-range=192.168.1.117,192.168.1.254`.
- `ipv4.never-default=yes`.
- `ipv6.method=disabled`.
- `connection.autoconnect=no`.

---

## Diagnóstico y resolución de problemas

### Diagnóstico rápido

```bash
./proxy-manager --doctor
```

Cubre: dependencias, servicios, kernel, tun2socks, archivos, interfaces, firewall externo, análisis por modo y recomendaciones.

```bash
./proxy-manager --version
```

Solo versiones.

### Problemas comunes

#### El proxy no responde al activar

```bash
sudo ./proxy-manager --internal-action probe-tcp <ip> <port>
```

- Si dice `accesible`: el proxy responde. El problema puede estar en `tun2socks` o en el kill switch.
- Si dice `connection refused` o `timeout`: el proxy no es alcanzable desde la red actual. Verifica el tethering/VPN del teléfono.

#### DNS no resuelve con el proxy activo

```bash
# Verificar DoT
resolvectl status tun0 | grep -E 'DNSOverTLS|Protocols'

# Verificar que el proxy soporta UDP
sudo ./proxy-manager --internal-action probe-udp <ip> <port>

# Verificar log de tun2socks
sudo tail -50 /run/proxy-manager/proxy-toggle.log | grep -E ':853|:53|:1080'
```

Si el proxy **no** soporta UDP y `-DNSOverTLS` aparece en `resolvectl status tun0`, algo falló en la detección — revisa el 6º campo de `/run/proxy-toggle.state`.

#### Un cliente LAN no obtiene IP

```bash
# Ver si el dnsmasq de NM está corriendo
ps aux | grep dnsmasq

# Ver concesiones
sudo cat /var/lib/NetworkManager/dnsmasq-<iface>.leases

# Ver reglas DHCP del kill switch
sudo nft list table inet p51_proxy_guard | grep -E 'dport 67|dport 68'
```

Las reglas DHCP de `input_guard` permiten `sport 68 dport 67` (request del cliente) y `sport 67 dport 68` (respuesta del router al host).

#### UFW bloquea DHCP o forwarding

Si UFW está activo (`sudo ufw status`), su política `Default: deny (routed)` rompe el modo compartir de NetworkManager. Verifica:

```bash
sudo ufw status verbose | grep -E 'Default|ALLOW FWD'
```

Si bloquea, desactívalo temporalmente para probar (`sudo ufw disable`) o añade reglas específicas:

```bash
sudo ufw allow in on <ethernet_iface> to any port 67 proto udp
sudo ufw route allow in on <ethernet_iface> out on <tun>
sudo ufw route allow in on <tun> out on <ethernet_iface>
```

`--doctor` detecta UFW y firewalld activos como `[WARN]`.

#### `tun2socks` no arranca o muere al segundo

```bash
sudo cat /run/proxy-manager/proxy-toggle.log | tail -30
```

Causas comunes:
- SHA-256 del zip no coincide → descarga corrupta.
- El binario es de otra arquitectura.
- `--version` cuelga (raro, pero cubierto con `timeout`).

Reinstala desde la GUI o `sudo ./proxy-manager --cli` → opción 11.

#### El proxy desaparece de la red y el host se queda sin internet

Verifica que `wlan0` (o la interfaz upstream) tenga IP:

```bash
ip -4 addr show <upstream_iface>
```

Si no tiene IP, el lease DHCP expiró y no se renovó. La regla `udp sport 67 udp dport 68 accept` de `input_guard` está pensada precisamente para permitir esa renovación. Si no aparece en las reglas instaladas:

```bash
sudo nft list table inet p51_proxy_guard | grep 'dport 68'
```

---

## Seguridad

### Modelo fail-closed

- El kill switch `nftables` se instala **antes** de cambiar la ruta por defecto.
- Si `tun2socks` muere, `tun0` desaparece pero el kill switch sigue bloqueando la salida → el host queda sin red (no hay fuga).
- Al desactivar, el kill switch se quita **al final**, después de retirar `tun0` y sus rutas.
- Mientras el kill switch está activo, `forward_guard` usa `policy drop`: ningún tráfico reenviado desde interfaces no contempladas (`veth*`, `docker0`, `virbr0`, desconocidas) puede salir directamente por una interfaz física ni acceder por omisión al túnel.

### Aislamiento de clientes LAN

`input_guard` impide que los clientes del hotspot o Ethernet inicien conexiones nuevas contra servicios del host (SSH, `dnsmasq`, `systemd-resolved`, etc.). Las reglas de clientes se aplican a las interfaces configuradas como hotspot/Ethernet excluyendo la interfaz upstream. Solo se permiten:

- DHCP request/response (necesario para que obtengan IP).
- ICMP echo-request (ping al host para diagnóstico).
- DNS UDP/TCP 53 desde la subred correspondiente (siempre que el host preste DNS).
- `ct state established,related` (respuestas a conexiones iniciadas por los clientes, como DNS queries que ya están cursadas).

### Otras medidas

- `umask(077)` al arrancar → todos los archivos nuevos son `0600`.
- `/etc/proxy-manager.conf` con permisos `0600`, propietario root.
- Las credenciales SOCKS5 se codifican con percent-encoding dentro de la URI del YAML; esto no es cifrado ni protección. Desde U1A-3 `tun2socks` recibe únicamente `--config <ruta_yaml>`: el YAML tipado se crea con root `0600` en `/run/proxy-manager/` (`0700`), contiene credenciales SOCKS5 recuperables mientras el proceso está activo y se elimina tras confirmar su terminación. El nivel de log es `warn`. U1A-2 pasó `curl` a `-q --config -` por stdin. U1A-5 añadió el registro persistente de propiedad nftables (`/etc/proxy-manager/nft-ownership`, esquema 2), la marca `pm_owner_<token>` y el preflight de desactivación. Las consultas nftables distinguen tabla ausente de error indeterminado; una tabla ajena, modificada o no verificable no se elimina ni reemplaza. La compatibilidad real del formato de salida de `nft list tables`/`nft list table` entre Arch/CachyOS y Fedora queda pendiente de validación en ambas distribuciones. SEC-01 eliminó la exposición de la contraseña WPA en argv: la GUI la entrega a la acción interna por stdin con un protocolo explícito y la creación del perfil wifi en NetworkManager se realiza mediante entrada por stdin del editor de `nmcli`, sin `--show-secrets` y descartando su salida para evitar el eco. La clave no se guarda en `nm-ownership` ni se incluye en argumentos. Esta corrección está cubierta por pruebas automatizadas con marcadores ficticios; la integración real con NetworkManager sigue pendiente de validación en VM aislada (V-01/V-02 en [docs/ROADMAP.md](docs/ROADMAP.md)). Siguen pendientes el manifiesto completo de recursos y otros hallazgos de Fase 1 documentados en [docs/FASE_0_INFORME.md](docs/FASE_0_INFORME.md).
- Validación de PID + `starttime` en `/proc/<pid>/stat` antes de enviar señales (protege contra reutilización de PID).
- `flock` para instancia única.
- Instalación atómica de `tun2socks` con `link()` (falla si el destino ya existe; no sobrescribe).
- SHA-256 verificado antes de instalar `tun2socks`.
- Sin `sh -c` en ningún sitio — todo `Command::new().args(...)` directo (sin inyección de shell).
- Validación estricta de nombres de interfaz (`[a-zA-Z0-9_.:-]{1,15}`), IPs, puertos, CIDR, rango DHCP, identificador nftables, SSID.

### Lo que **no** hace

- No pretende filtrar tráfico entrante desde `lo` ni desde interfaces no compartidas; las reglas de `input_guard` se aplican a las interfaces configuradas como hotspot/Ethernet que no sean el upstream. No existe actualmente una opción de configuración para desactivar `input_guard`.
- En forwarding sí se aplica denegación por defecto: `forward_guard` usa `policy drop` y bloquea tráfico reenviado por interfaces no configuradas, incluidos puentes o `veth` ajenos al hotspot/Ethernet gestionados.
- No permite iniciar conexiones nuevas desde clientes LAN al host (excepto los casos documentados arriba).
- No termina sesiones ya establecidas al activar el aislamiento (`ct state established,related` las mantiene).
- No soporta IPv6 tunelizado (bloqueado globalmente fuera de loopback).

---

## Compilar desde fuente

### Dependencias de compilación

En Arch/CachyOS:

```bash
sudo pacman -S --needed rustup base-devel pkg-config libxcb libxkbcommon openssl
rustup default stable
```

En Fedora:

```bash
sudo dnf install rust cargo gcc pkg-config libxcb-devel libxkbcommon-devel openssl-devel
```

Opcional (acelera la compilación):

```bash
# Arch/CachyOS
sudo pacman -S clang mold
# y añade a ~/.cargo/config.toml:
# [target.x86_64-unknown-linux-gnu]
# rustflags = ["-C", "link-arg=-fuse-ld=mold"]
```

### Compilar

```bash
git clone https://github.com/JuanK07100/Proxy-Manager-tun2socks.git
cd Proxy-Manager-tun2socks
./build.sh
```

`build.sh` compila en release, copia el binario a `./proxy-manager` y opcionalmente lo instala:

```bash
./build.sh --install    # instala en /usr/local/bin
```

Perfil release en `Cargo.toml`:

```toml
[profile.release]
opt-level = "s"
lto = true
strip = true
```

### Dependencias Rust

- `libc` — llamadas de bajo nivel (signals, flock, setsid, kill).
- `sha2` — verificación SHA-256 del zip de `tun2socks`.
- `zip` (features: `deflate`) — extracción del binario de `tun2socks`.
- `eframe` (features: `default_fonts`, `glow`, `x11`, `wayland`) — GUI con egui 0.37.

---

## Limitaciones conocidas

### Plataforma

- **Solo Linux x86_64** en el binario publicado. No hay builds para ARM, macOS ni Windows.
- Asume **systemd + NetworkManager + nftables + systemd-resolved**. No funciona en sistemas con OpenRC, `systemd-networkd` puro, `iptables-legacy` o sin `systemd-resolved`.

### Proxy

- **UDP ASSOCIATE**: si el proxy no lo soporta, todas las apps UDP (juegos, QUIC/HTTP3, NTP, VoIP) fallan a través del túnel. El DNS se resuelve con DoT, pero el resto de UDP no.
- **QUIC**: los navegadores caen a HTTP/2 (TCP) tras 1-2 intentos fallidos por UDP. Primera carga algo más lenta.
- **NTP**: no sincroniza por UDP/123 a través del túnel. Si necesitas hora precisa, usa `chrony` con NTS-KE (TCP/4460) o servidores NTP accesibles por TCP.

### Interfaz de red

- Si una interfaz configurada como hotspot o Ethernet coincide con el upstream, queda excluida de las reglas de clientes. Activar un modo de compartición sobre la interfaz upstream, o mientras el upstream actual no coincida con el registrado, se rechaza antes de ejecutar `nmcli`, `sysctl` o cambios de nftables.
- **Se asume que el hardware no puede recibir y emitir Wi-Fi simultáneamente** (no doble banda). Si tu equipo lo soporta, no está aprovechado por el código.

### GUI

- Bajo **Hyprland**, en versiones antiguas de `eframe`, puede aparecer un aviso "la aplicación no responde" al mover la ventana a otro escritorio. Corregido con eframe 0.37.
- La GUI requiere root. Al arrancar sin root intenta re-elevarse con `sudo` (si hay TTY) o `pkexec` (sin TTY).

### Otros

- `desactivar_proxy()` puede fallar si `nmcli connection down` no coopera; en ese caso el kill switch permanece activo hasta que el usuario resuelva manualmente el bloqueo del hotspot/Ethernet.
- `/run/proxy-manager/proxy-toggle.log` se trunca al iniciar una sesión nueva y puede vaciarse explícitamente desde la GUI; no rota automáticamente. En sesiones largas puede crecer hasta que se vacía o termina la sesión.
- `/tmp/proxy-toggle.log` es un archivo legacy de versiones anteriores: la aplicación actual ya no lo lee, escribe, sigue ni elimina automáticamente.
- `write_private` y los perfiles NetworkManager gestionados por nombre siguen teniendo endurecimiento pendiente de Fase 1 (ver [docs/FASE_0_INFORME.md](docs/FASE_0_INFORME.md)).
- La sonda `UDP ASSOCIATE` actual no valida que `BND.ADDR`/`BND.PORT` coincidan con el relay esperado; el soporte UDP debe revisarse antes de confiar en él.
- La prueba de U1A-3 con el binario `tun2socks` v2.7.0 instalado validó el parseo del YAML y alcanzó el paso de creación de TUN, pero no completó un túnel funcional porque esa operación falló por falta de permisos (`operation not permitted`).

### Formato del código

- La validación global `cargo fmt --check` continúa fallando a nivel de crate por archivos preexistentes ajenos a las unidades F3-00/F3-02/F3-03 (13 archivos fuera de los modificados por esas unidades) que no estaban formateados con `rustfmt`. No se formatearon esos archivos ajenos para no ampliar el alcance.
- Los archivos modificados por las unidades se formatean y comprueban individualmente con:
  ```bash
  rustfmt --edition 2021 --config skip_children=true --check <archivos_modificados>
  ```

---

## Estado del proyecto y ROADMAP

- [docs/ROADMAP.md](docs/ROADMAP.md) es el registro de fases arquitectónicas,
  unidades funcionales completadas, deuda técnica, limitaciones, prioridades y
  estado de validación.
- `AGENTS.md` define las reglas, invariantes de seguridad y arquitectura
  objetivo; el ROADMAP no sustituye esas invariantes.
- El ROADMAP distingue las fases arquitectónicas generales de `AGENTS.md` de las
  unidades concretas ya completadas (F3-00, F3-02, F3-03 y NM-01 A–H). Completar
  esas unidades no implica completar una fase arquitectónica entera.
- NM-01 está implementado y publicado: los perfiles NetworkManager administrados
  se identifican por UUID y registro `/etc/proxy-manager/nm-ownership`, con
  creación recuperable, reparación con deriva confirmada, adopción legacy
  explícita y ciclo de vida protegido. Falta validar NetworkManager real (V-01).
- Las pruebas de red actuales usan mocks. Las validaciones reales pendientes
  (nftables, rutas, TUN, NetworkManager, DNS, conectividad y suspensión) están
  registradas en el ROADMAP y no deben presentarse como ya verificadas.
- SEC-01 (contraseña WPA en argv/IPC) está pendiente de corrección; V-01 está
  bloqueado por entorno hasta disponer de una VM desechable aislada.

## Fase 0 y documentación de desarrollo

La Fase 0 dejó documentados el baseline reproducible, la auditoría estructural
con Graphify, el inventario de riesgos de credenciales y red, y prototipos
aislados de TUN/SOCKS5 sin modificar la red del host:

- [docs/BASELINE.md](docs/BASELINE.md): comandos ejecutados, códigos de salida,
  entorno real y limitaciones (incluida la ausencia de `rustfmt`/`clippy` en el
  toolchain usado).
- [docs/FASE_0_INFORME.md](docs/FASE_0_INFORME.md): hallazgos, comparación de
  alternativas TUN, sonda UDP, evaluación de skills y pendientes para Fase 1.
- [docs/FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md](docs/FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md):
  auditoría del logging de `tun2socks` y de la exposición de la URI SOCKS5.
- [docs/ROADMAP.md](docs/ROADMAP.md): estado de fases, unidades completadas,
  deuda técnica, limitaciones y validaciones pendientes.
- [docs/prototypes/](docs/prototypes/README.md): scripts reproducibles para
  namespaces desechables (`unshare -Urn`), con credenciales ficticias y sin
  rutas personales.

Herramientas de desarrollo incluidas en el repositorio:

- `AGENTS.md`: reglas y arquitectura objetivo del proyecto.
- `.opencode/skills/`: skills locales de auditoría de seguridad y pruebas de
  red aisladas.
- `dump_context.sh`: genera un volcado de contexto para revisión; por defecto
  excluye `.env`, claves, credenciales y cachés de Graphify, y pide revisar el
  resultado antes de compartirlo.
- `.gitignore`: ignora artefactos de compilación, salidas de `dump_context.sh`
  y cachés locales de Graphify (se conservan `graphify-out/graph.json` y
  `graphify-out/GRAPH_REPORT.md`).
- `.graphifyignore` y `graphify-out/`: Graphify es el analizador de estructura
  y dependencias del repositorio. Sus artefactos principales versionados son
  `graphify-out/graph.json` y `graphify-out/GRAPH_REPORT.md`; las cachés,
  `graph.html`, `manifest.json`, `history.json`, snapshots fechados y otros
  temporales quedan ignorados. `.graphifyignore` excluye artefactos de
  compilación, dependencias locales, temporales de contexto, archivos sensibles
  y archivos locales no versionados, sin excluir `src/`, `README.md`,
  `AGENTS.md` ni `docs/`. Para regenerar el grafo cuando cambian la estructura,
  módulos o documentación estructural se utiliza Graphify (`graphify update .
  --force`, sin coste de API/LLM); si el ejecutable no está en `PATH`, en este
  entorno está disponible en `~/.local/bin/graphify`. El análisis usa fuentes y
  documentación versionadas, sin `target/` ni binarios, y no sustituye a
  `cargo test`. Deben mantenerse sincronizados `graphify-out/graph.json` y
  `graphify-out/GRAPH_REPORT.md`.

---

## Estructura del proyecto

```
proxy-manager-rust/
├── Cargo.toml
├── Cargo.lock
├── build.sh               # script de compilación
├── dump_context.sh        # volcado de contexto para revisiones
├── README.md
├── AGENTS.md              # reglas de implementación y arquitectura objetivo
├── LICENSE
├── .gitignore
├── .graphifyignore
├── .opencode/
│   └── skills/            # skills locales de auditoría/pruebas
├── docs/
│   ├── BASELINE.md
│   ├── FASE_0_INFORME.md
│   ├── FASE_1_AUDITORIA_LOGGING_TUN2SOCKS.md
│   ├── ROADMAP.md         # estado de fases, unidades, deuda técnica y pendientes
│   └── prototypes/        # prototipos aislados saneados de Fase 0
├── graphify-out/          # graph.json y GRAPH_REPORT.md (cachés ignoradas)
└── src/
    ├── main.rs            # ejecutable principal: coordinación de la aplicación, acciones internas, persistencia y operaciones del sistema
    ├── lib.rs             # raíz de la biblioteca compartida
    ├── cli.rs             # menú interactivo CLI y pausa entre operaciones
    ├── gui.rs             # GUI (eframe/egui), estado visual y presentación
    ├── core/
    │   ├── mod.rs
    │   ├── config.rs      # modelo Config, defaults, parseo, validación y serialización
    │   ├── curl_config.rs # serialización y escapado puro de configuración para curl
    │   ├── dns.rs         # planificación y evaluación lógica de DNS del túnel
    │   ├── ethernet.rs    # validación pura de perfiles NetworkManager de Ethernet
    │   ├── firewall.rs    # fachada pública de lógica pura nftables
    │   ├── firewall/
    │   │   ├── rules.rs       # generación pura de reglas nftables
    │   │   ├── validation.rs  # validación estructural de reglas y tablas nftables
    │   │   └── ownership.rs   # modelo, formato y validación semántica del registro de propiedad
    │   ├── hotspot.rs     # validación pura de perfiles NetworkManager de hotspot
    │   ├── interfaces.rs  # validación, clasificación y selección pura de interfaces de red
    │   ├── nm.rs          # modelo de propiedad de perfiles NetworkManager, registro y adaptador tipado
    │   ├── proxy.rs       # interpretación de rutas y validación de coherencia del upstream
    │   ├── socks5.rs      # URI SOCKS5, conectividad TCP y negociación UDP ASSOCIATE
    │   ├── state.rs       # estado runtime compartido y modelo/parseo del estado persistente del proxy
    │   └── tun2socks.rs   # modelo YAML tipado de lista blanca y serialización para tun2socks
    ├── pidfile.rs         # formato y parseo del PIDFILE
    └── process_identity.rs # interpretación pura de identidad de procesos
```

La Fase 2 de modularización está completada: la biblioteca compartida (`src/lib.rs` y `src/core/`) aloja la lógica reutilizable extraída del binario (`config`, `curl_config`, `dns`, `ethernet`, `firewall`, `hotspot`, `interfaces`, `nm`, `proxy`, `socks5`, `state` y `tun2socks`). El menú interactivo está separado en `cli.rs`, que delega las operaciones en `main.rs`. La coordinación de la aplicación, las acciones internas, la persistencia privilegiada, las operaciones del sistema y los adaptadores que leen `/sys` para autodetectar interfaces siguen concentradas en `main.rs`; la ejecución real de `ip`, el ciclo de vida del proxy, la persistencia del estado, la creación segura del archivo YAML, permisos, ejecución, supervisión y limpieza del proceso de `tun2socks` también permanecen en `main.rs`, al igual que la ejecución real de `nft`, la persistencia del registro de propiedad, los permisos y las transacciones de instalación y retirada del kill switch. La ejecución de `resolvectl`, la comprobación de `systemd-resolved` y la restauración DNS también permanecen en `main.rs`; `core::dns` solo planifica y evalúa la lógica DNS. Los adaptadores `nmcli`, `sysctl`, `iw`, las lecturas de archivos de estado y leases, la activación, desactivación y rollback de hotspot y Ethernet permanecen en `main.rs`; `core::hotspot` y `core::ethernet` solo validan perfiles y parámetros observados. `core::nm` contiene el modelo y la lógica pura de propiedad de perfiles NetworkManager; la persistencia segura de `/etc/proxy-manager/nm-ownership` y el adaptador real `nmcli` permanecen en `main.rs`. La GUI, su estado visual y la presentación permanecen en `gui.rs`; actualmente sigue acoplada a `main.rs` mediante `use super::*` y no está separada del binario. La gestión de perfiles NetworkManager por UUID y registro de propiedad está implementada y probada con mocks; la validación con NetworkManager real está pendiente (V-01). El manifiesto completo o helper privilegiado sigue pendiente y no forma parte de la arquitectura implementada. La compatibilidad real del formato de salida de `nft` entre CachyOS/Arch y Fedora sigue pendiente de validación en ambas distribuciones; las pruebas unitarias actuales usan datos aislados y mocks, y no validan la configuración DNS real del sistema. La separación de privilegios, el helper, `ProxyBackend`, PolicyKit y `status.json` no forman parte de la arquitectura implementada actualmente; pertenecen a fases posteriores.

---

## Licencia


Este proyecto está distribuido bajo la licencia **MIT**.
Consulta el archivo [LICENSE](LICENSE) para conocer los términos completos


---

## Créditos

- [`tun2socks`](https://github.com/xjasonlyu/tun2socks) — túnel SOCKS5 sobre TUN.
- [`eframe`](https://github.com/emilk/egui) — framework GUI.
- Proyecto original en bash `proxy-manager-v2.sh` — base del port a Rust.