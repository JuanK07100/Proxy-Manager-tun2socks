# U1A-6-SPIKE (H8) — Keyfile WPA y ciclo de vida de NetworkManager

Fecha: 2026-12-29

Baseline Git: `30830c48bca5e767808975da75aef872bd98ab98`
(`fix: validate nftables ownership before teardown`)

## Estado del spike

**BLOQUEADO. No se pudo ejecutar la validación real en VM con capacidad AP.**

El gate obligatorio de la unidad exige una VM desechable con NetworkManager
real, `nmcli` funcional, kernel compatible con Wi-Fi virtual o dispositivo
pasado a la VM, modo AP real e interfaz gestionada por NetworkManager. Ese
entorno no existe en el host y no se instaló ni cargó nada para crearlo.

Por este motivo:

- No se ejecutaron pruebas reales de Keyfile, `nmcli` ni activación AP.
- No se ejecutó la prueba del marcador ficticio `WPA_KEYFILE_TEST_MARKER_2026`
  contra NetworkManager real.
- No se probó el ciclo de vida, persistencia tras reiniciar NetworkManager,
  recuperación, colisiones ni exposición del secreto en procesos/logs reales.
- No se creó el commit de cierre ni se declara U1A-6 validada.

## 1. Preparación y baseline

Comprobaciones realizadas antes de editar:

- Rama: `main`.
- `HEAD` y `origin/main`: `30830c48bca5e767808975da75aef872bd98ab98`.
- `git status --short`: solo `?? reset`, archivo ajeno no leído ni modificado.
- `docs/` y `src/` sin cambios locales al iniciar.
- Revisados `AGENTS.md`, `docs/FASE_0_INFORME.md`, `src/main.rs`
  (`repair_hotspot_profile()`, `run_internal_action()`), `src/gui.rs`
  (`start_job()`, `run_action()`, `run_tool_internal_stdin()` y el flujo de
  reparación del hotspot).

## 2. Infraestructura real disponible (inspección de solo lectura)

Host inspeccionado:

- Distribución/kernel: CachyOS, `Linux Thinkpad-P51 7.4.0-6-cachyos
  #1 SMP PREEMPT_DYNAMIC ... x86_64`.
- `systemd-detect-virt`: `none` (host físico, no VM).
- Paquete NetworkManager instalado en el host: `networkmanager 1.58.1-3`.
- `nmcli --version`: `herramienta nmcli, versión 1.58.1-3`.
- `NetworkManager --version`: `1.58.1-3`.
- NetworkManager del host: `active` y `enabled`.
- Interfaz Wi-Fi física del host: `wlan0` (`iwlmvm`/`iwlwifi`), asociada a una
  red real (`iw dev` mostró SSID real, no reproducido aquí). No se modificó ni
  se usó para pruebas.
- `/dev/kvm` existe, pero no hay stack de virtualización instalado.
- `mac80211_hwsim`: módulo disponible en
  `/lib/modules/7.4.0-6-cachyos/kernel/drivers/net/wireless/virtual/mac80211_hwsim.ko.zst`,
  pero **no cargado** (`/proc/modules` sin `mac80211_hwsim`). Cargarlo en el
  host modificaría el kernel/red del host y está prohibido por las
  restricciones del spike.

Herramientas de virtualización ausentes (comprobación con `command -v`):

- `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-img`: no instalados.
- `virsh`, `virt-manager`, `virt-install`, `virt-qemu-run`, `libvirt`: no
  instalados.
- `multipass`, `vagrant`, `podman`, `docker`, `lxc`, `incus`, `firecracker`,
  `cloud-hypervisor`, `gnome-boxes`: no instalados.
- `/var/lib/libvirt`, `/var/lib/libvirt/images`, `/var/lib/libvirt/qemu`: no
  existen.
- No se encontraron imágenes de disco/ISO de VM en `/home/juan`,
  `/var/lib/libvirt` ni `/tmp/opencode`.
- No hay procesos `qemu`, `libvirt`, `firecracker` ni `virt-manager` en
  ejecución.
- `systemd-nspawn` existe, pero es un contenedor, no una VM con kernel y
  NetworkManager aislados; no sustituye el gate de VM AP y no se usó para
  pruebas de red.

Conclusión del gate: **falta infraestructura de VM desechable con red Wi-Fi
virtual/pasada y NetworkManager real**. No se sustituyó la prueba real por
mocks, `nmcli --offline`, namespace de red ni archivos Keyfile parseados.

## 3. Análisis estático del flujo actual de WPA

### 3.1. `repair_hotspot_profile(password)`

En `src/main.rs`:

- Si el perfil existe, ejecuta `nmcli connection modify` sin la contraseña.
- Si el perfil no existe, exige contraseña de al menos 8 caracteres y ejecuta
  `nmcli connection add ... wifi-sec.key-mgmt wpa-psk wifi-sec.psk <password>`.
- La contraseña queda expuesta en argv de `nmcli`.

### 3.2. Flujo GUI

En `src/gui.rs`:

- `self.hotspot_password` es un `String` en el estado GUI.
- El botón «Crear / reparar perfil hotspot» llama a `run_action(..., "repair-hotspot",
  &[&pwd])`, que construye argv `--internal-action repair-hotspot <password>`.
- `start_job()` ya soporta `stdin_data: Option<Vec<u8>>` y `run_tool_internal_stdin()`
  lo usa para acciones internas concretas, pero `run_action()` pasa siempre
  `None` como `stdin_data`.
- En `src/main.rs`, `run_internal_action()` para `repair-hotspot` lee
  `args.get(1)` (argv), no stdin. Por tanto, habilitar stdin en `start_job()`
  no basta por sí solo: haría falta que la acción interna leyera el secreto por
  stdin y que la GUI dejara de incluirlo en `extra_args`.

No se modificó este código durante el spike.

### 3.3. Riesgo observado

Además de `nmcli` y `--internal-action`, la cadena actual expone el secreto a
cualquier inspección de argv (`ps`, `/proc/<pid>/cmdline`) y potencialmente a
mensajes/diagnósticos si se añadiera volcado de argumentos. No se ejecutó
ninguna prueba de fuga real porque no había VM AP.

## 4. Métodos investigados (documentación oficial local)

Fuentes consultadas en el host (páginas man de NetworkManager 1.58.1):

- `nm-settings-keyfile(5)`
- `nmcli(1)`
- `nm-settings-nmcli(5)`
- `NetworkManager.conf(5)`

No se consultó ni copió ningún perfil real del host.

### A. Keyfile de NetworkManager

Datos documentados por `nm-settings-keyfile(5)`:

- El plugin Keyfile es el plugin genérico; siempre está habilitado y soporta
  todos los tipos de conexión.
- Los archivos `.ini` se leen de:
  - `/etc/NetworkManager/system-connections/`
  - `/usr/lib/NetworkManager/system-connections/`
  - `/run/NetworkManager/system-connections/`
- «For security, it will ignore files that are readable or writable by any
  user other than root since private keys and passphrases may be stored in
  plaintext inside the file.»
- Los perfiles creados o modificados manualmente requieren avisar a
  NetworkManager, por ejemplo con `nmcli con (re)load`.
- El formato usa secciones y propiedades de `nm-settings-nmcli(5)`. Hay alias
  documentados: `802-11-wireless` = `wifi`,
  `802-11-wireless-security` = `wifi-security`.
- `nm-settings-nmcli(5)` documenta:
  - `802-11-wireless-security.key-mgmt`: valores válidos incluyen `wpa-psk`
    (WPA2 + WPA3 personal), `sae`, etc.
  - `802-11-wireless-security.psk`: passphrase ASCII de 8 a 63 caracteres o
    clave hexadecimal de 64 caracteres para WPA-PSK.
- La contraseña queda almacenada en texto recuperable en el Keyfile; no es
  cifrado, sino protección por propietario/permisos del archivo.

Comandos candidatos a validar en VM (no ejecutados en este spike):

```bash
# Archivo de ejemplo con placeholder; el psk ficticio iría solo en la VM.
install -d -m 0700 /root/u1a6-test
# Crear Keyfile temporal 0600, fsync, rename atómico dentro de un directorio
# de prueba o de system-connections según el procedimiento elegido.
nmcli connection load <ruta_keyfile>
nmcli connection reload
nmcli -g connection.uuid connection show <nombre_unico>
nmcli connection up uuid <uuid>
nmcli -f GENERAL.STATE,GENERAL.CONNECTION device show <iface>
```

Keyfile de ejemplo **sin secreto real** (el valor de `psk` es un placeholder y
no debe usarse en el host):

```ini
[connection]
id=Proxy-Hotspot-U1A6-Test
uuid=<UUID_UNICO_DE_PRUEBA>
type=wifi
interface-name=<IFACE_AP>
autoconnect=false

[wifi]
mode=ap
ssid=U1A6-TEST

[wifi-security]
key-mgmt=wpa-psk
psk=<PSK_FICTICIA_DE_PRUEBA>

[ipv4]
method=shared
addresses=<IP_GATEWAY>/24

[ipv6]
method=disabled
```

Propiedades a comprobar en la VM: `connection.id`, `connection.uuid`,
`connection.type`, `connection.interface-name`, `connection.autoconnect`,
`wifi.mode`, `wifi.ssid`, `wifi-security.key-mgmt`, `wifi-security.psk`
(sin imprimir el secreto en logs), `ipv4.method`, `ipv4.addresses`,
`ipv6.method`. Queda pendiente comprobar si NetworkManager reescribe el
Keyfile al cargarlo/modificarlo (normalización de campos, permisos, `psk`),
si persiste tras reiniciar NetworkManager y si `connection load`/`reload` es
suficiente en las versiones de Arch/CachyOS y Fedora.

### B. `nmcli --passwd-file`

Según `nmcli(1)` local (1.58.1):

- La opción aparece en la sintaxis de `connection up`:
  `nmcli connection up [id|uuid|path] ID [ifname IFACE] [ap BSSID] [passwd-file FILE]`.
- Formato de línea documentado:
  `802-11-wireless-security.psk:the password` (también acepta `wifi-sec` o
  `wifi`).
- `connection add` y `connection modify` consultados en la ayuda/manual **no**
  documentan `passwd-file`.
- `nmcli` documenta que, si falta una contraseña, con `--ask` la pregunta, y
  sin `--ask` puede pedirla a otro agente de secretos.
- No se pudo validar si `passwd-file` permitiría crear/persistir un perfil AP
  operativo sin PSK en argv ni si el perfil seguiría funcionando tras
  reiniciar NetworkManager sin volver a introducir la contraseña.

Conclusión estática: no asumir que `passwd-file` sirva para crear, modificar o
persistir el secreto; su uso documentado es para credenciales durante
activación. Requiere prueba real antes de considerarlo alternativa.

### C. `nmcli --ask` e interacción

Según `nmcli(1)` local:

- `-a, --ask` «will stop and ask for any missing required arguments, so do not
  use this option for non-interactive purposes like scripts».
- Está orientado a solicitar argumentos/contraseñas faltantes en una sesión
  interactiva; no hay evidencia de que stdin del subproceso equivalga a la
  entrada de un agente de secretos de NetworkManager.
- La GUI ejecuta acciones en subprocesos sin terminal interactiva; usar `--ask`
  como mecanismo de secretos sería frágil y no sustituye la validación en VM.

Conclusión estática: no recomendado como solución principal sin evidencia real
de funcionamiento no interactivo y persistencia.

### D. D-Bus o API de NetworkManager

No se implementó ni se añadieron dependencias. Como alternativa futura:

- Permitiría crear/actualizar conexiones mediante la API de settings de
  NetworkManager y gestionar secretos sin argv, pero exige cliente D-Bus,
  autenticación PolicyKit y manejo de errores/rollback adicionales.
- Aumentaría complejidad y superficie de mantenimiento frente a un Keyfile
  privado raíz `0600` si este último se demuestra operativo en VM.
- No hay motivo para elegirla antes de validar Keyfile y `passwd-file` en las
  VM objetivo.

## 5. Pruebas no ejecutadas por falta de VM AP

Todas las pruebas siguientes quedan pendientes y no se declaran superadas:

| Prueba requerida | Estado |
|---|---|
| Creación de Keyfile root `0600` en directorio privado `0700` | Bloqueada: sin VM AP |
| Escritura atómica y `fsync`/rename en `/etc/NetworkManager/system-connections` de VM | Bloqueada |
| `nmcli connection load` + `reload` | Bloqueada |
| Obtención de UUID y comprobación de propiedades | Bloqueada |
| Activación real como AP en interfaz Wi-Fi virtual/pasada | Bloqueada |
| Anuncio de SSID detectable desde segunda interfaz | Bloqueada |
| Persistencia tras reiniciar NetworkManager en VM | Bloqueada |
| Eliminación controlada del perfil y del Keyfile | Bloqueada |
| Persistencia de secreto con `passwd-file` / `--ask` / D-Bus | Bloqueada |
| Marcador `WPA_KEYFILE_TEST_MARKER_2026` ausente de argv/stdout/stderr/logs/diagnósticos | Bloqueada |
| Inspección de `/proc/<pid>/cmdline` y logs de NetworkManager en VM | Bloqueada |
| Inyección de fallos en cada paso de la transacción | Bloqueada |
| Colisiones de nombre/UUID/perfil ajeno/modificación externa | Bloqueada |
| Validación en Arch/CachyOS y Fedora | Bloqueada en ambas |

Tampoco se ejecutaron pruebas con mocks para este spike; el alcance era
obtener evidencia real en VM y el gate no se cumplió.

## 6. Infraestructura exacta que falta

Para desbloquear U1A-6-SPIKE se necesita, como mínimo:

1. Virtualización KVM/QEMU operativa en el host o una VM desechable externa
   accesible para pruebas (no un contenedor ni el host físico).
2. Imágenes de invitado desechables con NetworkManager real y `nmcli`, una
   para Arch/CachyOS y otra para Fedora, con versiones registradas.
3. Dentro de cada invitado, al menos una de estas opciones de radio AP:
   - `mac80211_hwsim` cargado en el kernel del invitado con radios virtuales
     suficientes (por ejemplo dos radios para anunciar AP y escanear desde
     otra interfaz), o
   - un adaptador Wi-Fi USB compatible con modo AP pasado a la VM.
4. NetworkManager activo en el invitado y gestionando las interfaces Wi-Fi de
   prueba.
5. Capacidad de ejecutar el perfil de prueba con nombre y UUID únicos, sin
   tocar perfiles existentes del invitado ni el NetworkManager del host.

No se instalaron paquetes, módulos ni herramientas para cubrir estos puntos.

## 7. Límites y recomendaciones

- No implementar U1A-6 (flujo definitivo de contraseña WPA) basándose solo en
  análisis estático o mocks.
- La solución candidata sigue siendo un Keyfile privado de root (`0600` en
  directorio `0700`, escritura atómica) combinado con un futuro
  `/etc/proxy-manager/hotspot-profile.json` sin secretos que registre UUID,
  identidad y propiedades verificables del perfil. Antes de adoptarla debe
  demostrarse en VM real que:
  - NetworkManager lo carga y activa un AP real;
  - el perfil persiste al reiniciar NetworkManager;
  - la retirada no borra perfiles ajenos;
  - el secreto no aparece en argv, stdout/stderr, logs ni diagnósticos;
  - las colisiones y modificaciones externas se detectan y rechazan.
- `nmcli connection add ... wifi-sec.psk <pwd>` no es aceptable para U1A-6 por
  exposición en argv.
- `nmcli --ask` parece inapropiado para subprocesos no interactivos.
- `nmcli --passwd-file` solo está documentado para `connection up` en
  NetworkManager 1.58.1; su utilidad real para persistencia está sin validar.
- D-Bus queda como alternativa de mayor complejidad solo si Keyfile y
  `passwd-file` no resultan suficientes en las pruebas reales.
- No se creó `hotspot-profile.json` ni se modificó ningún archivo de
  producción, configuración, nftables, red o NetworkManager.
- No se creó commit porque el spike no pudo completar la validación real
  exigida. El único archivo añadido por esta unidad es este documento.
