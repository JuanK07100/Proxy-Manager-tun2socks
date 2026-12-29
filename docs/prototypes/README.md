# Prototipos aislados de Fase 0

Estos scripts son evidencia reproducible de los prototipos de Fase 0. **No
forman parte de la aplicación** y no deben ejecutarse como root sobre la red
real del host.

Todos deben ejecutarse dentro de un namespace de usuario y red desechable,
nunca directamente en el host:

```bash
unshare -Urn python3 docs/prototypes/tun_fd_isolated.py
unshare -Urn python3 docs/prototypes/tun_persistent_isolated.py
unshare -Urn python3 docs/prototypes/mock_socks5.py 127.0.0.1 1080
unshare -Urn python3 docs/prototypes/udp_probe_replies.py diff_addr 1081
```

Los dos prototipos TUN incluyen una barrera al inicio que comprueba que los
namespaces de red y usuario actuales son distintos de `/proc/1/ns/net` y
`/proc/1/ns/user`. Si los archivos no existen, no pueden consultarse o los
namespaces coinciden, el script termina antes de ejecutar comandos de red o
TUN. Por ello, si el sistema restringe la consulta de `/proc/1/ns/*` (por
ejemplo por Yama), el script se niega a ejecutarse de forma segura.

Requisitos observados en el entorno de Fase 0:

- Linux con namespaces de usuario y red habilitados.
- `ip` (iproute2), `setpriv` (util-linux), `python3`.
- `tun2socks` v2.7.0 en `/usr/local/bin/tun2socks` (o ruta indicada en la
  variable `TUN2SOCKS`).
- No requieren privilegios en el host ni modifican rutas, DNS, nftables o
  perfiles NetworkManager reales.

Uso y orden de los scripts auxiliares:

- `tun_fd_isolated.py` y `tun_persistent_isolated.py` inician automáticamente
  su propio `mock_socks5.py` dentro del mismo namespace; no requieren lanzarlo
  por separado.
- `mock_socks5.py` puede ejecutarse solo como servidor TCP local, por ejemplo
  con el comando aislado mostrado arriba. Permanece escuchando hasta que se
  cierra su entrada estándar (EOF) y cualquier cliente debe ejecutarse en el
  mismo namespace de red.
- `udp_probe_replies.py` debe estar en ejecución antes de lanzar la sonda
  `--internal-action probe-udp` contra su puerto. Servidor y sonda deben
  ejecutarse en el mismo namespace de red; si se usan invocaciones separadas
  de `unshare -Urn`, no comparten red. En un namespace de red nuevo, `lo`
  suele estar caído; hay que activarlo dentro del namespace antes de conectar
  a `127.0.0.1`. Orden aislado en una sola invocación:

```bash
unshare -Urn bash -c '
  ip link set lo up
  python3 docs/prototypes/udp_probe_replies.py diff_addr 1081 &
  server_pid=$!
  sleep 0.2
  ./target/release/proxy-manager --internal-action probe-udp 127.0.0.1 1081
  result=$?
  kill "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  exit "$result"
'
```

Scripts incluidos:

- `mock_socks5.py`: servidor SOCKS5 TCP mínimo sin autenticación. Registra
  saludo y petición `CONNECT` para comprobar que el tráfico llegó desde
  `tun2socks`.
- `tun_fd_isolated.py`: alternativa A. Un proceso con privilegios dentro del
  namespace crea `/dev/net/tun` y pasa el descriptor a `tun2socks`
  (`--device fd://N`) ejecutado sin capacidades. Comprueba que el dispositivo
  desaparece cuando termina `tun2socks`.
- `tun_persistent_isolated.py`: alternativa B. Crea un TUN persistente con
  propietario no privilegiado y arranca `tun2socks --device <nombre>` sin
  capacidades. Comprueba que el dispositivo persiste tras la salida de
  `tun2socks` hasta su borrado explícito.
- `udp_probe_replies.py`: servidor SOCKS5 falso con respuestas configurables
  para `UDP ASSOCIATE` (`diff_addr`, `same_addr_diff_port`, `refused`,
  `badrep`, `domain`, `ipv6`). Se usó para comprobar que
  `--internal-action probe-udp` no valida la dirección/puerto de retorno.

Los scripts usan únicamente datos ficticios y puertos locales; no contienen
credenciales reales ni rutas personales.

Limitaciones: estos prototipos no demuestran ausencia total de fugas en una
red real ni sustituyen pruebas en máquina virtual o host aislado. El detalle de
resultados y limitaciones está en `docs/FASE_0_INFORME.md`.
