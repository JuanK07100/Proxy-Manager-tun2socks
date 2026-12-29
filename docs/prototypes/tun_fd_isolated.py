#!/usr/bin/env python3
"""Alternativa A de Fase 0: TUN por descriptor heredado (fd://N).

Ejecutar dentro de un namespace desechable:
    unshare -Urn python3 docs/prototypes/tun_fd_isolated.py

No requiere privilegios en el host. Usa un TUN, una ruta /32 de prueba y un
servidor SOCKS5 local ficticio. El script rechaza la ejecución si no puede
verificar que los namespaces de red y usuario son distintos de los de PID 1.
"""
import fcntl
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000
TUN_NAME = "tunA"


def require_disposable_namespaces() -> bool:
    current = {}
    host = {}
    for kind, current_path, host_path in (
        ("net", "/proc/self/ns/net", "/proc/1/ns/net"),
        ("user", "/proc/self/ns/user", "/proc/1/ns/user"),
    ):
        for destination, path in ((current, current_path), (host, host_path)):
            try:
                st = os.stat(path)
            except OSError as exc:
                print(
                    f"ERROR: no se pudo consultar {path} para verificar el aislamiento: {exc}",
                    file=sys.stderr,
                )
                return False
            destination[kind] = (st.st_dev, st.st_ino)
    if current["net"] == host["net"]:
        print(
            "ERROR: namespace de red no aislado; usa unshare -Urn en un entorno desechable.",
            file=sys.stderr,
        )
        return False
    if current["user"] == host["user"]:
        print(
            "ERROR: namespace de usuario no aislado; usa unshare -Urn en un entorno desechable.",
            file=sys.stderr,
        )
        return False
    return True


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main() -> int:
    if not require_disposable_namespaces():
        return 3
    for tool in ("ip", "setpriv", "bash"):
        if shutil.which(tool) is None:
            print(f"FALTA herramienta: {tool}")
            return 2
    tun2socks = os.environ.get("TUN2SOCKS", "/usr/local/bin/tun2socks")
    if not Path(tun2socks).is_file():
        print(f"FALTA tun2socks: {tun2socks}")
        return 2

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    fd = os.open("/dev/net/tun", os.O_RDWR)
    ifr = struct.pack("16sH", TUN_NAME.encode(), IFF_TUN | IFF_NO_PI) + b"\x00" * 22
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    subprocess.run(["ip", "addr", "add", "198.18.0.1/15", "dev", TUN_NAME], check=True)
    subprocess.run(["ip", "link", "set", TUN_NAME, "up"], check=True)

    port = free_port()
    mock = subprocess.Popen(
        [sys.executable, str(Path(__file__).with_name("mock_socks5.py")), "127.0.0.1", str(port)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    proc = None
    try:
        time.sleep(0.3)
        os.set_inheritable(fd, True)
        cmd = [
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            tun2socks,
            "--device",
            f"fd://{fd}",
            "--proxy",
            f"socks5://127.0.0.1:{port}",
            "--loglevel",
            "warn",
        ]
        proc = subprocess.Popen(
            cmd,
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        # Cierra la copia del proceso actual: solo tun2socks conserva el fd.
        os.close(fd)
        fd = -1
        time.sleep(0.8)
        alive = proc.poll() is None
        present = subprocess.run(["ip", "link", "show", TUN_NAME], capture_output=True).returncode == 0

        subprocess.run(["ip", "route", "add", "1.1.1.1/32", "dev", TUN_NAME], check=True)
        subprocess.run(
            ["timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/80"],
            capture_output=True,
            check=False,
        )
        time.sleep(0.7)
        proc.terminate()
        proc.wait(timeout=3)
        present_after_exit = (
            subprocess.run(["ip", "link", "show", TUN_NAME], capture_output=True).returncode == 0
        )
        proc.stdout.close() if proc.stdout else None
        # Espera a que el mock registre eventos.
        time.sleep(0.2)
        mock.stdin.close()
        events = [line.strip() for line in (mock.stdout or []) if line.startswith("EVENT ")]
        mock.wait(timeout=3)

        ok = alive and present and not present_after_exit and any("request" in e for e in events)
        print(f"alive={alive} present_while_running={present} "
              f"present_after_tun2socks_exit={present_after_exit}")
        print(f"mock_events={events}")
        print("RESULTADO:", "OK" if ok else "FALLO")
        return 0 if ok else 1
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        if fd >= 0:
            os.close(fd)
        if mock.poll() is None:
            mock.terminate()
            mock.wait(timeout=3)


if __name__ == "__main__":
    raise SystemExit(main())
