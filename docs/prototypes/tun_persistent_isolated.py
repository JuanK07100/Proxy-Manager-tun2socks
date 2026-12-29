#!/usr/bin/env python3
"""Alternativa B de Fase 0: TUN persistente con propietario no privilegiado.

Ejecutar dentro de un namespace desechable:
    unshare -Urn python3 docs/prototypes/tun_persistent_isolated.py

No requiere privilegios en el host. El TUN pertenece al uid 0 del namespace
(mapeado al usuario que ejecuta unshare) y se elimina explícitamente al final.
El script rechaza la ejecución si no puede verificar que los namespaces de
red y usuario son distintos de los de PID 1.
"""
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

TUN_NAME = "tunB"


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
    create = subprocess.run(
        ["ip", "tuntap", "add", "dev", TUN_NAME, "mode", "tun", "user", "root"],
        capture_output=True,
        text=True,
    )
    if create.returncode != 0:
        print("FALLO al crear TUN persistente:", create.stderr.strip())
        return 1
    proc = None
    mock = None
    try:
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
        time.sleep(0.3)
        cmd = [
            "setpriv",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            tun2socks,
            "--device",
            TUN_NAME,
            "--proxy",
            f"socks5://127.0.0.1:{port}",
            "--loglevel",
            "warn",
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        time.sleep(0.8)
        alive = proc.poll() is None
        caps = ""
        try:
            for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                if line.startswith(("CapEff:", "CapPrm:")):
                    caps += line + " "
        except OSError:
            pass
        subprocess.run(["ip", "route", "add", "1.1.1.1/32", "dev", TUN_NAME], check=True)
        subprocess.run(
            ["timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/80"],
            capture_output=True,
            check=False,
        )
        time.sleep(0.7)
        alive_after = proc.poll() is None
        proc.terminate()
        proc.wait(timeout=3)
        present_after_exit = (
            subprocess.run(["ip", "link", "show", TUN_NAME], capture_output=True).returncode == 0
        )
        time.sleep(0.2)
        mock.stdin.close()
        events = [line.strip() for line in (mock.stdout or []) if line.startswith("EVENT ")]
        mock.wait(timeout=3)
        deleted = subprocess.run(
            ["ip", "tuntap", "del", "dev", TUN_NAME, "mode", "tun"], capture_output=True
        ).returncode == 0
        present_after_delete = (
            subprocess.run(["ip", "link", "show", TUN_NAME], capture_output=True).returncode == 0
        )
        ok = (
            alive
            and alive_after
            and present_after_exit
            and deleted
            and not present_after_delete
            and any("request" in e for e in events)
        )
        print(f"alive={alive} alive_after_traffic={alive_after} caps={caps.strip()}")
        print(f"present_after_tun2socks_exit={present_after_exit} "
              f"deleted={deleted} present_after_delete={present_after_delete}")
        print(f"mock_events={events}")
        print("RESULTADO:", "OK" if ok else "FALLO")
        return 0 if ok else 1
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
        if mock is not None and mock.poll() is None:
            mock.terminate()
            mock.wait(timeout=3)
        subprocess.run(
            ["ip", "tuntap", "del", "dev", TUN_NAME, "mode", "tun"], capture_output=True
        )


if __name__ == "__main__":
    raise SystemExit(main())
