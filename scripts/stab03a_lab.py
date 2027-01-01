#!/usr/bin/env python3
"""STAB-03A: laboratorio aislado de componentes de red en netns de usuario.

Uso: python3 scripts/stab03a_lab.py
El proceso exterior solo se re-ejecuta con `unshare --user --map-root-user --net`.
Todas las operaciones que modifican red se ejecutan dentro del namespace hijo.
"""

import argparse
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

TEST_TUN = "stab03atun0"
TEST_TUN2 = "stab03atun1"
TEST_DUMMY = "stab03adummy0"
TEST_TABLE = "stab03a_guard"
TEST_DEST_IP = "203.0.113.10"
TEST_DEST_PORT = 80
TEST_UDP_DEST_IP = "203.0.113.11"
TEST_UDP_DEST_PORT = 5353
BASE = os.path.dirname(os.path.abspath(__file__))


class Labs:
    def __init__(self):
        self.results = []
        self.processes = []
        self.cleanup_errors = []

    def record(self, name, status, detail=""):
        self.results.append((name, status, detail))
        print(f"[{status}] {name}: {detail}")

    def run(self, args, timeout=15, check=False):
        try:
            p = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
            )
            if check and p.returncode != 0:
                raise RuntimeError(f"{' '.join(args)} -> {p.returncode}: {p.stdout.strip()}")
            return p.returncode, p.stdout
        except subprocess.TimeoutExpired as e:
            return 124, f"timeout: {e}"

    def ns_id(self, pid="self"):
        return os.readlink(f"/proc/{pid}/ns/net")

    def cleanup(self):
        # Detener procesos auxiliares primero.
        for proc in list(self.processes):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except Exception as e:
                        self.cleanup_errors.append(f"proceso no terminado: {e}")
        self.processes.clear()
        # Retirar recursos exclusivos de las pruebas; nunca flush ruleset.
        for cmd in (
            ["ip", "link", "del", TEST_TUN2],
            ["ip", "link", "del", TEST_TUN],
            ["ip", "link", "del", TEST_DUMMY],
        ):
            self.run(cmd, timeout=5)
        self.run(["nft", "delete", "table", "inet", TEST_TABLE], timeout=5)
        # Verificar que no quedan recursos propios.
        rc, out = self.run(["ip", "-o", "link", "show"], timeout=5)
        if rc == 0:
            for n in (TEST_TUN, TEST_TUN2, TEST_DUMMY):
                if f": {n}:" in out or f": {n}@" in out:
                    self.cleanup_errors.append(f"interfaz residual {n}")
        rc, out = self.run(["nft", "list", "tables"], timeout=5)
        if rc == 0 and f"table inet {TEST_TABLE}" in out:
            self.cleanup_errors.append(f"tabla residual {TEST_TABLE}")
        if self.cleanup_errors:
            return False
        return True


def parse_socks_port(request):
    atyp = request[0]
    if atyp == 1:
        addr = socket.inet_ntoa(request[1:5])
        port = struct.unpack("!H", request[5:7])[0]
        return addr, port
    if atyp == 3:
        ln = request[1]
        addr = request[2 : 2 + ln].decode("ascii", "replace")
        port = struct.unpack("!H", request[2 + ln : 4 + ln])[0]
        return addr, port
    if atyp == 4:
        addr = socket.inet_ntop(socket.AF_INET6, request[1:17])
        port = struct.unpack("!H", request[17:19])[0]
        return addr, port
    raise ValueError(f"atyp inesperado {atyp}")


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("EOF")
        buf += chunk
    return buf


def run_mock_socks5(server_sock, estado, stop_event):
    server_sock.settimeout(0.5)
    while not stop_event.is_set():
        try:
            conn, _ = server_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            conn.settimeout(5)
            ver_n = recv_exact(conn, 2)
            if ver_n[0] != 5:
                raise ValueError("version socks invalida")
            recv_exact(conn, ver_n[1])
            conn.sendall(b"\x05\x00")
            head = recv_exact(conn, 4)
            if head[0] != 5 or head[1] != 1:
                raise ValueError("solo CONNECT en mock TCP")
            atyp = head[3]
            if atyp == 1:
                addr_port = recv_exact(conn, 4 + 2)
            elif atyp == 3:
                ln = recv_exact(conn, 1)[0]
                addr_port = recv_exact(conn, ln + 2)
            elif atyp == 4:
                addr_port = recv_exact(conn, 16 + 2)
            else:
                raise ValueError(f"atyp invalido {atyp}")
            destino = parse_socks_port(bytes([atyp]) + addr_port)
            estado["requests"].append(destino)
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            dato = recv_exact(conn, 4)
            estado["payload_recibido"] = dato
            conn.sendall(b"PONG")
        except Exception as e:
            estado["errores"].append(str(e))
        finally:
            try:
                conn.close()
            except Exception:
                pass


def test_isolation(lab, outer_ns, inner_ns):
    if outer_ns == inner_ns:
        lab.record("aislamiento", "FAIL", "namespace de red interno igual al exterior")
        return False
    inside = os.readlink("/proc/self/ns/net")
    if inside != inner_ns:
        lab.record("aislamiento", "FAIL", f"ns inesperado {inside} != {inner_ns}")
        return False
    rc, out = lab.run(["readlink", "/proc/self/ns/net"], timeout=5)
    if rc != 0 or out.strip() != inner_ns:
        lab.record("aislamiento", "FAIL", f"proceso hijo no hereda netns: rc={rc} out={out.strip()!r}")
        return False
    rc, out = lab.run(["ip", "-o", "link", "show"], timeout=5)
    if rc != 0:
        lab.record("aislamiento", "FAIL", f"no se pudo consultar ip link: {out.strip()}")
        return False
    # En un namespace nuevo no deben existir interfaces del host; solo lo (y quizá sit).
    nombres = []
    for line in out.splitlines():
        if line.strip():
            partes = line.split(":", 2)
            nombres.append(partes[1].strip().split("@")[0])
    if any(n not in ("lo", "sit0") for n in nombres):
        lab.record("aislamiento", "FAIL", f"interfaces inesperadas en netns: {nombres}")
        return False
    lab.record("aislamiento", "PASS", f"netns exterior {outer_ns} != interior {inner_ns}; interfaces={nombres}")
    return True


def test_tun(lab):
    rc, out = lab.run(["ip", "tuntap", "add", "dev", TEST_TUN, "mode", "tun"], timeout=5)
    if rc != 0:
        lab.record("tun", "BLOCKED", f"no se pudo crear TUN: {out.strip()}")
        return
    rc, out = lab.run(["ip", "link", "show", TEST_TUN], timeout=5)
    if rc != 0 or TEST_TUN not in out:
        lab.record("tun", "FAIL", "TUN no aparece tras crearla")
        return
    rc_up, out_up = lab.run(["ip", "link", "set", TEST_TUN, "up"], timeout=5)
    rc_addr, out_addr = lab.run(["ip", "addr", "add", "198.18.0.1/30", "dev", TEST_TUN], timeout=5)
    if rc_up != 0 or rc_addr != 0:
        lab.record("tun", "FAIL", f"configuracion TUN fallo: up={out_up.strip()} addr={out_addr.strip()}")
        return
    rc, out = lab.run(["ip", "-o", "link", "show", TEST_TUN], timeout=5)
    if rc != 0 or "POINTOPOINT" not in out:
        lab.record("tun", "FAIL", f"propiedades TUN inesperadas: {out.strip()}")
        return
    rc, out_del = lab.run(["ip", "link", "del", TEST_TUN], timeout=5)
    rc2, _ = lab.run(["ip", "link", "show", TEST_TUN], timeout=5)
    if rc != 0 or rc2 == 0:
        lab.record("tun", "FAIL", f"no se pudo confirmar eliminacion de TUN: {out_del.strip()}")
        return
    lab.record("tun", "PASS", "creacion, inspeccion, UP, direccion y eliminacion verificadas")


def test_routes(lab):
    rc, out = lab.run(["ip", "link", "set", "lo", "up"], timeout=5)
    if rc != 0:
        lab.record("rutas", "FAIL", f"no se pudo levantar lo: {out.strip()}")
        return
    rc, out = lab.run(["ip", "link", "add", TEST_DUMMY, "type", "dummy"], timeout=5)
    if rc != 0:
        lab.record("rutas", "BLOCKED", f"no se pudo crear dummy: {out.strip()}")
        return
    rc, out = lab.run(["ip", "link", "set", TEST_DUMMY, "up"], timeout=5)
    rc2, out2 = lab.run(["ip", "addr", "add", "192.0.2.1/24", "dev", TEST_DUMMY], timeout=5)
    if rc != 0 or rc2 != 0:
        lab.record("rutas", "FAIL", f"no se pudo configurar dummy: {out.strip()} {out2.strip()}")
        return
    rc, out = lab.run(["ip", "route", "add", "192.0.2.2/32", "dev", TEST_DUMMY], timeout=5)
    if rc != 0:
        lab.record("rutas", "FAIL", f"no se pudo anadir ruta: {out.strip()}")
        return
    rc, out = lab.run(["ip", "route", "get", "192.0.2.2"], timeout=5)
    if rc != 0 or f"dev {TEST_DUMMY}" not in out:
        lab.record("rutas", "FAIL", f"ruta get no selecciona {TEST_DUMMY}: {out.strip()}")
        return
    rc, out = lab.run(["ip", "route", "del", "192.0.2.2/32"], timeout=5)
    rc2, out2 = lab.run(["ip", "route", "show", "192.0.2.2"], timeout=5)
    if rc != 0 or (rc2 == 0 and out2.strip()):
        lab.record("rutas", "FAIL", f"ruta residual tras delete: {out.strip()} {out2.strip()}")
        return
    lab.record("rutas", "PASS", "interfaz dummy, direccion, alta/consulta/seleccion/borrado de ruta verificados")


def test_nft(lab):
    rc, out = lab.run(["nft", "add", "table", "inet", TEST_TABLE], timeout=5)
    if rc != 0:
        lab.record("nftables", "BLOCKED", f"no se pudo crear tabla: {out.strip()}")
        return
    rc, out = lab.run(
        ["nft", "add", "chain", "inet", TEST_TABLE, "stab03a_input",
         "{", "type", "filter", "hook", "input", "priority", "0", ";", "policy", "accept", ";", "}"],
        timeout=5,
    )
    if rc != 0:
        lab.record("nftables", "FAIL", f"no se pudo crear cadena: {out.strip()}")
        return
    rc, out = lab.run(
        ["nft", "add", "rule", "inet", TEST_TABLE, "stab03a_input", "iifname", "lo", "accept"],
        timeout=5,
    )
    if rc != 0:
        lab.record("nftables", "FAIL", f"no se pudo crear regla: {out.strip()}")
        return
    rc, out = lab.run(["nft", "list", "table", "inet", TEST_TABLE], timeout=5)
    if rc != 0 or "stab03a_input" not in out or "iifname" not in out or 'policy accept' not in out:
        lab.record("nftables", "FAIL", f"inspeccion inesperada: {out.strip()}")
        return
    rc, out = lab.run(["nft", "delete", "table", "inet", TEST_TABLE], timeout=5)
    rc2, out2 = lab.run(["nft", "list", "table", "inet", TEST_TABLE], timeout=5)
    if rc != 0 or (rc2 == 0 and TEST_TABLE in out2):
        lab.record("nftables", "FAIL", f"tabla residual tras delete: {out.strip()} {out2.strip()}")
        return
    lab.record("nftables", "PASS", "tabla/cadena/regla creadas, inspeccionadas y tabla eliminada")


def test_tun2socks_tcp(lab):
    if not shutil.which("tun2socks"):
        lab.record("tun2socks_tcp", "SKIP", "tun2socks no disponible")
        return
    rc, out = lab.run(["ip", "tuntap", "add", "dev", TEST_TUN2, "mode", "tun"], timeout=5)
    if rc != 0:
        lab.record("tun2socks_tcp", "BLOCKED", f"no se pudo crear TUN: {out.strip()}")
        return
    rc, out = lab.run(["ip", "link", "set", TEST_TUN2, "mtu", "1500", "up"], timeout=5)
    if rc != 0:
        lab.record("tun2socks_tcp", "FAIL", f"no se pudo levantar TUN: {out.strip()}")
        return
    rc, out = lab.run(["ip", "addr", "add", "198.18.0.1/30", "dev", TEST_TUN2], timeout=5)
    if rc != 0:
        lab.record("tun2socks_tcp", "FAIL", f"no se pudo asignar IP a TUN: {out.strip()}")
        return
    rc, out = lab.run(
        ["ip", "route", "add", f"{TEST_DEST_IP}/32", "dev", TEST_TUN2],
        timeout=5,
    )
    if rc != 0:
        lab.record("tun2socks_tcp", "FAIL", f"no se pudo crear ruta de prueba: {out.strip()}")
        return
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
    port = server.getsockname()[1]
    estado = {"requests": [], "payload_recibido": b"", "errores": []}
    stop = threading.Event()
    th = threading.Thread(target=run_mock_socks5, args=(server, estado, stop), daemon=True)
    th.start()
    cmd = [
        "tun2socks",
        "--device",
        TEST_TUN2,
        "--proxy",
        f"socks5://127.0.0.1:{port}",
        "--interface",
        "lo",
        "--loglevel",
        "warn",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lab.processes.append(proc)
    try:
        time.sleep(0.8)
        if proc.poll() is not None:
            out_p = proc.stdout.read() if proc.stdout else ""
            lab.record("tun2socks_tcp", "FAIL", f"tun2socks termino al iniciar: rc={proc.returncode} {out_p.strip()[:200]}")
            return
        resultado_cliente = {"recibido": b"", "error": None}
        def cliente():
            try:
                s = socket.create_connection((TEST_DEST_IP, TEST_DEST_PORT), timeout=5)
                s.settimeout(5)
                s.sendall(b"PING")
                resultado_cliente["recibido"] = s.recv(16)
                s.close()
            except Exception as e:
                resultado_cliente["error"] = str(e)
        ct = threading.Thread(target=cliente, daemon=True)
        ct.start()
        ct.join(timeout=8)
        stop.set()
        try:
            server.close()
        except Exception:
            pass
        if ct.is_alive():
            lab.record("tun2socks_tcp", "FAIL", "cliente TCP bloqueado/timeout")
            return
        if resultado_cliente["error"]:
            lab.record("tun2socks_tcp", "FAIL", f"cliente TCP error: {resultado_cliente['error']}; socks={estado}")
            return
        if estado["payload_recibido"] != b"PING" or resultado_cliente["recibido"] != b"PONG":
            lab.record("tun2socks_tcp", "FAIL", f"datos incorrectos: socks={estado} cliente={resultado_cliente}")
            return
        if not any(d[0] == TEST_DEST_IP and d[1] == TEST_DEST_PORT for d in estado["requests"]):
            lab.record("tun2socks_tcp", "FAIL", f"destino SOCKS inesperado: {estado['requests']}")
            return
        if estado["errores"]:
            lab.record("tun2socks_tcp", "FAIL", f"errores mock SOCKS: {estado['errores']}")
            return
        lab.record("tun2socks_tcp", "PASS", f"tun2socks 2.7.0 + TUN + SOCKS5 local + TCP PING/PONG (destino {TEST_DEST_IP}:{TEST_DEST_PORT})")
    finally:
        stop.set()
        try:
            server.close()
        except Exception:
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if proc.poll() is None:
            lab.cleanup_errors.append("tun2socks no termino")
        lab.run(["ip", "route", "del", f"{TEST_DEST_IP}/32"], timeout=5)
        lab.run(["ip", "link", "del", TEST_TUN2], timeout=5)


def test_udp(lab):
    lab.record(
        "tun2socks_udp",
        "SKIP",
        "UDP ASSOCIATE real no implementado en STAB-03A; pendiente de prueba acotada especifica",
    )


def inner(lab, outer_ns):
    inner_ns = lab.ns_id()
    ok_isolation = test_isolation(lab, outer_ns, inner_ns)
    if not ok_isolation:
        print("Aislamiento no demostrado; se cancelan todas las pruebas de red.")
        return 2
    try:
        test_tun(lab)
        test_routes(lab)
        test_nft(lab)
        test_tun2socks_tcp(lab)
        test_udp(lab)
    finally:
        limpio = lab.cleanup()
        if limpio:
            lab.record("limpieza", "PASS", "sin interfaces, tablas ni procesos auxiliares residuales")
        else:
            lab.record("limpieza", "FAIL", "; ".join(lab.cleanup_errors))
    fails = [r for r in lab.results if r[1] == "FAIL"]
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inner", action="store_true")
    ap.add_argument("--outer-ns", default="")
    args = ap.parse_args()
    if not args.inner:
        outer_ns = os.readlink("/proc/self/ns/net")
        if not shutil.which("unshare"):
            print("[BLOCKED] unshare no disponible; no se ejecuta el laboratorio.")
            return 2
        cmd = [
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            sys.executable,
            os.path.abspath(__file__),
            "--inner",
            "--outer-ns",
            outer_ns,
        ]
        p = subprocess.run(cmd)
        return p.returncode
    return inner(Labs(), args.outer_ns)


if __name__ == "__main__":
    sys.exit(main())
