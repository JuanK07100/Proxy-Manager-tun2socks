#!/usr/bin/env python3
"""STAB-03B: validacion aislada de UDP SOCKS5/tun2socks y kill switch real.

Uso: python3 scripts/stab03b_udp_lab.py
Se re-ejecuta dentro de un namespace de usuario+red con unshare.
"""
import argparse
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE = os.path.join(ROOT, "target", "debug", "examples", "stab03b_probe")
TEST_IP_TCP = "203.0.113.10"
TEST_IP_UDP = "203.0.113.11"
TEST_PORT_UDP = 5353
TEST_PORT_TCP = 80
TABLE = "stab03b_guard"
PROXY_IP = "192.0.2.2"
PROXY_PORT = 1080


class Lab:
    def __init__(self):
        self.results = []
        self.tuns = []
        self.procs = []
        self.cleanup_errors = []

    def rec(self, name, status, detail=""):
        self.results.append((name, status, detail))
        print(f"[{status}] {name}: {detail}")

    def run(self, args, timeout=10, input_text=None):
        try:
            p = subprocess.run(args, input=input_text, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=timeout)
            return p.returncode, p.stdout
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        except Exception as e:
            return 127, str(e)

    def nsid(self):
        return os.readlink("/proc/self/ns/net")

    def add_tun(self, name):
        rc, out = self.run(["ip", "tuntap", "add", "dev", name, "mode", "tun"])
        if rc != 0:
            return False, out
        self.tuns.append(name)
        self.run(["ip", "link", "set", name, "mtu", "1500", "up"])
        rc, out = self.run(["ip", "addr", "add", "198.18.0.1/30", "dev", name])
        return rc == 0, out

    def stop_proc(self, proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if proc in self.procs:
            self.procs.remove(proc)
        if proc.poll() is None:
            self.cleanup_errors.append(f"prozesso {proc.pid} no termino")

    def cleanup(self):
        for p in list(self.procs):
            self.stop_proc(p)
        for t in list(self.tuns):
            self.run(["ip", "link", "del", t])
        self.tuns.clear()
        for r in (["ip", "route", "del", f"{TEST_IP_TCP}/32"],
                  ["ip", "route", "del", f"{TEST_IP_UDP}/32"],
                  ["ip", "route", "del", "198.51.100.0/24"],
                  ["ip", "link", "del", "stab03bup"]):
            self.run(r)
        self.run(["nft", "delete", "table", "inet", TABLE])
        rc, out = self.run(["ip", "-o", "link", "show"])
        if rc == 0:
            for n in self.tuns + ["stab03bup"]:
                if f": {n}:" in out:
                    self.cleanup_errors.append(f"interfaz residual {n}")
        rc, out = self.run(["nft", "list", "tables"])
        if rc == 0 and f"table inet {TABLE}" in out:
            self.cleanup_errors.append(f"tabla residual {TABLE}")
        return not self.cleanup_errors


def recv_exact(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x:
            raise EOFError("EOF")
        b += x
    return b


class MockSocks:
    """Servidor SOCKS5 local con modos compatible/udp_tcp_only/indeterminate."""
    def __init__(self, mode, echo_port=None, auth=None):
        self.mode = mode
        self.echo_port = echo_port
        self.auth = auth  # (user, pass) o None
        self.state = {"requests": [], "udp_requests": [], "auth_ok": False,
                      "control_open": False, "relay_seen": False, "errors": []}
        self.stop = threading.Event()
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(8)
        self.port = self.tcp.getsockname()[1]
        self.udp_sockets = []
        self.threads = []
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        self.threads.append(t)

    def _accept_loop(self):
        self.tcp.settimeout(0.3)
        while not self.stop.is_set():
            try:
                c, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            th = threading.Thread(target=self._handle, args=(c,), daemon=True)
            th.start()
            self.threads.append(th)

    def _echo_forward(self, payload):
        # El echo local vive en 127.0.0.1; nunca sale por TUN.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.sendto(payload, ("127.0.0.1", self.echo_port))
            return s.recvfrom(2048)[0]
        finally:
            s.close()

    def _udp_relay(self, relay, assoc_state):
        relay.settimeout(0.3)
        while not self.stop.is_set():
            try:
                data, client = relay.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 4:
                assoc_state["errors"].append("datagrama demasiado corto")
                continue
            if data[0:2] != b"\x00\x00" or data[2] != 0:
                assoc_state["errors"].append("RSV/FRAG invalido")
                continue
            atyp = data[3]
            off = 4
            if atyp == 1:
                dst = socket.inet_ntoa(data[off:off + 4]); off += 4
            elif atyp == 3:
                ln = data[off]; off += 1
                dst = data[off:off + ln].decode("ascii", "replace"); off += ln
            elif atyp == 4:
                dst = socket.inet_ntop(socket.AF_INET6, data[off:off + 16]); off += 16
            else:
                assoc_state["errors"].append(f"ATYP invalido {atyp}")
                continue
            if off + 2 > len(data):
                assoc_state["errors"].append("puerto truncado")
                continue
            port = struct.unpack("!H", data[off:off + 2])[0]; off += 2
            payload = data[off:]
            assoc_state["relay_seen"] = True
            assoc_state["udp_requests"].append((dst, port, payload))
            try:
                resp = self._echo_forward(payload)
            except Exception as e:
                assoc_state["errors"].append(f"echo: {e}")
                continue
            # Respuesta con el mismo destino original en el encabezado UDP.
            hdr = data[:off]
            relay.sendto(hdr + resp, client)

    def _handle(self, c):
        try:
            c.settimeout(5)
            ver_n = recv_exact(c, 2)
            methods = recv_exact(c, ver_n[1])
            if self.mode == "indeterminate":
                # Negociacion correcta, luego UDP ASSOCIATE incompleto.
                c.sendall(b"\x05\x00")
            else:
                if self.auth:
                    if 2 not in methods:
                        c.sendall(b"\x05\xff"); return
                    c.sendall(b"\x05\x02")
                    ah = recv_exact(c, 2)
                    if ah[0] != 1:
                        c.sendall(b"\x01\x01"); return
                    u = recv_exact(c, ah[1]).decode()
                    pl = recv_exact(c, 1)[0]
                    p = recv_exact(c, pl).decode()
                    if (u, p) != self.auth:
                        c.sendall(b"\x01\x01"); return
                    self.state["auth_ok"] = True
                    c.sendall(b"\x01\x00")
                else:
                    if 0 not in methods:
                        c.sendall(b"\x05\xff"); return
                    c.sendall(b"\x05\x00")
            head = recv_exact(c, 4)
            if head[0] != 5:
                raise ValueError("version invalida")
            cmd, atyp = head[1], head[3]
            if atyp == 1:
                addr_raw = recv_exact(c, 4); addr = socket.inet_ntoa(addr_raw)
            elif atyp == 3:
                ln = recv_exact(c, 1)[0]
                addr_raw = recv_exact(c, ln + 2)
                addr = addr_raw[:ln].decode("ascii", "replace")
            elif atyp == 4:
                addr_raw = recv_exact(c, 18)
                addr = socket.inet_ntop(socket.AF_INET6, addr_raw[:16])
            else:
                raise ValueError("atyp invalido")
            if atyp in (1, 4):
                # addr_raw incluye direccion + puerto
                port = struct.unpack("!H", addr_raw[-2:])[0]
            else:
                port = struct.unpack("!H", addr_raw[-2:])[0]
            if cmd == 1:
                self.state["requests"].append((addr, port))
                if self.mode == "indeterminate":
                    c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"); return
                c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                try:
                    data = c.recv(16)
                    if data:
                        c.sendall(b"PONG")
                except Exception:
                    pass
                return
            if cmd == 3:
                if self.mode == "tcp_only":
                    c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                if self.mode == "indeterminate":
                    c.sendall(b"\x05\x00\x00")
                    return
                if self.echo_port is None:
                    c.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"); return
                relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay.bind(("127.0.0.1", 0))
                rport = relay.getsockname()[1]
                self.udp_sockets.append(relay)
                assoc = dict(self.state)
                assoc["udp_requests"] = self.state["udp_requests"]
                assoc["relay_seen"] = False
                self.state["assoc"] = assoc
                c.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", rport))
                th = threading.Thread(target=self._udp_relay, args=(relay, self.state), daemon=True)
                th.start()
                self.state["control_open"] = True
                # Mantener el canal de control abierto mientras viva la asociacion.
                c.settimeout(0.3)
                while not self.stop.is_set():
                    try:
                        b = c.recv(1)
                        if not b:
                            break
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                self.state["control_open"] = False
        except Exception as e:
            self.state["errors"].append(str(e))
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.stop.set()
        try:
            self.tcp.close()
        except Exception:
            pass
        for s in self.udp_sockets:
            try:
                s.close()
            except Exception:
                pass
        for t in self.threads:
            t.join(timeout=1)


class EchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.received = []
        self.stop = threading.Event()
        self.th = threading.Thread(target=self._loop, daemon=True)
        self.th.start()

    def _loop(self):
        self.sock.settimeout(0.3)
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            self.received.append(data)
            self.sock.sendto(data, addr)

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.th.join(timeout=1)


def start_tun2socks(lab, tun, port):
    cmd = ["tun2socks", "--device", tun, "--proxy", f"socks5://127.0.0.1:{port}",
           "--interface", "lo", "--loglevel", "warn"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lab.procs.append(p)
    time.sleep(0.8)
    if p.poll() is not None:
        out = p.stdout.read() if p.stdout else ""
        return None, out
    return p, ""


def probe(lab, mode, port, auth=None):
    args = [PROBE, mode, "127.0.0.1", str(port)]
    if auth:
        args += [auth[0], auth[1]]
    rc, out = lab.run(args, timeout=10)
    return rc, out.strip()


def test_compatible(lab):
    echo = EchoServer()
    srv = MockSocks("compatible", echo.port)
    tun = "stab03btunA"
    ok, out = lab.add_tun(tun)
    if not ok:
        lab.rec("reb_udp_compatible", "BLOCKED", f"TUN: {out}")
        srv.close(); echo.close(); return
    lab.run(["ip", "route", "add", f"{TEST_IP_UDP}/32", "dev", tun])
    lab.run(["ip", "route", "add", f"{TEST_IP_TCP}/32", "dev", tun])
    rc, pr = probe(lab, "udp", srv.port)
    if rc != 0 or pr != "OK_TRUE":
        lab.rec("probar_proxy_udp_compatible", "FAIL", f"rc={rc} out={pr}")
    else:
        lab.rec("probar_proxy_udp_compatible", "PASS", "Ok(true)")
    # Prueba con autenticacion usuario/password contra otro servidor.
    srv_auth = MockSocks("compatible", echo.port, auth=("stab03buser", "stab03bpass"))
    rc_a, pr_a = probe(lab, "udp", srv_auth.port, auth=("stab03buser", "stab03bpass"))
    if rc_a == 0 and pr_a == "OK_TRUE":
        lab.rec("probar_proxy_udp_auth", "PASS", "Ok(true) con autenticacion")
    else:
        lab.rec("probar_proxy_udp_auth", "FAIL", f"rc={rc_a} out={pr_a}")
    srv_auth.close()
    p, err = start_tun2socks(lab, tun, srv.port)
    if p is None:
        lab.rec("tun2socks_udp_compatible", "FAIL", f"tun2socks termino: {err.strip()[:200]}")
        srv.close(); echo.close(); return
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(4)
        recibidos = []
        for i, payload in enumerate((b"udp-one", b"udp-two", b"udp-three")):
            sock.sendto(payload, (TEST_IP_UDP, TEST_PORT_UDP))
            data, _ = sock.recvfrom(2048)
            recibidos.append(data)
        sock.close()
        if recibidos != [b"udp-one", b"udp-two", b"udp-three"]:
            lab.rec("tun2socks_udp_compatible", "FAIL", f"respuestas inesperadas: {recibidos}")
        elif echo.received != [b"udp-one", b"udp-two", b"udp-three"]:
            lab.rec("tun2socks_udp_compatible", "FAIL", f"echo inesperado: {echo.received}")
        elif len([r for r in srv.state["udp_requests"] if r[0] == TEST_IP_UDP and r[1] == TEST_PORT_UDP]) < 3:
            lab.rec("tun2socks_udp_compatible", "FAIL", f"relay no vio datagramas: {srv.state}")
        elif srv.state["errors"]:
            lab.rec("tun2socks_udp_compatible", "FAIL", f"errores servidor: {srv.state['errors']}")
        elif not srv.state.get("control_open"):
            lab.rec("tun2socks_udp_compatible", "FAIL", "canal de control cerrado durante intercambio UDP")
        else:
            lab.rec("tun2socks_udp_compatible", "PASS",
                    "3 datagramas ida/vuelta por TUN->tun2socks->SOCKS5 UDP ASSOCIATE->relay->echo; control abierto")
    except Exception as e:
        lab.rec("tun2socks_udp_compatible", "FAIL", f"UDP cliente: {e}")
    finally:
        lab.stop_proc(p)
        srv.close(); echo.close()
        lab.run(["ip", "route", "del", f"{TEST_IP_UDP}/32"])
        lab.run(["ip", "route", "del", f"{TEST_IP_TCP}/32"])
        lab.run(["ip", "link", "del", tun])
        if tun in lab.tuns: lab.tuns.remove(tun)


def test_tcp_only(lab):
    srv = MockSocks("tcp_only")
    tun = "stab03btunB"
    ok, out = lab.add_tun(tun)
    if not ok:
        lab.rec("reb_tcp_only", "BLOCKED", f"TUN: {out}")
        srv.close(); return
    lab.run(["ip", "route", "add", f"{TEST_IP_UDP}/32", "dev", tun])
    lab.run(["ip", "route", "add", f"{TEST_IP_TCP}/32", "dev", tun])
    rc, t = probe(lab, "tcp", srv.port)
    if rc == 0 and t == "OK_TRUE":
        lab.rec("probar_proxy_tcp_tcp_only", "PASS", "TCP disponible")
    else:
        lab.rec("probar_proxy_tcp_tcp_only", "FAIL", f"rc={rc} out={t}")
    rc, u = probe(lab, "udp", srv.port)
    if rc == 0 and u == "OK_FALSE":
        lab.rec("probar_proxy_udp_tcp_only", "PASS", "rechazo explicito REP=0x07 -> Ok(false)")
    else:
        lab.rec("probar_proxy_udp_tcp_only", "FAIL", f"rc={rc} out={u}")
    p, err = start_tun2socks(lab, tun, srv.port)
    if p is None:
        lab.rec("tun2socks_tcp_only", "FAIL", f"tun2socks termino: {err.strip()[:200]}")
        srv.close(); return
    try:
        s = socket.create_connection((TEST_IP_TCP, TEST_PORT_TCP), timeout=4)
        s.settimeout(4)
        s.sendall(b"PING")
        resp = s.recv(16)
        s.close()
        if resp == b"PONG":
            lab.rec("tun2socks_tcp_en_tcp_only", "PASS", "TCP PING/PONG operativo")
        else:
            lab.rec("tun2socks_tcp_en_tcp_only", "FAIL", f"TCP respuesta {resp!r}")
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        us.settimeout(1.5)
        us.sendto(b"udp-no-debe-pasar", (TEST_IP_UDP, TEST_PORT_UDP))
        try:
            data, _ = us.recvfrom(2048)
            lab.rec("tun2socks_udp_en_tcp_only", "FAIL", f"UDP recibio respuesta inesperada {data!r}")
        except socket.timeout:
            lab.rec("tun2socks_udp_en_tcp_only", "PASS", "UDP sin respuesta (timeout controlado)")
        us.close()
    except Exception as e:
        lab.rec("tun2socks_tcp_only", "FAIL", str(e))
    finally:
        lab.stop_proc(p)
        srv.close()
        lab.run(["ip", "route", "del", f"{TEST_IP_UDP}/32"])
        lab.run(["ip", "route", "del", f"{TEST_IP_TCP}/32"])
        lab.run(["ip", "link", "del", tun])
        if tun in lab.tuns: lab.tuns.remove(tun)


def test_indeterminate(lab):
    srv = MockSocks("indeterminate")
    rc, out = probe(lab, "udp", srv.port)
    if rc == 0 and out.startswith("ERR"):
        lab.rec("probar_proxy_udp_indeterminado", "PASS", "devolvio Err (no Ok(true))")
    else:
        lab.rec("probar_proxy_udp_indeterminado", "FAIL", f"rc={rc} out={out}")
    rc, t = probe(lab, "tcp", srv.port)
    if rc == 0 and t == "OK_FALSE":
        lab.rec("probar_proxy_tcp_indeterminado", "PASS", "servidor aceptaba TCP aunque UDP fuera incompleto")
    else:
        lab.rec("probar_proxy_tcp_indeterminado", "NOTE", f"rc={rc} out={t}")
    srv.close()


def test_killswitch_rules(lab):
    if not os.path.exists(PROBE):
        lab.rec("killswitch_dinamico", "SKIPPED", "falta compilar examples/stab03b_probe")
        return
    rc, rules = lab.run([PROBE, "rules", TABLE, "stab03btunK", "stab03bup", PROXY_IP, str(PROXY_PORT)])
    if rc != 0:
        lab.rec("killswitch_dinamico", "FAIL", f"generacion reglas fallo: {rules.strip()[:200]}")
        return
    rc, out = lab.run(["ip", "link", "add", "stab03bup", "type", "dummy"])
    if rc != 0:
        lab.rec("killswitch_dinamico", "BLOCKED", f"no se pudo crear upstream dummy: {out.strip()}")
        return
    lab.run(["ip", "link", "set", "stab03bup", "up"])
    lab.run(["ip", "addr", "add", "192.0.2.1/24", "dev", "stab03bup"])
    lab.run(["ip", "route", "add", "198.51.100.0/24", "dev", "stab03bup"])
    rc, out = lab.run(["nft", "-f", "-"], input_text=rules)
    if rc != 0:
        lab.rec("killswitch_dinamico", "BLOCKED", f"nft rechazo reglas reales: {out.strip()[:200]}")
        return
    # UDP directo a destino no permitido: debe contarse el drop final.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    send_err = None
    try:
        s.sendto(b"blocked", ("198.51.100.1", 9999))
    except OSError as e:
        send_err = e
        permitido = False
    if send_err is None:
        try:
            s.recvfrom(1024)
            permitido = True
        except socket.timeout:
            permitido = False
    s.close()
    rc, chain = lab.run(["nft", "list", "chain", "inet", TABLE, "output_guard"])
    drop_lines = [l for l in chain.splitlines() if "drop" in l and "nfproto ipv6" not in l]
    drop_line = drop_lines[-1] if drop_lines else ""
    m = re.search(r"packets (\d+)", drop_line)
    drops = int(m.group(1)) if m else 0
    if not permitido and drops > 0:
        lab.rec("killswitch_dinamico_drop_udp", "PASS",
                f"UDP directo no permitido bloqueado; contador drop={drops}")
    else:
        lab.rec("killswitch_dinamico_drop_udp", "FAIL",
                f"permitido={permitido} drop_line={drop_line!r}")
    # UDP al endpoint SOCKS5 por upstream: debe coincidir con la excepcion aceptada.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    s.sendto(b"allowed-proxy", (PROXY_IP, PROXY_PORT))
    s.close()
    rc, chain = lab.run(["nft", "list", "chain", "inet", TABLE, "output_guard"])
    acc_line = next((l for l in chain.splitlines()
                     if PROXY_IP in l and f"udp dport {PROXY_PORT}" in l), "")
    m = re.search(r"packets (\d+)", acc_line)
    acc = int(m.group(1)) if m else 0
    if acc > 0:
        lab.rec("killswitch_dinamico_endpoint_socks5", "PASS",
                f"UDP al SOCKS5 autorizado por regla exacta; contador accept={acc}")
    else:
        lab.rec("killswitch_dinamico_endpoint_socks5", "FAIL",
                f"no se observo contador accept: {acc_line!r}")
    lab.run(["nft", "delete", "table", "inet", TABLE])


def inner(lab, outer_ns):
    inner_ns = lab.nsid()
    if outer_ns == inner_ns:
        lab.rec("aislamiento", "FAIL", "netns interior igual al exterior")
        return 2
    rc, out = lab.run(["readlink", "/proc/self/ns/net"])
    if rc != 0 or out.strip() != inner_ns:
        lab.rec("aislamiento", "FAIL", f"hijo no hereda netns: {out.strip()}")
        return 2
    rc, out = lab.run(["ip", "-o", "link", "show"])
    if rc != 0:
        lab.rec("aislamiento", "FAIL", "ip link fallo")
        return 2
    ifs = [l.split(":", 2)[1].strip().split("@")[0] for l in out.splitlines() if l.strip()]
    if any(n not in ("lo", "sit0") for n in ifs):
        lab.rec("aislamiento", "FAIL", f"interfaces inesperadas: {ifs}")
        return 2
    lab.rec("aislamiento", "PASS", f"exterior {outer_ns} != interior {inner_ns}; interfaces={ifs}")
    rc, out = lab.run(["ip", "link", "set", "lo", "up"])
    if rc != 0:
        lab.rec("loopback", "FAIL", f"no se pudo levantar lo: {out.strip()}")
        return 2
    try:
        test_compatible(lab)
        test_tcp_only(lab)
        test_indeterminate(lab)
        test_killswitch_rules(lab)
    finally:
        if lab.cleanup():
            lab.rec("limpieza", "PASS", "sin interfaces, tablas ni procesos residuales")
        else:
            lab.rec("limpieza", "FAIL", "; ".join(lab.cleanup_errors))
    return 1 if any(r[1] == "FAIL" for r in lab.results) else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inner", action="store_true")
    ap.add_argument("--outer-ns", default="")
    args = ap.parse_args()
    if not args.inner:
        outer = os.readlink("/proc/self/ns/net")
        if not shutil.which("unshare"):
            print("[BLOCKED] unshare no disponible")
            return 2
        return subprocess.run([
            "unshare", "--user", "--map-root-user", "--net",
            sys.executable, os.path.abspath(__file__), "--inner", "--outer-ns", outer
        ]).returncode
    return inner(Lab(), args.outer_ns)


if __name__ == "__main__":
    sys.exit(main())
