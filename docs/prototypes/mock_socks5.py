#!/usr/bin/env python3
"""Servidor SOCKS5 TCP mínimo para prototipos aislados de Fase 0.

Forma parte del entorno de pruebas aislado y debe ejecutarse bajo
`unshare -Urn`, nunca directamente sobre la red del host:
    unshare -Urn python3 docs/prototypes/mock_socks5.py 127.0.0.1 1080

No usa autenticación. Registra las conexiones y peticiones recibidas para
comprobar que el tráfico llegó desde tun2socks a través del proxy.
"""
import socket
import sys
import threading


def handle(client: socket.socket, events: list[str]) -> None:
    try:
        client.settimeout(3)
        head = client.recv(2)
        if len(head) < 2 or head[0] != 5:
            return
        methods = client.recv(head[1])
        events.append(f"greeting methods={methods.hex()}")
        client.sendall(bytes([5, 0]))
        req = client.recv(262)
        if len(req) < 4:
            return
        events.append(f"request cmd={req[1]} atyp={req[3]} len={len(req)}")
        # Respuesta CONNECT correcta con BND.ADDR 0.0.0.0 y BND.PORT 0.
        client.sendall(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        try:
            client.recv(1024)
        except OSError:
            pass
    except OSError as exc:
        events.append(f"error={exc}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1080
    events: list[str] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(8)
    server.settimeout(0.2)
    print(f"LISTEN {host}:{port}", flush=True)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                client, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(client, events), daemon=True).start()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        sys.stdin.readline()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.close()
        thread.join(timeout=1)
        for event in events:
            print(f"EVENT {event}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
