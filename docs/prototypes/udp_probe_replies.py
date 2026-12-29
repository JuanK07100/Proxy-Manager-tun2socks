#!/usr/bin/env python3
"""Servidor SOCKS5 falso para probar respuestas UDP ASSOCIATE.

Forma parte del entorno de pruebas aislado y debe ejecutarse bajo
`unshare -Urn`, nunca directamente sobre la red del host.

Uso:
    unshare -Urn python3 docs/prototypes/udp_probe_replies.py <modo> <puerto>

Modos: diff_addr, same_addr_diff_port, refused, badrep, domain, ipv6.
No contiene credenciales reales ni ejecuta tráfico externo.
"""
import socket
import sys
import threading


def reply_for(mode: str) -> bytes:
    if mode == "diff_addr":
        # REP=0, BND.ADDR=127.0.0.2, BND.PORT=5555
        return bytes([5, 0, 0, 1, 127, 0, 0, 2]) + (5555).to_bytes(2, "big")
    if mode == "same_addr_diff_port":
        return bytes([5, 0, 0, 1, 127, 0, 0, 1]) + (5555).to_bytes(2, "big")
    if mode == "refused":
        return bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])
    if mode == "badrep":
        return bytes([5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
    if mode == "domain":
        name = b"relay.local"
        return bytes([5, 0, 0, 3, len(name)]) + name + (5555).to_bytes(2, "big")
    if mode == "ipv6":
        return bytes([5, 0, 0, 4]) + bytes(16) + (5555).to_bytes(2, "big")
    raise SystemExit(f"modo desconocido: {mode}")


def handle(client: socket.socket, mode: str) -> None:
    try:
        client.settimeout(3)
        head = client.recv(2)
        if len(head) < 2:
            return
        client.recv(head[1])
        client.sendall(bytes([5, 0]))
        client.recv(262)
        client.sendall(reply_for(mode))
    except OSError:
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    mode = sys.argv[1]
    port = int(sys.argv[2])
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(4)
    print(f"LISTEN {mode} 127.0.0.1:{port}", flush=True)
    while True:
        try:
            client, _ = server.accept()
        except OSError:
            break
        threading.Thread(target=handle, args=(client, mode), daemon=True).start()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
