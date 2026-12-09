#!/usr/bin/env python3
"""Loopback TLS 1.3 echo server for the native-stack probe (QA only).

Completes the handshake with a self-signed certificate given on the command
line, offers ALPN h2 and http/1.1, logs the selected ALPN, echoes the first
bytes the client sends after TLS, and closes. Binds 127.0.0.1 only.

    python3 -I -B tls_echo.py --cert C --key K --port P --seconds S --log FILE
"""
import argparse
import json
import socket
import ssl
import threading
import time


def serve(ctx, sock, log):
    while True:
        conn, _ = sock.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            tls.settimeout(5)
            data = tls.recv(4096)
            entry = {"t": time.time(), "alpn": tls.selected_alpn_protocol(),
                     "version": tls.version(), "first_bytes": data[:24].decode("latin-1")}
            tls.sendall(data[:24])
            tls.close()
        except (OSError, ssl.SSLError) as err:
            entry = {"t": time.time(), "error": type(err).__name__}
            conn.close()
        with open(log, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("--cert", "--key", "--log"):
        parser.add_argument(name, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(args.cert, args.key)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", args.port))
    sock.listen(16)
    threading.Thread(target=serve, args=(ctx, sock, args.log), daemon=True).start()
    time.sleep(args.seconds)


if __name__ == "__main__":
    main()
