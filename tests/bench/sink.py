#!/usr/bin/env python3
"""Discard server for the benchmark harness.

Reads exactly `mib` MiB from every accepted connection (so the pump's
elapsed time includes the full drain through the tunnel), then closes.
"""
import socket
import sys

port = int(sys.argv[1])
mib = int(sys.argv[2])
expected = mib * 1024 * 1024

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
print(f"sink: listening on 127.0.0.1:{port}, expecting {mib} MiB per connection", flush=True)
while True:
    conn, _ = srv.accept()
    got = 0
    while got < expected:
        block = conn.recv(1 << 16)
        if not block:
            break
        got += len(block)
    # Confirm the full payload was drained so the pump's elapsed window
    # includes the complete delivery through the tunnel.
    conn.sendall(b"K")
    conn.close()
