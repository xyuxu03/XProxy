#!/usr/bin/env python3
"""SOCKS5 data pump for the benchmark harness.

Connects to the hub's SOCKS5 listener, tunnels a CONNECT to the sink, pushes
exactly `mib` MiB, shuts the write side down and waits for the sink's
end-of-drain confirmation before stopping the clock. Prints one MiB/s line.
"""
import socket
import struct
import sys
import time

socks_port = int(sys.argv[1])
sink_port = int(sys.argv[2])
mib = int(sys.argv[3])

total = mib * 1024 * 1024
chunk = bytes(range(256)) * 256  # 64 KiB

sock = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
sock.sendall(b"\x05\x01\x00")
greeting = sock.recv(2)
if greeting != b"\x05\x00":
    sys.exit(f"socks greeting rejected: {greeting.hex()}")
sock.sendall(
    b"\x05\x01\x00\x01"
    + socket.inet_aton("127.0.0.1")
    + struct.pack(">H", sink_port)
)
reply = sock.recv(32)
if not reply or reply[1] != 0:
    sys.exit(f"socks CONNECT failed: {reply.hex() if reply else '<eof>'}")

start = time.perf_counter()
sent = 0
while sent < total:
    n = min(len(chunk), total - sent)
    sock.sendall(chunk[:n])
    sent += n
sock.shutdown(socket.SHUT_WR)
sock.recv(1)  # sink confirms it drained the full payload
elapsed = time.perf_counter() - start
print(f"pumped {mib} MiB in {elapsed:.3f}s -> {mib / elapsed:.1f} MiB/s", flush=True)
sock.close()
