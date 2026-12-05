# Real-binary data-path benchmark

Measures end-to-end throughput of the actual `xproxy` binaries: a hub and
edge are spawned as fresh processes on loopback, the hub opens its SOCKS5
listener, and a pump pushes a fixed payload (default 64 MiB) through the
full stack — SOCKS5 handshake, yamux, Noise, transport — into a discard
sink. Each run uses fresh processes; readiness is detected from the hub's
JSONL (`proxy socks` ok), never from fixed sleeps; all spawned processes
are killed per run and at exit, and output artifacts stay in a temp dir
that is removed on exit.

## Prerequisites

```sh
cargo build --release
```

## Commands

Single-hop TCP (the accepted baseline: ≈ 537 MiB/s mean on the reference
machine with the 64 KiB data-pump buffer):

```sh
tests/bench/run.sh target/release/xproxy tcp 1 3 64
```

Two-hop TCP (hub -> edge1 -> edge2; SOCKS bound on the deep edge):

```sh
tests/bench/run.sh target/release/xproxy tcp 2 3 64
```

Single-hop plain WebSocket:

```sh
tests/bench/run.sh target/release/xproxy ws 1 3 64
```

Arguments: `<binary> [mode tcp|ws] [hops 1|2] [runs] [payload MiB]`.
The base loopback port can be shifted with `BENCH_PORT` (default 43100)
so parallel users do not collide.

Output is one line per run — `run N/R: 64 MiB in T s -> X MiB/s` — plus a
`summary: mean/min/max` line.

## Notes

- Run on a quiet machine; concurrent builds distort results substantially
  (observed 2x spread on a loaded box). Repeat runs and compare means, not
  single values.
- The `ws` mode uses the same harness with `--transport ws` on both hub
  and edge (plain WebSocket, no TLS).
- Comparing against the legacy Go implementation is a separate manual
  step: check out the `legacy/go` branch into a disposable worktree, build
  with `go build ./cmd/xproxy`, and drive its binary with the same script
  and topology. The legacy CLI has restrictions that matter (edge
  `--listen`/`--connect` are mutually exclusive, so only the
  hub-dials-edge topology is expressible; WS-mode SOCKS historically did
  not answer the SOCKS5 greeting). Keep any such comparison out of CI.
