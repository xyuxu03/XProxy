# XProxy contributor guide

XProxy v3 is a Rust workspace with one binary crate, `xproxy`. Rust 1.85 or
newer is required. The frozen design contract is
[`docs/design-v3.md`](docs/design-v3.md); read it before changing module
boundaries, public APIs, protocol fields, or exit codes.

> Use XProxy only on systems where you have explicit authorization.

## Build and test

```bash
cargo check
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Release builds
cargo build --release
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Crates are fetched from the rsproxy.cn mirror configured in
`~/.cargo/config.toml`. Do not commit `target/` or dependency-unrelated
`Cargo.lock` changes.

Release assets are bare binaries: `xproxy.linux-amd64`,
`xproxy.linux-arm64`, `xproxy.linux-arm`, `xproxy.windows-amd64.exe`, and
`SHA256SUMS`. The Windows build uses `+crt-static`; it still depends on
Windows system DLLs.

## Integration tests

```bash
cargo test --test single_hop
cargo test --test two_hop
cargo test --test reconnect
cargo test --test ws_e2e
cargo test --test wss_e2e
cargo test --test bind_dial
cargo test --test ssh_pivot
cargo test --test ctl_port_reuse
cargo test --test soak
```

The Docker topology is `hub -> edge1 -> edge2 -> target`:

```bash
bash tests/docker/run.sh
KEEP=1 bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

The script covers SOCKS5, local and remote forwarding, file transfer, and
push/pull across two hops. The Windows CI job also runs a real OpenSSH pivot
smoke through a per-run `sshd.exe`. Outside CI it is enabled with
`XPROXY_WINDOWS_SSH_SMOKE=1`.

Benchmark commands and environment notes are in
[`tests/bench/README.md`](tests/bench/README.md).

## Repository layout

| Module | Directory | Responsibility |
|---|---|---|
| core | `src/core/` | `PeerId`, topology actor, `SessionTable`, errors |
| wire | `src/wire/` | Noise handshake, CBOR control messages, yamux sessions |
| transport | `src/transport/` | TCP/WS/WSS, TLS, reconnect, keepalive, backpressure |
| platform | `src/platform/` | Platform shells, process groups/Job Objects, shutdown events |
| hub | `src/hub/` | Hub runtime, listeners, forwarding targets |
| edge | `src/edge/` | SOCKS5, local/remote forwarding, files, exec, pivot |
| control | `src/control/` | `Command`, `Executor`, JSONL, TTY, shorthand |
| ctl | `src/ctl.rs` | Port-reuse utility command |

`src/main.rs`, `docs/`, `tests/`, `README*.md`, and `.github/` are shared.
Coordinate changes that cross module ownership.

The runtime entry points are:

```rust
xproxy::hub::{HubConfig, run}
xproxy::edge::{EdgeConfig, run}
```

The control plane reaches the runtime through `xproxy::control::Backend`.
`main.rs` builds the configs and selects the frontend; a runtime supplies a
`Backend` implementation for live network commands.

## CLI constraints

```text
xproxy hub  [--listen host:port | --connect host:port] --passwd string [control flags]
xproxy edge (--listen host:port | --connect host:port) --passwd string
xproxy ctl port-reuse start|stop --rhost host --rport port [--lport port] [--json]
xproxy version
```

- Hub and edge authenticate with `--passwd` only. Missing, empty, or
  whitespace-only values exit `2` before any listener or dial is opened.
  Non-whitespace passwords are preserved byte-for-byte.
- `--listen` and `--connect` are mutually exclusive; so are `-c` and
  `--script`.
- `--proxy` is connect-only and accepts HTTP CONNECT or SOCKS5 proxy URLs.
- `--decoy-backend` requires a WS/WSS listener and a plain HTTP backend.
- Retry flags are connect-only. Without them, runtime defaults remain
  unchanged.
- `--socks`, `--forward-local`, and `--forward-remote` require `--edge`.
  Long-lived tunnels require `--stay` in batch mode.
- `ctl port-reuse` writes `rkon` or `rkoff`; `--lport` is validated but not
  sent.

The complete flag and JSONL reference is [`docs/agent.md`](docs/agent.md).

## Protocol notes

- Stream 0 of every yamux session is the control stream; each business session
  uses its own stream.
- The wire stack is `TCP -> [TLS/WSS] -> Noise frames -> yamux -> streams`.
- `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, password-derived PSK via HKDF,
  `prologue = chain_id`, and per-connection Noise statics. Each link derives
  its own keys.
- Control messages are CBOR. Every `Open`/`OpenAck` carries `req_id` and
  `stream_id`.
- `forward local` listens on the hub and opens `connect` to the edge.
  `forward remote` listens on the edge; the edge dials back with `dial_back`.
- Registry ownership belongs to actors. Use bounded channels and explicit
  cancellation. Every request/response has a correlation id and every wait has
  a timeout.
- Reconnects trigger topology resync (`Sync.epoch`). A dropped link prunes the
  edge subtree and destroys its sessions. In-flight application streams are
  not migrated.
- Execution uses `/bin/sh -c` on Unix and `cmd.exe /S /C` on Windows. Children
  are scoped by a process group or Job Object.

## Manual smoke test

```bash
cargo build
./target/debug/xproxy edge --listen 0.0.0.0:9999 --passwd test123
./target/debug/xproxy hub --connect 127.0.0.1:9999 --passwd test123 \
  --wait 1 --edge 1 --socks 11080 --stay --json
curl --socks5-hostname 127.0.0.1:11080 http://10.0.0.5/

./target/debug/xproxy ctl port-reuse start --rhost 192.168.204.135 --rport 80
./target/debug/xproxy ctl port-reuse stop  --rhost 192.168.204.135 --rport 80
```
