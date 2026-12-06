# AGENTS.md

XProxy v3 is a Rust workspace with one binary crate (`xproxy`). The frozen
contract is [`docs/design-v3.md`](docs/design-v3.md); read it before changing
module boundaries, public APIs, protocol fields, or exit codes. Rust 1.85 or
newer is required.

> Use XProxy only on systems where you have explicit authorization.

## Build and verify

```bash
# Fast type-check
cargo check

# Development build
cargo build

# Formatting and lints (CI gates on these)
cargo fmt --check
cargo clippy --all-targets -- -D warnings

# Unit and integration tests
cargo test

# Release build
cargo build --release

# Static musl release (requires cargo-zigbuild + zig)
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Crates are fetched from the rsproxy.cn mirror configured in
`~/.cargo/config.toml`. Do not commit `target/` or `Cargo.lock` changes that are
not required by a dependency change.

The release workflow ships bare platform binaries (no archive wrapper):
`xproxy.linux-amd64`, `xproxy.linux-arm64`, `xproxy.linux-arm` and
`xproxy.windows-amd64.exe` plus `SHA256SUMS` (`RUSTFLAGS='-C
target-feature=+crt-static' cargo build --release --target
x86_64-pc-windows-msvc`): the C runtime is statically linked into the
Windows binary, but it is still a plain PE that depends on the Windows
system DLLs — not a zero-system-dependency artifact.

### Docker E2E

```bash
bash tests/docker/run.sh
# Keep the compose project for debugging:
KEEP=1 bash tests/docker/run.sh

# Verify the runtime image contains a static ELF artifact.
bash tests/docker/check-static.sh
```

The topology is `hub -> edge1 -> edge2 -> target`. The script asserts SOCKS5,
`forward local`, `forward remote`, `file push`, and `file pull` through two
hops. It prints one `PASS`/`FAIL` line per assertion and exits non-zero if any
assertion fails.

### Focused E2E and integration gates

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

These cover single-hop SOCKS5, two-hop SOCKS/forward-local/forward-remote/file
transfers/exec, reconnect and tunnel recovery, WS/WSS transport, dynamic
bind/dial attachment, the SSH pivot, the port-reuse trigger, and the real
resource soak. The soak runs for about 92 seconds and has passed with stable FD
counts and no meaningful RSS growth. A fair legacy/Go performance comparison is
still being evaluated; soak is a completion gate, but performance comparison is
not yet complete.

The SSH pivot uses the system OpenSSH client on every platform; on Windows that
means `ssh.exe` must be on PATH (the OpenSSH Client optional feature). The
windows-core CI job installs the OpenSSH Server capability and runs
`cargo test --test ssh_pivot_windows`, a real smoke that tunnels through a
per-run `sshd.exe` (publickey-only, StrictModes, a pinned `PermitOpen`) and
asserts the ssh process tree dies with the pivot transport. Outside CI that
smoke only runs with `XPROXY_WINDOWS_SSH_SMOKE=1`. The smoke's Windows behavior
is verified only by the windows-latest pipeline; nothing here claims it passes
until that CI is green.

### Current performance snapshot

The data pump uses 64 KiB buffers to balance syscall overhead against yamux
flow-control latency and per-stream memory. All numbers below use that fixed
pump size; they are measurements, not universal guarantees.

- Independent single-hop TCP runs: **538.2 / 538.1 / 556.8 MiB/s**
  (old Go implementation mean: **544.4 MiB/s**; these runs are in the same
  range).
- Plain WS single-hop mean: **~657.8 MiB/s**.
- Two-hop TCP: **~379.4 MiB/s**, with high load variance; the second relay hop
  has a real cost.
- The legacy Go two-hop equivalent failed topology registration, so there is no
  honest Go two-hop ratio. This does not establish that every transport matches
  the old implementation.

Reproduction command and environment notes will live in
[`tests/bench/README.md`](tests/bench/README.md).

## Module ownership

| Module | Directory | Responsibility |
|---|---|---|
| core | `src/core/` | `PeerId`, topology actor, `SessionTable`, errors. |
| wire | `src/wire/` | Noise handshake, CBOR control messages, yamux sessions. |
| transport | `src/transport/` | TCP/WS/WSS, TLS, reconnect, keepalive, backpressure. |
| platform | `src/platform/` | Platform shells, process groups/Job Objects, shutdown events. |
| hub | `src/hub/` | Hub runtime, listeners, forwarding targets. |
| edge | `src/edge/` | SOCKS5, local/remote forwarding, files, exec, pivot. |
| control | `src/control/` | `Command`, `Executor`, JSONL, TTY, shorthand. |
| ctl | `src/ctl.rs` | Port-reuse utility command. |

`src/main.rs`, `docs/`, `tests/`, `README*.md`, `AGENTS.md`, and `.github/` are
shared. Do not edit another agent's module without coordination.

The frozen runtime entry points are:

```rust
xproxy::hub::{HubConfig, run}   // HubConfig  { listen, connect, passwd, transport: LinkConfig }
xproxy::edge::{EdgeConfig, run} // EdgeConfig { listen, connect, passwd, transport: LinkConfig }
```

The control plane reaches the runtime through `xproxy::control::Backend`.
`main.rs` builds the configs and selects the frontend; a runtime supplies a
`Backend` implementation for live network commands.

## CLI contract

```text
xproxy hub  [--listen host:port | --connect host:port] --passwd string \
  [--proxy URL] [--decoy-backend URL] [--keepalive DURATION] \
  [--retry-min DURATION] [--retry-max DURATION] [--retry-count N] [control flags]
xproxy edge (--listen host:port | --connect host:port) --passwd string \
  [--proxy URL] [--decoy-backend URL] [--keepalive DURATION] \
  [--retry-min DURATION] [--retry-max DURATION] [--retry-count N]
xproxy ctl port-reuse start|stop --rhost host --rport port [--lport port] [--json]
xproxy version
```

- Hub and edge authenticate with `--passwd` only. Do not add password-file or
  environment variants. Missing, empty, or whitespace-only `--passwd` is
  rejected with exit 2 before any listener or dial is opened; non-whitespace
  passwords are preserved byte-for-byte.
- Hub control flags: `-c/--command`, `--script`, `--json`, `--stay`,
  `--no-banner`, `--wait`, `--wait-timeout`, `--edge`, `--socks`,
  `--forward-local`, `--forward-remote`, `--transport`, `--proxy`,
  `--decoy-backend`, `--keepalive`, `--retry-min`, `--retry-max`,
  `--retry-count`, and `--tls-*`.
- `--listen`/`--connect` are mutually exclusive; so are `-c`/`--script`.
- `--proxy URL` is connect-only: it configures an outbound HTTP CONNECT
  (`http://`, `https://`) or SOCKS5 (`socks5://`, `socks5h://`) proxy for
  `--connect` dials, with optional `user:pass@` userinfo. Listener-only or
  connect-less use is exit 2. The URL accepts no path/query/fragment; bare IPv6
  must be bracketed; malformed hosts/ports are rejected before network work, and
  credentials are redacted from logs/errors/`Debug`.
- `--decoy-backend URL` is listener-only and requires `--transport ws` or
  `wss`: non-Upgrade HTTP requests are reverse-proxied to a plain
  `http://host[:port]` backend (no userinfo/path/query/fragment; IPv6
  bracketed). Without it the default static decoy page is unchanged. The
  backend sees normal HTTP method/path/query/body, with a 1 MiB body cap,
  16 KiB heads, hop-by-hop filtering, and bounded 502/504/413/417 responses.
- `--keepalive DURATION` applies to listeners and dials. Omitted keeps the
  existing 30s TCP keepalive; `0s` disables keepalive; any other value is
  stored in `LinkConfig.keepalive`.
- `--retry-min DURATION`, `--retry-max DURATION` and `--retry-count N` are
  connect-only; listener-only or connect-less use is exit 2. No retry flag
  leaves `LinkConfig.retry = None`, preserving the runtime's role defaults
  (hub 10s / edge 5s ceiling, 500ms initial, factor 2, no jitter, unlimited).
  Any retry flag constructs an explicit policy: unspecified values use those
  role defaults, min/max must be > 0 with max >= min, `--retry-count 0` means
  unlimited, and N >= 1 means `Some(N)`. The supervisor algorithm is unchanged.
- `--socks`, `--forward-local` and `--forward-remote` require `--edge` (the
  selected online edge; hub and edge are roles, the number is a topology
  selection).
  Long-lived tunnels (`proxy socks`, `forward local`, `forward remote`, `bind`,
  `ssh`) require `--stay` in batch mode.
- `xproxy ctl port-reuse` dials `--rhost:--rport`, writes `rkon` or `rkoff`,
  and closes. `--lport` is validated but never sent.

### Transport and WSS

`--transport` accepts `tcp` (default), `ws`, and `wss` on both `hub` and `edge`.
WSS uses rustls/ring:

| Flag | Notes |
|---|---|
| `--proxy URL` | Outbound HTTP CONNECT / SOCKS5 proxy for `--connect` dials; connect-only. |
| `--decoy-backend URL` | Listener-only real HTTP backend for non-Upgrade WS/WSS requests; requires `--listen` + `ws`/`wss`. |
| `--keepalive DURATION` | TCP keepalive interval; omitted 30s, `0s` disables. |
| `--retry-min DURATION` | Reconnect backoff floor; connect-only; default 500ms. |
| `--retry-max DURATION` | Reconnect backoff ceiling; connect-only; default hub 10s / edge 5s. |
| `--retry-count N` | Reconnect attempt cap; connect-only; 0 = unlimited, N>=1 = Some(N). |
| `--tls-cert PEM` / `--tls-key PEM` | WSS listener certificate chain and private key; both required together. |
| `--tls-ca PEM` | Extra CA bundle(s) for WSS dials; repeatable. |
| `--tls-fingerprint SHA-256` | Pin the WSS server leaf certificate by 64-hex SHA-256 fingerprint. |
| `--tls-server-name NAME` | Override SNI/certificate name for WSS dials. |
| `--tls-skip-verify` | Skip certificate verification for self-signed lab use; mutually exclusive with `--tls-fingerprint`. |

TLS flags require `--transport wss`. Listener flags are cert/key; dial flags are
CA, fingerprint, SNI, or skip-verify. Client-certificate mTLS is not exposed on
the CLI. `--decoy-backend` keeps the default static page when omitted; its
backend is plain HTTP only. `--keepalive` changes only the TCP keepalive
interval; the wire liveness ping remains 30s. The reconnect backoff defaults
to 500ms initial / 2x / no jitter / unlimited, with hub max 10s and edge max
5s; the retry flags override that policy without changing the supervisor
algorithm. Deployment examples: [docs/deploy-wss.md](docs/deploy-wss.md).

## Control grammar and JSONL

`topo` is canonical; `topology` remains an accepted alias. Nested commands keep
both words.

| Command | Notes |
|---|---|
| `topo` (alias `topology`) | Sync and display the tree. |
| `wait [count] [timeout_seconds]` | Automation readiness barrier for connected edges; interactive use can skip it. |
| `enter <id\|number\|label>` / `leave` | Select an edge / return to hub. |
| `show` / `label [--clear \| <label>]` | Inspect or label the selection. |
| `bind <port>` / `dial <ip> <port>` | Add a hub listener / dial an edge listener. |
| `ssh <user@host:port> <dport> key:path` | SSH `-W` tunnel. |
| `exec <command...>` | Run a command and report output/status. |
| `file push <local> <remote>` / `file pull <remote> <local>` | File transfer. |
| `proxy socks <port>` | SOCKS5 proxy. |
| `forward local <rhost> <rport> <lport>` | Hub listener to `rhost:rport`. |
| `forward remote <lhost> <lport> <rport>` | Edge listener to hub `lhost:lport`. |
| `tunnel list` / `tunnel close <id>` | Tunnel registry. |
| `help` / `exit` | Help / quit. |

`file push` returns `{"bytes":N}` only after the remote sink returns its
byte-counted completion receipt; `file pull` returns `{"bytes":N}`. Checksums
are verified by the E2E tests, not embedded in the control result.

`exec` is not an interactive remote shell. Text and JSON string/object forms
preserve the shell snippet; JSON arrays are argv lists quoted for `/bin/sh`.
Result data contains `output`, `exit_code`, `signal`, `status`, and `human`;
nonzero exits are completed command results, not fake successes. The TTY
frontend is a local control shell, not a remote PTY.

Execution uses `/bin/sh -c` on Unix and `cmd.exe /S /C` on Windows. JSON argv
keeps its POSIX quoting contract; Windows shell snippets use cmd syntax. Every
exec/SSH child is scoped by a Unix process group or a Windows Job Object, and
both explicit cleanup and dropping the transport kill the whole process tree.
Windows Ctrl-C/Break maps to 130 and console close/logoff/shutdown to 143.
`ctl port-reuse` is Linux-only and exits 2 on other platforms before dialing.

JSONL uses one object per line with `v=1`:

```json
{"v":1,"type":"event","event":"hello","data":{"version":"3.2.0","protocol":1}}
{"v":1,"type":"event","event":"ready","data":{"listen":"127.0.0.1:1080"}}
{"v":1,"type":"event","event":"edge.online","data":{"edge":1,"id":"<peer-id>","label":"edge@example"}}
{"v":1,"type":"event","event":"edge.offline","data":{"edge":1,"id":"<peer-id>"}}
{"v":1,"type":"event","event":"topology","data":{"epoch":5}}
{"v":1,"type":"event","event":"tunnel.ready","data":{"tunnel_id":"t1","kind":"socks","detail":"socks5 127.0.0.1:1080"}}
{"v":1,"type":"event","event":"tunnel.closed","data":{"tunnel_id":"t1","reason":"closed by operator"}}
{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080"}}
{"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1","listen":"127.0.0.1:1080","detail":"socks5 127.0.0.1:1080"}}
{"v":1,"id":"a2","type":"result","cmd":"enter","ok":false,"error":{"code":"unknown_edge","message":"unknown edge \"9\".","retryable":false,"hint":"run `topo` first."}}
```

With `--json`, stdout is JSONL only and human output goes to stderr. Startup
emits `hello`; listener readiness emits `event:ready`. Runtime events include
edge online/offline, topology epoch changes, and tunnel ready/closed changes.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Runtime / I/O error |
| 2 | Usage / script error |
| 3 | Authentication or handshake failure |
| 4 | Timeout |
| 5 | Protocol version mismatch |
| 6 | Transport dial / listen failure |
| 7 | Node or tunnel not found / offline |
| 130 / 143 | SIGINT / SIGTERM |

## Protocol and architecture notes

- Stream 0 of every yamux session is the control stream (RPC); each business
  session uses its own stream.
- The wire stack is `TCP -> [TLS/WSS] -> Noise frames -> yamux -> streams`.
- `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, password-derived PSK via HKDF,
  `prologue = chain_id`, and per-connection Noise statics. Each hop rekeys
  independently.
- Control messages are CBOR (`Hello`, `Sync`, `Open`, `OpenAck`, `Ping`,
  `Pong`, `Close`). Every `Open`/`OpenAck` carries `req_id` and `stream_id`.
- `forward local` listens on the hub and opens `connect` to the edge.
  `forward remote` listens on the edge; the edge dials back with `dial_back`
  and data flows only after `OpenAck`.
- No package-level mutable state; registry ownership belongs to actors. Use
  bounded channels and explicit cancellation. Every request/response carries a
  correlation id and every wait has a timeout.
- Reconnects trigger a topology resync (`Sync.epoch`); a dropped link prunes
  the edge subtree and destroys its sessions. Restarting an edge with the same stable
  label recovers label-pinned SOCKS/forward-local selection and re-arms
  forward-remote listeners; in-flight application streams are not migrated.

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
