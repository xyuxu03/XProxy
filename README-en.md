# XProxy

XProxy is a Rust tree-shaped multi-hop proxy for authorized penetration testing.
A hub is the control root and edges connect to a parent, forming a tree. Every
hop is independently Noise-encrypted, and business streams and RPC are
multiplexed with yamux. Linux releases are static musl binaries; the Windows
release is a PE with a statically linked CRT and still uses system DLLs. Neither
depends on OpenSSL.

Version: **3.0.0**.

> Use XProxy only on systems where you have explicit authorization.

## Build

Rust 1.85 or newer is required.

```bash
# Development build
cargo build

# Optimized local build
cargo build --release

# Static musl release (requires cargo-zigbuild and zig)
cargo zigbuild --release --target x86_64-unknown-linux-musl

# Windows release build (C runtime statically linked into the binary)
RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --target x86_64-pc-windows-msvc
```

Release assets are **bare platform binaries** (no archive wrapper):
`xproxy.linux-amd64`, `xproxy.linux-arm64`, `xproxy.linux-arm`,
`xproxy.windows-amd64.exe`, plus `SHA256SUMS`. The release profile uses
`lto=fat`, `codegen-units=1`, `panic=abort`, and `strip=symbols`.

On Linux, `chmod +x` once after downloading and run the binary
directly; on Windows, download `xproxy.windows-amd64.exe` and run it as
is.

The Windows artifact statically links the C runtime into the binary via
`+crt-static` (it carries no VCRUNTIME/MSVCP DLL), but it is still a
plain PE file that depends on the Windows system DLLs (such as
`kernel32`, `ws2_32`, `bcrypt`) — it is not a zero-system-dependency
binary. The core surface (hub/edge/SOCKS/forward/exec/file) is covered
end to end by the `windows-latest` CI.

## Core concepts

- **hub**: the control root. It runs the interactive/JSONL control plane,
  maintains the online topology, and exposes local listeners such as SOCKS5,
  `forward local`, and `bind`. It reaches the target network through the
  selected edge.
- **edge**: a node on the target side. It connects up to the hub or a parent
  edge (or the parent dials it) and performs dialing, `forward remote`
  listening, `exec`, and file transfer. Multiple edges chain together to form
  a tree.
- **edge number**: every edge has a stable topology number; `--edge 1` selects
  the first online edge, `--edge 2` selects a deeper edge. Multi-hop simply
  adds another edge-to-edge link, with no third "node" role.
- **Link direction**: `edge --listen` + `hub --connect` means the hub dials the
  edge; `hub --listen` + `edge --connect` means the edge dials the hub. This
  only decides who initiates TCP; it does not change the hub/edge roles.

## Quick start

The hub and every edge on a link must use the same `--passwd`.

### Interactive (human)

```bash
# Terminal 1: the edge listens for the hub.
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# Terminal 2: the hub connects and enters the TTY control plane.
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!'
```

Select the edge in the hub TTY:

```text
topo
enter 1
proxy socks 11080
```

### One-shot / automation

`--wait` is a readiness barrier for `-c`/`--script`, JSONL, and CI; interactive
use can omit it.

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay
```

Test it:

```bash
curl --socks5-hostname 127.0.0.1:11080 http://10.0.0.5/
```

The direction can be reversed:

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!'
xproxy edge --connect 10.0.0.5:9999 --passwd 'ChangeMe!'
```

## Subcommands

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

| Command | Purpose |
|---|---|
| `xproxy hub` | Start the hub and its interactive or batch control plane. |
| `xproxy edge` | Start an edge listener or outbound connection. |
| `xproxy ctl port-reuse start` | Send the port-reuse start trigger `rkon`. |
| `xproxy ctl port-reuse stop` | Send the port-reuse stop trigger `rkoff`. |
| `xproxy version` | Print `xproxy 3.0.0`. |

### Hub flags

| Flag | Description |
|---|---|
| `--listen host:port` | Listen for edge connections. |
| `--connect host:port` | Connect to an edge listener. |
| `--proxy URL` | Outbound HTTP CONNECT / SOCKS5 proxy for `--connect` dials only; supports `http://`, `https://`, `socks5://`, `socks5h://`, and userinfo. |
| `--decoy-backend URL` | Real backend for non-Upgrade HTTP requests on a WS/WSS listener; requires `--listen` and `--transport ws\|wss`. |
| `--keepalive DURATION` | TCP keepalive interval; omitted 30s, `0s` disables; listeners and dials. |
| `--retry-min DURATION` | Reconnect backoff floor; connect-only; default 500ms. |
| `--retry-max DURATION` | Reconnect backoff ceiling; connect-only; default hub 10s / edge 5s. |
| `--retry-count N` | Reconnect attempt cap; connect-only; 0 = unlimited, N>=1 = Some(N). |
| `--passwd string` | Set the per-hop Noise authentication password. |
| `-c, --command commands` | Execute commands separated by `;` or newlines. |
| `--script file` | Read batch commands from a file. |
| `--json` | Write JSONL on stdout; human output goes to stderr. |
| `--stay` | Keep listeners open after a batch finishes. |
| `--no-banner` | Disable the interactive banner. |
| `--wait N` | Automation/batch readiness barrier: wait for at least N online edges, including deeper hops (shorthand `wait N`). Interactive use can omit it. |
| `--wait-timeout 30s` | Timeout for `--wait`, minimum 1s, default 30s. |
| `--edge id\|number\|label` | Select an online edge (shorthand `topo; enter`). |
| `--socks port` | Start SOCKS5 through the selected edge (shorthand `proxy socks`). |
| `--forward-local rhost:rport:lport` | Local forward: the hub listens on `lport` and dials `rhost:rport` through the selected edge (repeatable). |
| `--forward-remote lhost:lport:rport` | Remote forward: the selected edge listens on `rport` and dials back to `lhost:lport` through the hub (repeatable). |

`--listen` and `--connect` are mutually exclusive; so are `-c` and `--script`.
`--socks`, `--forward-local`, and `--forward-remote` first require `--edge` to
select an online edge.
Long-lived tunnels (`proxy socks`, `forward local`, `forward remote`, `bind`,
`ssh`) require `--stay` in batch mode and otherwise return a usage error.

### Edge flags

| Flag | Description |
|---|---|
| `--listen host:port` | Listen for a hub connection. |
| `--connect host:port` | Connect to a hub listener. |
| `--proxy URL` | Outbound HTTP CONNECT / SOCKS5 proxy for `--connect` dials only; supports `http://`, `https://`, `socks5://`, `socks5h://`, and userinfo. |
| `--decoy-backend URL` | Real backend for non-Upgrade HTTP requests on a WS/WSS listener; requires `--listen` and `--transport ws\|wss`. |
| `--keepalive DURATION` | TCP keepalive interval; omitted 30s, `0s` disables; listeners and dials. |
| `--retry-min DURATION` | Reconnect backoff floor; connect-only; default 500ms. |
| `--retry-max DURATION` | Reconnect backoff ceiling; connect-only; default hub 10s / edge 5s. |
| `--retry-count N` | Reconnect attempt cap; connect-only; 0 = unlimited, N>=1 = Some(N). |
| `--passwd string` | Set the per-hop Noise authentication password. |

### Transport and WSS

Both `hub` and `edge` accept `--transport tcp|ws|wss` (default `tcp`). WSS uses
rustls/ring:

| Flag | Description |
|---|---|
| `--transport wss` | WebSocket over TLS. |
| `--proxy URL` | Outbound dialing only: `http://`/`https://` (HTTP CONNECT) or `socks5://`/`socks5h://`, with optional userinfo. |
| `--decoy-backend URL` | WS/WSS listener only: reverse-proxy non-Upgrade requests to `http://host[:port]`; the static decoy page remains the default. |
| `--keepalive DURATION` | TCP keepalive interval; omitted 30s, `0s` disables. |
| `--retry-min DURATION` | Reconnect backoff floor; connect-only; default 500ms. |
| `--retry-max DURATION` | Reconnect backoff ceiling; connect-only; default hub 10s / edge 5s. |
| `--retry-count N` | Reconnect attempt cap; connect-only; 0 = unlimited, N>=1 = Some(N). |
| `--tls-cert PEM` / `--tls-key PEM` | WSS listener certificate chain and private key; both are required together. |
| `--tls-ca PEM` | Extra CA bundle(s) trusted by WSS dials; repeatable. |
| `--tls-fingerprint SHA-256` | Pin the WSS server leaf certificate by 64-hex SHA-256 fingerprint. |
| `--tls-server-name NAME` | Override the WSS SNI/certificate name. |
| `--tls-skip-verify` | Skip certificate validation for self-signed lab use; mutually exclusive with `--tls-fingerprint`. |

TLS flags require `--transport wss`. Listeners use cert/key; dials use CA,
fingerprint, SNI, or skip-verify. The CLI does not currently expose
client-certificate mTLS flags.

`--proxy` accepts only scheme + optional userinfo + host + port: no path,
query, or fragment; bare IPv6 must be bracketed; whitespace, control characters,
and backslashes in the host are rejected. Listener-only use or a malformed
URL/scheme exits `2` before opening the network, and credentials are redacted
from logs, errors, and `Debug`. Without the flag behavior is unchanged.

`--decoy-backend` accepts only `http://host[:port]` (no path, query, fragment,
userinfo, or `https` backend). It forwards method/path/query/body, handles
`Content-Length` and chunked framing, caps request bodies at 1 MiB and heads at
16 KiB, and filters hop-by-hop headers. Backend failures map to 502/504 and
oversized/unsupported requests to 413/417. A slow backend uses the listener's
accept-concurrency budget and does not block established WebSockets.

Omitted `--keepalive` keeps TCP keepalive at 30s; `0s` sets it to `None`
(disabled), and any other value goes into `LinkConfig.keepalive`. The wire
application ping remains fixed at 30s.

`--retry-min`/`--retry-max`/`--retry-count` are connect-only; listener-only use
of any retry flag exits `2`. With no retry flag, `LinkConfig.retry = None` and
the runtime keeps the legacy role policy: hub 10s / edge 5s ceiling, 500ms
initial, factor 2, no jitter, unlimited. Any retry flag constructs a
`RetryPolicy`: unspecified values use those role defaults; min/max must be >0
with max>=min; `--retry-count 0` means unlimited and N>=1 stores `Some(N)`. The
supervisor algorithm is unchanged.

```bash
# Hub dialing out through an HTTP CONNECT proxy
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --proxy http://user:pass@proxy.example:3128

# Tune keepalive and reconnect policy (connect-only)
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --keepalive 45s --retry-min 250ms --retry-max 8s --retry-count 5

# WS listener with a real HTTP decoy backend
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080

# WSS listener
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem

# WSS dialer (choose CA, fingerprint, or skip-verify)
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/ca.crt --tls-server-name xproxy.example
```

See the [WSS deployment guide](docs/deploy-wss.md) for nginx, Caddy, and
Cloudflare examples, paths, SNI, certificate chains, and long-lived connection
timeouts.

## Control commands

| Command | Description |
|---|---|
| `help` / `exit` | Show help / exit. |
| `topo` (alias `topology`) | Synchronize and display the tree. |
| `wait [count] [timeout_seconds]` | Wait for at least count online edges. |
| `enter <id\|number\|label>` | Select an edge; use `leave` to return to the hub. |
| `leave` | Return to the hub context. |
| `show` | Show the selected edge number and label. |
| `label [--clear \| <label>]` | Show, set, or clear the label. |
| `bind <port>` | Add a hub listener for incoming edges. |
| `dial <ip> <port>` | Dial an edge listener from the hub. |
| `ssh <user@host:port> <dport> key:<path>` | Create an SSH `-W` tunnel through the selected context (Windows needs the system OpenSSH client with `ssh.exe` on PATH). |
| `exec <command...>` | Run a command on the selected context and return its output/status. |
| `file push <local> <remote>` | Push a file to the selected context. |
| `file pull <remote> <local>` | Pull a file from the selected context. |
| `proxy socks <port>` | Start a local SOCKS5 proxy to the selected context. |
| `forward local <rhost> <rport> <lport>` | Hub listens on `lport`, reaching `rhost:rport` through the selected edge. |
| `forward remote <lhost> <lport> <rport>` | The selected edge listens on `rport`, reaching hub `lhost:lport`. |
| `tunnel list` | List registered tunnels. |
| `tunnel close <id>` | Close a tunnel by id. |

`exec` is command-oriented, not an interactive shell: a command is required.
Text and JSON string/object forms preserve the shell snippet exactly; a JSON
array is treated as an argv list and shell-quoted for `/bin/sh`. Unix runs
`/bin/sh -c`; Windows runs `cmd.exe /S /C`. JSON argv keeps the POSIX quoting
contract, while Windows shell snippets use cmd syntax. Every exec/SSH child is
scoped by a Unix process group or Windows Job Object, so explicit cleanup and
transport teardown kill the whole process tree. Result data contains `output`,
`exit_code`, `signal`, `status`, and `human`. A nonzero exit code is a completed
command result, not a fake success.

`file push` succeeds only after the remote sink returns a byte-counted receipt;
`file push` and `file pull` report `{"bytes": N}`. The control result does not
embed a SHA-256 checksum; the E2E tests verify source and destination files
independently.

A dropped link prunes the edge subtree and destroys related sessions, then
triggers topology resync. Restarting an edge with the same stable label recovers
label-pinned SOCKS/forward-local selection and re-arms forward-remote listeners;
in-flight application streams are not migrated transparently.

## Batch and JSONL

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 1080' --stay --json
```

- Startup emits a `hello` event; listeners emit `ready`.
- Runtime events include `edge.online`, `edge.offline`, `topology`,
  `tunnel.ready`, and `tunnel.closed`.
- Requests are `{"v":1,"id":"a1","type":"request","cmd":"...","args":{...}}`.
- Results are `{"v":1,"id":"a1","type":"result","cmd":"...","ok":true,"data":{...}}`.
- Failures set `ok:false` and include `error{code,message,retryable,hint}`.
- With `--json`, stdout carries JSONL only; human logs go to stderr.

See [docs/agent.md](docs/agent.md) for the full protocol, error codes, and
Python examples.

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
| 7 | Edge or tunnel not found / offline |
| 130 / 143 | SIGINT / SIGTERM |

## Port reuse

```bash
# Enable iptables reuse rules (requires root).
xproxy ctl port-reuse start --rhost 192.168.204.135 --rport 80

# Disable them.
xproxy ctl port-reuse stop --rhost 192.168.204.135 --rport 80
```

`--rhost` and `--rport` are required. `--lport` is validated and echoed for
scripts that track the local redirect port, but is not sent. Port reuse is
Linux-only; other platforms exit `2` before any dial. Use `SIGINT` or `SIGTERM`
to clean up rules.

## Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Single-hop, two-hop, reconnect, WS/WSS, bind+dial, SSH pivot, ctl
cargo test --test single_hop
cargo test --test two_hop
cargo test --test reconnect
cargo test --test ws_e2e
cargo test --test wss_e2e
cargo test --test bind_dial
cargo test --test ssh_pivot
cargo test --test ctl_port_reuse
cargo test --test soak

# Docker two-hop E2E and static artifact checks
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

The real resource soak exists and has passed: about 92 seconds, stable FD
counts, and no meaningful RSS growth. A fair legacy/Go performance comparison is
still being evaluated; soak is a completion gate, but performance comparison is
not yet complete.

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

See [docs/protocol.md](docs/protocol.md), [docs/transport.md](docs/transport.md),
[docs/deploy-wss.md](docs/deploy-wss.md), and
[docs/troubleshooting.md](docs/troubleshooting.md) for protocol, transport,
WSS deployment, and troubleshooting details.
