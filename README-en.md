# XProxy

XProxy is a Rust tree-shaped multi-hop proxy for authorized penetration testing.
A hub is the control root and edges connect to a parent, forming a tree. Every
hop is independently Noise-encrypted, and business streams and RPC are
multiplexed with yamux. One static binary, no OpenSSL dependency.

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
```

Release artifacts are static Linux musl binaries for `x86_64`, `aarch64`, and
`armv7` (`musleabihf`). The release profile uses `lto=fat`,
`codegen-units=1`, `panic=abort`, and `strip=symbols`.

## Quick start

The hub and every edge on a link must use the same `--passwd`.

```bash
# Terminal 1: the edge listens for the hub.
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# Terminal 2: the hub connects, waits for the edge, selects it and starts SOCKS5.
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --node 1 --socks 11080 --stay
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
xproxy hub  [--listen host:port | --connect host:port] --passwd string [control flags]
xproxy edge (--listen host:port | --connect host:port) --passwd string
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
| `--passwd string` | Set the per-hop Noise authentication password. |
| `-c, --command commands` | Execute commands separated by `;` or newlines. |
| `--script file` | Read batch commands from a file. |
| `--json` | Write JSONL on stdout; human output goes to stderr. |
| `--stay` | Keep listeners open after a batch finishes. |
| `--no-banner` | Disable the interactive banner. |
| `--wait N` | Wait for at least N online nodes, including deeper hops (shorthand `wait N`). |
| `--wait-timeout 30s` | Timeout for `--wait`, minimum 1s, default 30s. |
| `--node id\|number\|label` | Select a node (shorthand `topology; enter`). |
| `--socks port` | Start SOCKS5 for `--node` (shorthand `proxy socks`). |
| `--forward-local rhost:rport:lport` | Add a hub listener for `--node` (repeatable). |
| `--forward-remote lhost:lport:rport` | Add an edge listener for `--node` (repeatable). |

`--listen` and `--connect` are mutually exclusive; so are `-c` and `--script`.
`--socks`, `--forward-local`, and `--forward-remote` require `--node`.
Long-lived tunnels (`proxy socks`, `forward local`, `forward remote`, `bind`,
`ssh`) require `--stay` in batch mode and otherwise return a usage error.

### Edge flags

| Flag | Description |
|---|---|
| `--listen host:port` | Listen for a hub connection. |
| `--connect host:port` | Connect to a hub listener. |
| `--passwd string` | Set the per-hop Noise authentication password. |

### Transport and WSS

Both `hub` and `edge` accept `--transport tcp|ws|wss` (default `tcp`). WSS uses
rustls/ring:

| Flag | Description |
|---|---|
| `--transport wss` | WebSocket over TLS. |
| `--tls-cert PEM` / `--tls-key PEM` | WSS listener certificate chain and private key; both are required together. |
| `--tls-ca PEM` | Extra CA bundle(s) trusted by WSS dials; repeatable. |
| `--tls-fingerprint SHA-256` | Pin the WSS server leaf certificate by 64-hex SHA-256 fingerprint. |
| `--tls-server-name NAME` | Override the WSS SNI/certificate name. |
| `--tls-skip-verify` | Skip certificate validation for self-signed lab use; mutually exclusive with `--tls-fingerprint`. |

TLS flags require `--transport wss`. Listeners use cert/key; dials use CA,
fingerprint, SNI, or skip-verify. The CLI does not currently expose
client-certificate mTLS flags.

```bash
# WSS listener
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/server.crt --tls-key /path/server.key

# WSS dialer (choose CA, fingerprint, or skip-verify)
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/ca.crt --tls-server-name xproxy.example
```

## Control commands

| Command | Description |
|---|---|
| `help` / `exit` | Show help / exit. |
| `topology` | Synchronize and display the tree. |
| `wait [count] [timeout_seconds]` | Wait for at least count nodes. |
| `enter <id\|number\|label>` | Select a node; use `leave` to return to the hub. |
| `leave` | Return to the hub context. |
| `show` | Show the selected node number and label. |
| `label [--clear \| <label>]` | Show, set, or clear the label. |
| `bind <port>` | Add a hub listener for incoming edges. |
| `dial <ip> <port>` | Dial an edge listener from the hub. |
| `ssh <user@host:port> <dport> key:<path>` | Create an SSH `-W` tunnel through the selected context. |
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
array is treated as an argv list and shell-quoted for `/bin/sh`. Result data
contains `output`, `exit_code`, `signal`, `status`, and `human`. A nonzero exit
code is a completed command result, not a fake success.

`file push` succeeds only after the remote sink returns a byte-counted receipt;
`file push` and `file pull` report `{"bytes": N}`. The control result does not
embed a SHA-256 checksum; the E2E tests verify source and destination files
independently.

A dropped link prunes the node subtree and destroys related sessions, then
triggers topology resync. Restarting an edge with the same stable label recovers
label-pinned SOCKS/forward-local selection and re-arms forward-remote listeners;
in-flight application streams are not migrated transparently.

## Batch and JSONL

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topology; enter 1; proxy socks 1080' --stay --json
```

- Startup emits a `hello` event; listeners emit `ready`.
- Runtime events include `node.online`, `node.offline`, `topology`,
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
| 7 | Node or tunnel not found / offline |
| 130 / 143 | SIGINT / SIGTERM |

## Port reuse

```bash
# Enable iptables reuse rules (requires root).
xproxy ctl port-reuse start --rhost 192.168.204.135 --rport 80

# Disable them.
xproxy ctl port-reuse stop --rhost 192.168.204.135 --rport 80
```

`--rhost` and `--rport` are required. `--lport` is validated and echoed for
scripts that track the local redirect port, but is not sent. Use `SIGINT` or
`SIGTERM` to clean up rules.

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
and [docs/troubleshooting.md](docs/troubleshooting.md) for protocol, transport,
and troubleshooting details.
