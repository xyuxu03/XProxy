<div align="center">
  <h1>XProxy</h1>
  <p><strong>Tree-shaped multi-hop proxy for authorized security testing</strong></p>
</div>

<p align="center">
  <a href="https://github.com/xyuxu03/XProxy/releases"><img src="https://img.shields.io/github/v/release/xyuxu03/XProxy?style=flat-square" alt="Release"></a>
  <a href="https://github.com/xyuxu03/XProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xyuxu03/XProxy/ci.yml?branch=main&amp;style=flat-square" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-1.85%2B-DEA584?style=flat-square&amp;logo=rust&amp;logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-2EA44F?style=flat-square" alt="Linux and Windows">
</p>

[简体中文](README.md) ｜ [English](README-en.md)

## Overview

XProxy is a multi-hop proxy tool written in Rust. A hub is the control node, and edges connect level by level to form a tree. Through the hub's interactive console or JSONL control plane, operators can establish SOCKS5, port forwarding, file transfer, command execution, and SSH tunnels through any online edge.

Every hop performs an independent Noise handshake, and business streams and RPC are multiplexed with yamux. Linux releases are static musl binaries; Windows releases are PE images with a static CRT. Neither depends on OpenSSL.

## Features

- Tree-shaped multi-hop topology with stable node numbering
- Multi-hop SOCKS5 proxy
- Local and remote port forwarding
- Dynamic `bind` / `dial` node attachment
- SSH `-W` tunnels
- File upload and download
- One-shot command execution with real exit status
- Independent Noise encryption per hop and yamux multiplexing
- TCP, WS, and WSS transports
- Outbound HTTP CONNECT / SOCKS5 proxies
- Real HTTP decoy backend on WS/WSS listeners
- Configurable keepalive and reconnect policies
- Interactive console, batch commands, and JSONL
- Linux / Windows; Linux supports the port-reuse trigger

`exec` runs one-shot commands only. It does not provide an interactive remote shell or PTY.

## Install

Download the bare binary for your platform from [Releases](https://github.com/xyuxu03/XProxy/releases/latest):

| Platform | File |
|---|---|
| Linux x86_64 | `xproxy.linux-amd64` |
| Linux ARM64 | `xproxy.linux-arm64` |
| Linux ARMv7 | `xproxy.linux-arm` |
| Windows x86_64 | `xproxy.windows-amd64.exe` |

Linux amd64 installation:

```bash
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/xproxy.linux-amd64
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
sudo install -m 0755 xproxy.linux-amd64 /usr/local/bin/xproxy
xproxy version
```

Building from source requires Rust 1.85 or newer:

```bash
git clone https://github.com/xyuxu03/XProxy.git
cd XProxy
cargo build --release
```

## Usage

### 1. Connect nodes

Either the hub or an edge can listen or dial out. The hub and edge on the same link must use the same `--passwd`.

Edge listens and the hub dials out:

```bash
# edge
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# hub
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!'
```

Hub listens and the edge dials out:

```bash
# hub
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# edge
xproxy edge --connect 192.168.1.20:9999 --passwd 'ChangeMe!'
```

The dialing direction only selects which side initiates TCP; it does not change the hub / edge roles.

### 2. Topology and SOCKS5

In the hub console:

```text
topo
enter 1
proxy socks 11080
```

`topo` synchronizes the topology and node numbers, and `enter` selects the edge for subsequent commands. Once the local SOCKS5 listener is ready:

```bash
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

Common control commands:

| Command | Description |
|---|---|
| `topo` (alias `topology`) | Synchronize and display the topology |
| `wait [count] [timeout]` | Wait for the requested number of online edges |
| `enter <id\|number\|label>` / `leave` | Select an edge / return to the hub |
| `show` / `label [--clear \| <label>]` | Inspect the current node / manage labels |
| `bind <port>` / `dial <ip> <port>` | Add a listener / dial a node dynamically |
| `proxy socks <port>` | Start SOCKS5 |
| `forward local <rhost> <rport> <lport>` | Hub listens and reaches the target through an edge |
| `forward remote <lhost> <lport> <rport>` | Edge listens and reaches the target through the hub |
| `ssh <user@host:port> <dport> key:<path>` | Create an SSH `-W` tunnel |
| `exec <command...>` | Run a one-shot command |
| `file push <local> <remote>` | Upload a file |
| `file pull <remote> <local>` | Download a file |
| `tunnel list` / `tunnel close <id>` | List / close tunnels |
| `help` / `exit` | Help / quit |

### 3. Multi-hop proxy

For `hub -> edge1 -> edge2`:

```bash
# edge1: accepts both the hub and edge2
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# edge2: connects to edge1
xproxy edge --connect 192.168.1.10:9999 --passwd 'ChangeMe!'

# hub: wait for both nodes, select edge2, and open SOCKS5
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 --socks 11080 --stay
```

`--wait 2` waits for two online edges, including the deeper edge2. Add more edge levels for additional hops.

### 4. Port forwarding

Select the target edge in the hub console, then run:

```text
# The hub listens on 18080 and reaches 10.0.0.9:80 through an edge
forward local 10.0.0.9 80 18080

# The edge listens on 18081 and reaches 10.0.0.9:80 back through the hub
forward remote 10.0.0.9 80 18081
```

`rhost` in `forward local` and `lhost` in `forward remote` must be numeric IPs. Long-lived tunnels require `--stay` in batch mode.

### 5. Files and commands

```text
file push ./payload.bin /tmp/payload.bin
file pull /etc/hostname ./hostname
exec uname -a
```

Unix uses `/bin/sh -c`; Windows uses `cmd.exe /S /C`. Exec/SSH children are scoped by a Unix process group or Windows Job Object, and transport teardown terminates the whole process tree.

`file push` completes only after the remote returns a byte count. Both `file push` and `file pull` return `{"bytes":N}`.

## Transports

`--transport` accepts `tcp` (default), `ws`, and `wss`.

WSS listener:

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss \
  --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
```

WSS dialer:

```bash
xproxy edge --connect proxy.example.com:9999 --passwd 'ChangeMe!' \
  --transport wss
```

- `--proxy URL`: outbound HTTP CONNECT / SOCKS5 proxy for `--connect` only.
- `--decoy-backend http://127.0.0.1:8080`: reverse-proxy non-Upgrade HTTP requests on a WS/WSS listener to a real backend.
- `--keepalive DURATION`: TCP keepalive interval, default 30s; `0s` disables it.
- `--retry-min` / `--retry-max` / `--retry-count`: reconnect backoff and attempt policy in connect mode.
- `--tls-ca`, `--tls-fingerprint`, `--tls-server-name`: certificate options for WSS dialers.

See [WSS deployment](docs/deploy-wss.md) for nginx, Caddy, Cloudflare, and certificate configuration, and [transport](docs/transport.md) for the complete flag reference.

## Automation

Batch execution:

```bash
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 11080' --stay --json
```

With `--json`, stdout contains only JSONL and human-readable output goes to stderr. Startup, topology, and tunnel state are reported through events including `hello`, `ready`, `edge.online`, `edge.offline`, `topology`, `tunnel.ready`, and `tunnel.closed`.

Request and result example:

```json
{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:11080","edge":1}}
{"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1","listen":"127.0.0.1:11080","detail":"socks5 127.0.0.1:11080"}}
```

See [XProxy for AI agents](docs/agent.md) for the full JSONL protocol, error codes, and exit codes.

## Notes

- `topo` is the canonical command; `topology` remains an alias.
- A dropped link prunes the edge subtree and destroys related sessions; in-flight streams are not migrated.
- Restarting an edge with the same stable label recovers label-pinned SOCKS / forward-local selection and re-arms forward-remote listeners.
- `ctl port-reuse` is Linux-only; other platforms exit 2 before any network activity.
- Use `--tls-skip-verify` only in self-signed lab environments; production should use a CA or certificate fingerprint.

## Documentation

| Document | Contents |
|---|---|
| [Automation and command reference](docs/agent.md) | CLI, control commands, JSONL, exit codes, Python examples |
| [Transport](docs/transport.md) | TCP / WS / WSS, proxies, decoy, keepalive, reconnect |
| [WSS deployment](docs/deploy-wss.md) | nginx, Caddy, Cloudflare, certificates, long-lived connections |
| [Protocol design](docs/design-v3.md) | v3 protocol, topology, encryption, and module contracts |
| [Troubleshooting](docs/troubleshooting.md) | Common errors and remedies |
| [Benchmarks](tests/bench/README.md) | Reproducing single-hop and two-hop benchmarks |

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Docker two-hop E2E and static artifact checks
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

Static Linux musl build:

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Windows build:

```bash
RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --target x86_64-pc-windows-msvc
```

Windows core functionality and a real OpenSSH pivot are covered by `windows-latest` CI. Linux releases are static ELF binaries with no dynamic interpreter or `NEEDED` dependencies. Windows releases are PE images with a static CRT and still depend on Windows system DLLs.

## Security

> [!WARNING]
> XProxy is only for security research, red/blue-team work, and systems where you have **explicit authorization**. Users must comply with applicable laws and the authorized scope of the target systems. The author accepts no liability for unauthorized use.

- Use a strong password for every link; never use the example password.
- The current authentication model is a per-link password, without multi-user ACLs.
- Report security issues privately through GitHub Security Advisories; do not open a public issue with sensitive details.

## License

[MIT](LICENSE)
