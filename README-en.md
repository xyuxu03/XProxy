<div align="center">
  <img src=".github/assets/xproxy-cover.png" alt="XProxy — One binary. Every hop." width="100%">
</div>

<p align="center">
  <a href="#quick-start">Quick start</a> •
  <a href="#capabilities">Capabilities</a> •
  <a href="docs/agent.md">Docs</a> •
  <a href="https://github.com/xyuxu03/XProxy/releases">Download</a> •
  <a href="README.md">简体中文</a>
</p>

<p align="center">
  <a href="https://github.com/xyuxu03/XProxy/releases/latest"><img src="https://img.shields.io/github/v/release/xyuxu03/XProxy?style=for-the-badge&amp;color=0D1422&amp;labelColor=0D1422" alt="Release"></a>
  <a href="https://github.com/xyuxu03/XProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xyuxu03/XProxy/ci.yml?branch=main&amp;style=for-the-badge" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/xyuxu03/XProxy?style=for-the-badge&amp;color=0D1422&amp;labelColor=0D1422" alt="License"></a>
</p>

**XProxy organizes distributed nodes into one encrypted proxy tree.** The same Rust binary provides hub and edge roles, letting operators use SOCKS5, port forwarding, file transfer, and one-shot command execution through any online edge, while AI agents drive the same control plane through JSONL.

Every hop is independently encrypted with Noise, and business streams and RPC are multiplexed with yamux. Linux and Windows releases run directly without OpenSSL.

## Capabilities

- **Tree-shaped multi-hop**: one hub manages the entire edge tree, with egress selection by number, peer ID, or stable label.
- **Encrypted per hop**: `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`, password-derived PSKs, and independent yamux business streams.
- **Complete tunneling toolkit**: SOCKS5, local / remote forwarding, dynamic bind / dial, SSH pivot, and a Linux port-reuse trigger.
- **More than forwarding**: bidirectional files, one-shot exec, real exit status, and cross-platform process-tree cleanup.
- **Adapt to different network paths**: TCP, WS, WSS, outbound HTTP CONNECT / SOCKS5 proxies, and a real HTTP decoy backend.
- **Designed for people and agents**: interactive TTY, batch scripts, and JSONL share commands and structured events.

<div align="center">
  <img src=".github/assets/xproxy-workflow.png" alt="XProxy two-hop workflow: the hub connects edge 1 and edge 2, then opens SOCKS5 through edge 2" width="100%">
</div>

## Quick start

### Install

Download the asset for your platform from [Releases](https://github.com/xyuxu03/XProxy/releases/latest). Linux amd64 example:

```bash
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/xproxy.linux-amd64
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
sudo install -m 0755 xproxy.linux-amd64 /usr/local/bin/xproxy
xproxy version
# xproxy 3.2.0
```

Release assets cover Linux amd64 / arm64 / armv7 and Windows amd64. On Windows, download `xproxy.windows-amd64.exe` and run it directly.

### Minimal single-hop proxy

Open two terminals on one machine. For separate hosts, replace `127.0.0.1` with the edge address.

```bash
# Terminal 1: start the edge
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!'
```

```bash
# Terminal 2: connect, wait for the edge, and open SOCKS5
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay
```

```bash
# Reach a target through the edge
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

The hub and edge on the same link must use the same password. Replace `ChangeMe!` with a strong password for real deployments.

If the edge can only dial out, reverse the dialing direction with `hub --listen` + `edge --connect`. The roles and logical topology stay the same.

## More workflows

<details>
<summary><strong>Local / remote forwarding, files, and exec</strong></summary>

Select the target edge in the hub control plane:

```text
topo
enter 2

# The hub listens on 18080 and reaches 10.0.0.9:80 through edge2
forward local 10.0.0.9 80 18080

# Edge2 listens on 18081 and reaches 10.0.0.9:80 back through the hub
forward remote 10.0.0.9 80 18081

file push ./payload.bin /tmp/payload.bin
file pull /etc/hostname ./hostname
exec uname -a

tunnel list
```

Use a numeric IP for `rhost` in `forward local` and `lhost` in `forward remote`. Long-lived tunnels require `--stay` in batch mode.

`exec` is not an interactive remote shell, and XProxy does not provide a PTY. Unix uses `/bin/sh -c`; Windows uses `cmd.exe /S /C`. Process groups or Job Objects clean up the whole child process tree.

</details>

<details>
<summary><strong>WSS, reverse proxies, and outbound proxies</strong></summary>

```bash
# WSS listener with a certificate for proxy.example.com
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss \
  --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem

# WSS dialer using system trust roots
xproxy edge --connect proxy.example.com:9999 --passwd 'ChangeMe!' \
  --transport wss
```

- `--proxy URL`: connect-only outbound HTTP CONNECT / SOCKS5 proxy.
- `--decoy-backend http://127.0.0.1:8080`: reverse-proxy ordinary HTTP requests on a WS/WSS listener to a real backend.
- `--keepalive`, `--retry-min`, `--retry-max`, `--retry-count`: tune keepalive and reconnect behavior; omitted flags preserve the legacy defaults.

See the [WSS deployment guide](docs/deploy-wss.md) for nginx, Caddy, Cloudflare, and certificate configuration.

</details>

<details>
<summary><strong>Batch scripts and JSONL automation</strong></summary>

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 11080' --stay --json
```

With `--json`, stdout contains only JSONL and human-readable output goes to stderr. Startup, topology, and tunnel state are reported through events including `hello`, `ready`, `edge.online`, `edge.offline`, `topology`, `tunnel.ready`, and `tunnel.closed`.

See [XProxy for AI agents](docs/agent.md) for request/result formats, error codes, a Python client, and copy-paste examples.

</details>

## Documentation

| Document | Contents |
|---|---|
| [Automation and command reference](docs/agent.md) | CLI, control commands, JSONL, exit codes, Python, and complete examples |
| [Transport](docs/transport.md) | TCP / WS / WSS, outbound proxies, decoy, keepalive, and reconnect |
| [WSS deployment](docs/deploy-wss.md) | nginx, Caddy, Cloudflare, certificates, and long-lived connections |
| [Protocol design](docs/design-v3.md) | Frozen v3 protocol, topology, encryption, and module contracts |
| [Troubleshooting](docs/troubleshooting.md) | Common errors, remedies, and exit codes |
| [Benchmarks](tests/bench/README.md) | Reproducing single-hop and two-hop benchmarks with real binaries |

<details>
<summary><strong>Build from source and verify</strong></summary>

Rust 1.85 or newer is required:

```bash
git clone https://github.com/xyuxu03/XProxy.git
cd XProxy
cargo build --release

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Docker two-hop E2E and static artifact checks
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

Static Linux musl release build:

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Windows core functionality and a real OpenSSH pivot are covered by `windows-latest` CI. Linux releases are static musl ELF binaries; Windows releases are PE images with a static CRT and still depend on Windows system DLLs.

</details>

## Security and authorization

> [!WARNING]
> XProxy is only for security research, authorized red/blue-team work, and systems where you have **explicit authorization**. Users must comply with applicable laws and the authorized scope of the target systems.

- Never use the example password in a real deployment.
- Use `--tls-skip-verify` only in self-signed lab environments.
- The current authentication model is a per-link password, without multi-user ACLs.
- Report security issues privately through GitHub Security Advisories.

---

<p align="center">
  <sub>XProxy · Built for authorized operations · <a href="LICENSE">MIT License</a></sub>
</p>
