<div align="center">
  <img src=".github/assets/xproxy-cover.png" alt="XProxy — One binary. Every hop." width="100%">
</div>

<p align="center">
  <a href="#快速开始">快速开始</a> •
  <a href="#核心能力">核心能力</a> •
  <a href="docs/agent.md">文档</a> •
  <a href="https://github.com/xyuxu03/XProxy/releases">下载</a> •
  <a href="README-en.md">English</a>
</p>

<p align="center">
  <a href="https://github.com/xyuxu03/XProxy/releases/latest"><img src="https://img.shields.io/github/v/release/xyuxu03/XProxy?style=for-the-badge&amp;color=0D1422&amp;labelColor=0D1422" alt="Release"></a>
  <a href="https://github.com/xyuxu03/XProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xyuxu03/XProxy/ci.yml?branch=main&amp;style=for-the-badge" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/xyuxu03/XProxy?style=for-the-badge&amp;color=0D1422&amp;labelColor=0D1422" alt="License"></a>
</p>

**XProxy 将多个节点组织成一棵加密代理树。** 同一个 Rust 二进制提供 hub 与 edge 两种角色，让操作者从任意在线 edge 使用 SOCKS5、端口转发、文件传输和一次性命令执行，也让 AI Agent 通过 JSONL 驱动同一控制面。

每一跳独立 Noise 加密，业务流与 RPC 通过 yamux 复用。Linux 与 Windows 均提供可直接运行的发布二进制，不依赖 OpenSSL。

## 核心能力

- **树形多跳**：一个 hub 管理整棵 edge 树，按编号、Peer ID 或稳定 label 选择出口。
- **每跳加密**：`Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`，密码派生 PSK，yamux 独立业务流。
- **完整通道工具集**：SOCKS5、本地 / 远程转发、动态 bind / dial、SSH pivot 与 Linux 端口复用触发。
- **不止于转发**：双向文件传输、一次性 exec、真实退出状态和跨平台进程树清理。
- **适应不同网络路径**：TCP、WS、WSS、出站 HTTP CONNECT / SOCKS5 代理、真实 HTTP decoy backend。
- **为人和 Agent 设计**：交互 TTY、批量脚本与 JSONL 共享命令和结构化事件。

<div align="center">
  <img src=".github/assets/xproxy-workflow.png" alt="XProxy 两跳工作流：hub 连接 edge 1 和 edge 2，并从 edge 2 开启 SOCKS5" width="100%">
</div>

## 快速开始

### 安装

从 [Releases](https://github.com/xyuxu03/XProxy/releases/latest) 下载对应平台资产。Linux amd64 示例：

```bash
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/xproxy.linux-amd64
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
sudo install -m 0755 xproxy.linux-amd64 /usr/local/bin/xproxy
xproxy version
# xproxy 3.2.0
```

发布资产包括 Linux amd64 / arm64 / armv7 和 Windows amd64。Windows 下载 `xproxy.windows-amd64.exe` 即可直接运行。

### 最小单跳代理

在本机打开两个终端；跨主机部署时，将 `127.0.0.1` 替换为 edge 地址。

```bash
# 终端 1：启动 edge
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!'
```

```bash
# 终端 2：连接 edge，等待上线并开启 SOCKS5
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay
```

```bash
# 通过 edge 访问目标
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

同一链路上的 hub 与 edge 必须使用相同密码。实际部署请替换 `ChangeMe!`，并使用强密码。

如果 edge 只能出站，反转拨号方向即可：`hub --listen` + `edge --connect`。角色与逻辑拓扑不变。

## 更多用法

<details>
<summary><strong>本地 / 远程转发、文件传输与 exec</strong></summary>

在 hub 控制面选择目标 edge：

```text
topo
enter 2

# hub 监听 18080，经 edge2 访问 10.0.0.9:80
forward local 10.0.0.9 80 18080

# edge2 监听 18081，经 hub 回连 10.0.0.9:80
forward remote 10.0.0.9 80 18081

file push ./payload.bin /tmp/payload.bin
file pull /etc/hostname ./hostname
exec uname -a

tunnel list
```

`forward local` 的 `rhost` 与 `forward remote` 的 `lhost` 使用数值 IP。批量模式中的长生命周期隧道需要 `--stay`。

`exec` 不是交互式远程 shell，XProxy 不提供 PTY。Unix 使用 `/bin/sh -c`，Windows 使用 `cmd.exe /S /C`；进程组或 Job Object 会负责整棵子进程树的清理。

</details>

<details>
<summary><strong>WSS、反向代理与出站代理</strong></summary>

```bash
# WSS 监听端，证书属于 proxy.example.com
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss \
  --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem

# WSS 拨号端，使用系统信任根校验证书
xproxy edge --connect proxy.example.com:9999 --passwd 'ChangeMe!' \
  --transport wss
```

- `--proxy URL`：connect-only 的出站 HTTP CONNECT / SOCKS5 代理。
- `--decoy-backend http://127.0.0.1:8080`：把 WS/WSS 监听端的普通 HTTP 请求反代到真实后端。
- `--keepalive`、`--retry-min`、`--retry-max`、`--retry-count`：调整保活与重连策略，未传时保持原有默认值。

nginx、Caddy、Cloudflare 和证书配置见 [WSS 部署指南](docs/deploy-wss.md)。

</details>

<details>
<summary><strong>批量脚本与 JSONL 自动化</strong></summary>

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 11080' --stay --json
```

`--json` 下 stdout 只包含 JSONL，人类可读输出转到 stderr。启动、拓扑与隧道状态通过 `hello`、`ready`、`edge.online`、`edge.offline`、`topology`、`tunnel.ready`、`tunnel.closed` 等事件报告。

完整请求 / 结果格式、错误码、Python 客户端和复制即用示例见 [XProxy for AI agents](docs/agent.md)。

</details>

## 文档

| 文档 | 内容 |
|---|---|
| [自动化与命令参考](docs/agent.md) | CLI、控制命令、JSONL、退出码、Python 与完整示例 |
| [传输层](docs/transport.md) | TCP / WS / WSS、出站代理、decoy、keepalive 与重连 |
| [WSS 部署](docs/deploy-wss.md) | nginx、Caddy、Cloudflare、证书与长连接配置 |
| [协议设计](docs/design-v3.md) | 冻结的 v3 协议、拓扑、加密与模块契约 |
| [故障排查](docs/troubleshooting.md) | 常见错误、处理方式与退出码 |
| [性能测试](tests/bench/README.md) | 真实二进制的单跳 / 两跳基准复现 |

<details>
<summary><strong>从源码构建与验证</strong></summary>

需要 Rust 1.85 或更新版本：

```bash
git clone https://github.com/xyuxu03/XProxy.git
cd XProxy
cargo build --release

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Docker 两跳 E2E 与静态产物检查
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

Linux 静态 musl 发布构建：

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Windows 核心功能与真实 OpenSSH pivot 由 `windows-latest` CI 覆盖。Linux 发布为静态 musl ELF；Windows 发布为静态 CRT 的 PE，仍依赖 Windows 系统 DLL。

</details>

## 安全与授权

> [!WARNING]
> XProxy 仅限安全研究、红蓝对抗与**获得明确授权**的系统。使用者必须遵守所在地法律法规及目标系统的授权范围。

- 不要在实际部署中使用示例密码。
- `--tls-skip-verify` 仅用于自签实验环境。
- 当前认证模型是链路密码，不提供多用户 ACL。
- 安全问题请通过 GitHub Security Advisories 私下报告。

---

<p align="center">
  <sub>XProxy · Built for authorized operations · <a href="LICENSE">MIT License</a></sub>
</p>
