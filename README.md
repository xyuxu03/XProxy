<div align="center">
  <h1>XProxy</h1>
  <p><strong>面向授权安全测试的树形多跳代理</strong></p>
</div>

<p align="center">
  <a href="https://github.com/xyuxu03/XProxy/releases"><img src="https://img.shields.io/github/v/release/xyuxu03/XProxy?style=flat-square" alt="Release"></a>
  <a href="https://github.com/xyuxu03/XProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xyuxu03/XProxy/ci.yml?branch=main&amp;style=flat-square" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-1.85%2B-DEA584?style=flat-square&amp;logo=rust&amp;logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-2EA44F?style=flat-square" alt="Linux and Windows">
</p>

[简体中文](README.md) ｜ [English](README-en.md)

## 简介

XProxy 是一个用 Rust 编写的多级代理工具。hub 是控制节点，edge 逐级接入形成树形拓扑。操作者通过 hub 的交互控制台或 JSONL 控制面，经任意在线 edge 建立 SOCKS5、端口转发、文件传输、命令执行和 SSH 隧道。

每一跳独立进行 Noise 握手，业务流与 RPC 通过 yamux 复用。Linux 发布为静态 musl 二进制，Windows 发布为静态 CRT 的 PE，均不依赖 OpenSSL。

## 特性

- 树形多跳拓扑与稳定节点编号
- 多级 SOCKS5 代理
- 本地与远程端口转发
- 动态 `bind` / `dial` 接入节点
- SSH `-W` 隧道
- 文件上传与下载
- 一次性命令执行，返回真实退出状态
- 每跳独立 Noise 加密，yamux 多路复用
- TCP、WS、WSS 传输
- 出站 HTTP CONNECT / SOCKS5 代理
- WS/WSS 真实 HTTP decoy backend
- 可配置 keepalive 与重连策略
- 交互式控制台、批量命令与 JSONL
- Linux / Windows；Linux 支持端口复用触发

`exec` 只执行一次性命令，不提供交互式远程 shell 或 PTY。

## 安装

从 [Releases](https://github.com/xyuxu03/XProxy/releases/latest) 下载对应平台的裸二进制：

| 平台 | 文件 |
|---|---|
| Linux x86_64 | `xproxy.linux-amd64` |
| Linux ARM64 | `xproxy.linux-arm64` |
| Linux ARMv7 | `xproxy.linux-arm` |
| Windows x86_64 | `xproxy.windows-amd64.exe` |

Linux amd64 安装示例：

```bash
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/xproxy.linux-amd64
curl -LO https://github.com/xyuxu03/XProxy/releases/download/v3.2.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
sudo install -m 0755 xproxy.linux-amd64 /usr/local/bin/xproxy
xproxy version
```

从源码编译需要 Rust 1.85 或更新版本：

```bash
git clone https://github.com/xyuxu03/XProxy.git
cd XProxy
cargo build --release
```

## 使用

### 1. 节点连接

hub 和 edge 都可以监听，也可以主动连接。同一条链路的 hub 与 edge 必须使用相同的 `--passwd`。

edge 监听，hub 主动连接：

```bash
# edge
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# hub
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!'
```

hub 监听，edge 主动连接：

```bash
# hub
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# edge
xproxy edge --connect 192.168.1.20:9999 --passwd 'ChangeMe!'
```

拨号方向只决定谁发起 TCP，不改变 hub / edge 的角色。

### 2. 拓扑与 SOCKS5

进入 hub 控制台后：

```text
topo
enter 1
proxy socks 11080
```

`topo` 同步拓扑并显示节点编号，`enter` 选择后续操作的 edge。本地 SOCKS5 启动后：

```bash
curl --socks5-hostname 127.0.0.1:11080 https://example.com/
```

常用控制命令：

| 命令 | 说明 |
|---|---|
| `topo`（别名 `topology`） | 同步并显示拓扑 |
| `wait [count] [timeout]` | 等待指定数量的 edge 在线 |
| `enter <id\|number\|label>` / `leave` | 选择 edge / 返回 hub |
| `show` / `label [--clear \| <label>]` | 查看当前节点 / 管理标签 |
| `bind <port>` / `dial <ip> <port>` | 动态增加监听 / 拨入节点 |
| `proxy socks <port>` | 开启 SOCKS5 |
| `forward local <rhost> <rport> <lport>` | hub 监听，经 edge 访问目标 |
| `forward remote <lhost> <lport> <rport>` | edge 监听，经 hub 回连目标 |
| `ssh <user@host:port> <dport> key:<path>` | 建立 SSH `-W` 隧道 |
| `exec <command...>` | 执行一次性命令 |
| `file push <local> <remote>` | 上传文件 |
| `file pull <remote> <local>` | 下载文件 |
| `tunnel list` / `tunnel close <id>` | 查看 / 关闭隧道 |
| `help` / `exit` | 帮助 / 退出 |

### 3. 多级代理

以 `hub -> edge1 -> edge2` 为例：

```bash
# edge1：同时接受 hub 和 edge2
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# edge2：连接 edge1
xproxy edge --connect 192.168.1.10:9999 --passwd 'ChangeMe!'

# hub：等待两个节点，选择 edge2 并开启 SOCKS5
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 --socks 11080 --stay
```

`--wait 2` 会等待两个 edge 上线，包括更深层的 edge2。继续增加 edge 层级即可扩展更多跳。

### 4. 端口转发

在 hub 控制台选择目标 edge 后执行：

```text
# hub 监听 18080，经 edge 访问 10.0.0.9:80
forward local 10.0.0.9 80 18080

# edge 监听 18081，经 hub 回连 10.0.0.9:80
forward remote 10.0.0.9 80 18081
```

`forward local` 的 `rhost` 与 `forward remote` 的 `lhost` 使用数值 IP。批量模式中的长生命周期隧道需要 `--stay`。

### 5. 文件与命令

```text
file push ./payload.bin /tmp/payload.bin
file pull /etc/hostname ./hostname
exec uname -a
```

Unix 使用 `/bin/sh -c`，Windows 使用 `cmd.exe /S /C`。exec/SSH 子进程由 Unix process group 或 Windows Job Object 管理，链路拆除时会清理整棵进程树。

`file push` 在远端返回字节计数后完成，`file push` / `file pull` 的结果数据为 `{"bytes":N}`。

## 传输

`--transport` 支持 `tcp`（默认）、`ws` 和 `wss`。

WSS 监听端：

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss \
  --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
```

WSS 拨号端：

```bash
xproxy edge --connect proxy.example.com:9999 --passwd 'ChangeMe!' \
  --transport wss
```

- `--proxy URL`：仅用于 `--connect` 的出站 HTTP CONNECT / SOCKS5 代理。
- `--decoy-backend http://127.0.0.1:8080`：WS/WSS 监听端把非 Upgrade 的 HTTP 请求反代到真实后端。
- `--keepalive DURATION`：TCP keepalive 间隔，默认 30s，`0s` 禁用。
- `--retry-min` / `--retry-max` / `--retry-count`：connect 模式的重连退避与次数策略。
- `--tls-ca`、`--tls-fingerprint`、`--tls-server-name`：WSS 拨号端的证书校验选项。

nginx、Caddy、Cloudflare 和证书配置见 [WSS 部署](docs/deploy-wss.md)，完整参数见 [传输文档](docs/transport.md)。

## 自动化

批量执行：

```bash
xproxy hub --connect 192.168.1.10:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 11080' --stay --json
```

`--json` 下 stdout 只输出 JSONL，人类可读信息转到 stderr。启动、拓扑和隧道状态通过 `hello`、`ready`、`edge.online`、`edge.offline`、`topology`、`tunnel.ready`、`tunnel.closed` 等事件报告。

请求与结果示例：

```json
{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:11080","edge":1}}
{"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1","listen":"127.0.0.1:11080","detail":"socks5 127.0.0.1:11080"}}
```

完整 JSONL 协议、错误码和退出码见 [XProxy for AI agents](docs/agent.md)。

## 注意事项

- `topo` 是标准命令，`topology` 是兼容别名。
- 链路断开后会剪枝 edge 子树并销毁相关会话，在途数据流不会迁移。
- 使用相同稳定 label 重启 edge，可恢复按 label 固定的 SOCKS / forward-local 选择和 forward-remote 监听。
- `ctl port-reuse` 仅支持 Linux，其他平台在联网前以退出码 2 拒绝。
- `--tls-skip-verify` 仅用于自签实验环境，生产环境应使用 CA 或证书指纹。

## 文档

| 文档 | 内容 |
|---|---|
| [自动化与命令参考](docs/agent.md) | CLI、控制命令、JSONL、退出码、Python 示例 |
| [传输层](docs/transport.md) | TCP / WS / WSS、代理、decoy、keepalive、重连 |
| [WSS 部署](docs/deploy-wss.md) | nginx、Caddy、Cloudflare、证书与长连接 |
| [协议设计](docs/design-v3.md) | v3 协议、拓扑、加密与模块契约 |
| [故障排查](docs/troubleshooting.md) | 常见错误与处理方式 |
| [性能测试](tests/bench/README.md) | 单跳 / 两跳基准复现 |

## 开发与验证

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Docker 两跳 E2E 与静态产物检查
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

Linux 静态 musl 构建：

```bash
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

Windows 构建：

```bash
RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --target x86_64-pc-windows-msvc
```

Windows 核心功能与真实 OpenSSH pivot 由 `windows-latest` CI 覆盖。Linux 发布为无动态解释器和 `NEEDED` 依赖的静态 ELF；Windows 发布为静态 CRT 的 PE，仍依赖 Windows 系统 DLL。

## 安全与授权

> [!WARNING]
> XProxy 仅限安全研究、红蓝对抗与**获得明确授权**的系统。使用者必须遵守所在地法律法规及目标系统的授权范围。作者不对任何未授权使用承担责任。

- 为每条链路使用强密码，不要使用文档中的示例密码。
- 当前认证模型是链路密码，不提供多用户 ACL。
- 发现安全问题请通过 GitHub Security Advisories 私下报告，不要在公开 Issue 中披露。

## License

[MIT](LICENSE)
