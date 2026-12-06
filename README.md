# XProxy

XProxy 是一个 Rust 编写的树形多跳代理，面向授权渗透测试。hub 作为控制根，多个
edge 逐级接入形成树形拓扑；每一跳独立 Noise 加密，业务流与 RPC 通过 yamux 复用。
Linux 发布为静态 musl 单二进制；Windows 发布为静态 CRT 的 PE（仍依赖系统
DLL）。两端均不依赖 OpenSSL。

版本：**3.0.0**。

> 仅在获得明确授权的系统上使用 XProxy。

## 构建

需要 Rust 1.85 或更新版本。

```bash
# 开发构建
cargo build

# 本地优化构建
cargo build --release

# musl 静态发布（需要 cargo-zigbuild 与 zig）
cargo zigbuild --release --target x86_64-unknown-linux-musl

# Windows 发布构建（C 运行时静态链接进二进制）
RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --target x86_64-pc-windows-msvc
```

发布资产为各平台**裸二进制**（无归档包装）：`xproxy.linux-amd64`、
`xproxy.linux-arm64`、`xproxy.linux-arm`、`xproxy.windows-amd64.exe`，
以及 `SHA256SUMS`。发布配置使用 `lto=fat`、`codegen-units=1`、
`panic=abort`、`strip=symbols`。

Linux 下载后 `chmod +x` 一次即可直接运行；Windows 下载
`xproxy.windows-amd64.exe` 直接运行。

Windows 产物通过 `+crt-static` 把 C 运行时静态链接进二进制
（不携带 VCRUNTIME/MSVCP DLL），但它仍是普通 PE 文件，依赖
Windows 系统 DLL（如 `kernel32`、`ws2_32`、`bcrypt`），不是
“零系统依赖”的产物。核心功能（hub/edge/SOCKS/forward/exec/file）
由 `windows-latest` CI 全量测试覆盖。

## 核心概念

- **hub**：控制根。运行交互/JSONL 控制面，维护在线拓扑，并在本机暴露
  SOCKS5、`forward local`、`bind` 等监听。它通过选中的 edge 访问目标网络。
- **edge**：部署在目标侧的节点。向上连接 hub 或父 edge（也可由父侧拨入），
  实际执行 dial、`forward remote` 监听、`exec` 和文件传输。多个 edge 逐级
  连接形成树。
- **edge 编号**：拓扑里的每个 edge 有稳定编号；`--edge 1` 选中第一个在线
  edge，`--edge 2` 选中更深一层的 edge。多跳只是 edge 之间再连一层，没有
  额外的“node”角色。
- **链路方向**：`edge --listen` + `hub --connect` 表示 hub 主动连 edge；
  `hub --listen` + `edge --connect` 表示 edge 主动连 hub。两种方式只决定谁
  发起 TCP，不改变 hub/edge 的角色。

## 快速开始

同一条链路上的 hub 与 edge 必须使用相同的 `--passwd`。

### 交互式（人类）

```bash
# 终端 1：edge 监听 hub 接入
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# 终端 2：hub 连接 edge，进入 TTY 控制面
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!'
```

在 hub 的 TTY 里手动选择 edge：

```text
topo
enter 1
proxy socks 11080
```

### 一条命令 / 自动化

`--wait` 是就绪屏障，主要给 `-c`/`--script`、JSONL 和 CI 使用；交互式可以省略。

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay
```

验证：

```bash
curl --socks5-hostname 127.0.0.1:11080 http://10.0.0.5/
```

也可以反向建立连接：

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!'
xproxy edge --connect 10.0.0.5:9999 --passwd 'ChangeMe!'
```

## 子命令

```text
xproxy hub  [--listen host:port | --connect host:port] --passwd string \
  [--proxy URL] [--decoy-backend URL] [--keepalive DURATION] \
  [--retry-min DURATION] [--retry-max DURATION] [--retry-count N] [控制参数]
xproxy edge (--listen host:port | --connect host:port) --passwd string \
  [--proxy URL] [--decoy-backend URL] [--keepalive DURATION] \
  [--retry-min DURATION] [--retry-max DURATION] [--retry-count N]
xproxy ctl port-reuse start|stop --rhost host --rport port [--lport port] [--json]
xproxy version
```

| 命令 | 作用 |
|---|---|
| `xproxy hub` | 启动 hub 及交互/批量控制面。 |
| `xproxy edge` | 启动 edge 监听或出站连接。 |
| `xproxy ctl port-reuse start` | 发送端口复用启动触发串 `rkon`。 |
| `xproxy ctl port-reuse stop` | 发送端口复用停止触发串 `rkoff`。 |
| `xproxy version` | 输出 `xproxy 3.0.0`。 |

### Hub 参数

| 参数 | 说明 |
|---|---|
| `--listen host:port` | 监听 edge 连接。 |
| `--connect host:port` | 连接 edge 监听地址。 |
| `--proxy URL` | 仅用于 `--connect` 出站拨号的 HTTP CONNECT / SOCKS5 代理；支持 `http://`、`https://`、`socks5://`、`socks5h://` 和 userinfo。 |
| `--decoy-backend URL` | WS/WSS 监听端对非 Upgrade HTTP 请求反代的真实后端；需要 `--listen` 和 `--transport ws\|wss`。 |
| `--keepalive DURATION` | TCP keepalive 间隔；未传 30s，`0s` 禁用；监听和拨号均可用。 |
| `--retry-min DURATION` | 重连退避下限；仅 connect；未传 500ms。 |
| `--retry-max DURATION` | 重连退避上限；仅 connect；未传 hub 10s / edge 5s。 |
| `--retry-count N` | 重连次数上限；仅 connect；0 无限，N>=1 为 Some(N)。 |
| `--passwd string` | 设置每跳 Noise 认证密码。 |
| `-c, --command commands` | 执行以 `;` 或换行分隔的批量命令。 |
| `--script file` | 从文件读取批量命令。 |
| `--json` | stdout 只输出 JSONL，人类可读输出转到 stderr。 |
| `--stay` | 批量结束后继续运行，保持代理与转发监听。 |
| `--no-banner` | 不显示交互 banner。 |
| `--wait N` | 自动化/批量模式的就绪屏障：等待至少 N 个在线 edge（简写 `wait N`，包含多跳 edge）。交互式可省略。 |
| `--wait-timeout 30s` | `--wait` 超时，最小 1s，默认 30s。 |
| `--edge id\|number\|label` | 选择一个在线 edge（简写 `topo; enter`）。 |
| `--socks port` | 为选中的 edge 开启 SOCKS5（简写 `proxy socks`）。 |
| `--forward-local rhost:rport:lport` | 本地转发：hub 监听 `lport`，入站连接经选中的 edge 访问 `rhost:rport`（可重复）。 |
| `--forward-remote lhost:lport:rport` | 远程转发：选中的 edge 监听 `rport`，入站连接经 hub 回连 `lhost:lport`（可重复）。 |

`--listen` 与 `--connect` 互斥；`-c` 与 `--script` 互斥。`--socks`、
`--forward-local` 与 `--forward-remote` 都需要先用 `--edge` 选中一个在线
edge。长隧道（`proxy socks`、
`forward local`、`forward remote`、`bind`、`ssh`）在批量模式下必须配合
`--stay`，否则返回用法错误。

### Edge 参数

| 参数 | 说明 |
|---|---|
| `--listen host:port` | 监听 hub 连接。 |
| `--connect host:port` | 连接 hub 监听地址。 |
| `--proxy URL` | 仅用于 `--connect` 出站拨号的 HTTP CONNECT / SOCKS5 代理；支持 `http://`、`https://`、`socks5://`、`socks5h://` 和 userinfo。 |
| `--decoy-backend URL` | WS/WSS 监听端对非 Upgrade HTTP 请求反代的真实后端；需要 `--listen` 和 `--transport ws\|wss`。 |
| `--keepalive DURATION` | TCP keepalive 间隔；未传 30s，`0s` 禁用；监听和拨号均可用。 |
| `--retry-min DURATION` | 重连退避下限；仅 connect；未传 500ms。 |
| `--retry-max DURATION` | 重连退避上限；仅 connect；未传 hub 10s / edge 5s。 |
| `--retry-count N` | 重连次数上限；仅 connect；0 无限，N>=1 为 Some(N)。 |
| `--passwd string` | 设置每跳 Noise 认证密码。 |

### 传输与 WSS

hub 与 edge 都支持 `--transport tcp|ws|wss`，默认 `tcp`。WSS 使用 rustls/ring：

| 参数 | 说明 |
|---|---|
| `--transport wss` | WebSocket over TLS。 |
| `--proxy URL` | 仅用于 `--connect` 出站拨号：`http://`/`https://`（HTTP CONNECT）或 `socks5://`/`socks5h://`，支持 userinfo。 |
| `--decoy-backend URL` | 仅 WS/WSS 监听端：非 Upgrade 请求反代到 `http://host[:port]` 真实后端；未设置时保持静态诱饵页。 |
| `--keepalive DURATION` | TCP keepalive 间隔；未传 30s，`0s` 禁用。 |
| `--retry-min DURATION` | 重连退避下限；仅 connect；未传 500ms。 |
| `--retry-max DURATION` | 重连退避上限；仅 connect；未传 hub 10s / edge 5s。 |
| `--retry-count N` | 重连次数上限；仅 connect；0 无限，N>=1 为 Some(N)。 |
| `--tls-cert PEM` / `--tls-key PEM` | WSS 监听端证书链与私钥，必须成对提供。 |
| `--tls-ca PEM` | WSS 拨号端额外信任的 CA bundle，可重复。 |
| `--tls-fingerprint SHA-256` | WSS 拨号端固定服务端证书指纹（64 位十六进制）。 |
| `--tls-server-name NAME` | WSS 拨号端覆盖 SNI/证书名。 |
| `--tls-skip-verify` | 仅自签实验环境跳过证书校验；与 `--tls-fingerprint` 互斥。 |

TLS 参数只用于 `--transport wss`。监听端需要证书/私钥；拨号端使用 CA、
指纹、SNI 或跳过校验。CLI 目前不暴露客户端证书 mTLS 参数。

`--proxy` 只接受 scheme + 可选 userinfo + host + port；不允许 path、query、
fragment，bare IPv6 必须加 bracket，host 不允许空白/控制字符/反斜杠。无
`--connect` 时传参、非法 scheme/URL 都在打开网络前以退出码 `2` 拒绝，日志/
错误中的凭证会脱敏；默认不存在代理时行为不变。

`--decoy-backend` 仅接受 `http://host[:port]`，不接受 path、query、fragment、
userinfo 或 `https` 后端。普通 HTTP 请求会转发 method/path/query/body，处理
`Content-Length` 与 chunked，请求体上限 1 MiB、head 上限 16 KiB，并过滤
hop-by-hop headers；后端失败返回 502/504，超限/不支持返回 413/417。慢后端
使用 listener 的 accept 并发预算，不会阻塞已建立的 WebSocket。

`--keepalive` 未传时保持 TCP keepalive 30s；`0s` 为 `None` 禁用，其它值
写入 `LinkConfig.keepalive`。wire 应用层 ping 仍固定 30s。

`--retry-min`/`--retry-max`/`--retry-count` 仅 connect 模式可用；listen-only
传任一 retry flag 以退出码 `2` 拒绝。未传任何 retry flag 时
`LinkConfig.retry = None`，运行时继续使用 hub 10s / edge 5s 上限、500ms
initial、factor 2、无 jitter、无限次数。只要设置任一 retry flag，就构造
`RetryPolicy`：未指定项使用上述角色默认值；min/max 必须 >0 且 max>=min；
`--retry-count 0` 表示无限，N>=1 写入 `Some(N)`。Supervisor 算法不变。

```bash
# hub 通过 HTTP CONNECT 出站
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --proxy http://user:pass@proxy.example:3128

# 调整 keepalive 与重连策略（connect-only）
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --keepalive 45s --retry-min 250ms --retry-max 8s --retry-count 5

# WS listener 反代到真实 HTTP 后端
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080

# WSS listener
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem

# WSS dialer (choose CA, fingerprint, or skip-verify)
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/ca.crt --tls-server-name xproxy.example
```

nginx/Caddy/Cloudflare、path、SNI、证书链与长连接超时见
[docs/deploy-wss.md](docs/deploy-wss.md)。

## 控制命令

| 命令 | 说明 |
|---|---|
| `help` / `exit` | 显示帮助 / 退出。 |
| `topo`（别名 `topology`） | 同步并显示树形拓扑。 |
| `wait [count] [timeout_seconds]` | 等待至少 count 个在线 edge 接入。 |
| `enter <id\|number\|label>` | 选择操作目标 edge；返回 hub 使用 `leave`。 |
| `leave` | 返回 hub 上下文。 |
| `show` | 显示所选 edge 编号与标签。 |
| `label [--clear \| <label>]` | 查看、设置或清空标签。 |
| `bind <port>` | 在 hub 上增加一个供 edge 接入的监听端口。 |
| `dial <ip> <port>` | 从 hub 拨号接入一个 edge 监听地址。 |
| `ssh <user@host:port> <dport> key:<path>` | 通过系统 `ssh -W` 建立 SSH 隧道（Windows 需系统 OpenSSH 客户端，`ssh.exe` 在 PATH）。 |
| `exec <command...>` | 在所选上下文执行命令并返回输出/退出状态。 |
| `file push <local> <remote>` | 推送文件到所选上下文。 |
| `file pull <remote> <local>` | 从所选上下文拉取文件。 |
| `proxy socks <port>` | 在本地开启到所选上下文的 SOCKS5 代理。 |
| `forward local <rhost> <rport> <lport>` | hub 监听 `lport`，经所选 edge 访问 `rhost:rport`。 |
| `forward remote <lhost> <lport> <rport>` | 所选 edge 监听 `rport`，回连 hub 的 `lhost:lport`。 |
| `tunnel list` | 列出已注册隧道。 |
| `tunnel close <id>` | 关闭指定隧道。 |

`exec` 不是交互式 shell：必须提供命令。文本和 JSON 字符串/对象保留原始 shell
片段；JSON 数组按 argv 列表为 `/bin/sh` 安全引用后执行。Unix 使用
`/bin/sh -c`，Windows 使用 `cmd.exe /S /C`；JSON argv 保持 POSIX 引用契约，
Windows 原始命令按 cmd 语义执行。所有 exec/SSH 子进程由 Unix process group
或 Windows Job Object 管理，显式清理和链路拆除都会杀整棵进程树。结果数据包含
`output`、`exit_code`、`signal`、`status` 和 `human`；非零退出码是已完成的
命令结果，不再伪造成功。

`file push` 只有在远端 sink 返回字节计数 receipt 后才成功；`file push`/`file pull`
的结果数据为 `{"bytes": N}`。控制面结果本身不内嵌 SHA-256；E2E 测试会独立校验
源文件与远端/回传文件的 SHA-256。

链路断开会剪枝 edge 子树并销毁相关会话，同时触发拓扑重同步。使用相同稳定 label
重启 edge 可恢复按 label 固定的 SOCKS/forward-local 选择和 forward-remote 重挂载；
已建立的应用层流不会被透明迁移。

## 批量与 JSONL

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 1080' --stay --json
```

- 启动先发 `hello` 事件，监听就绪发 `ready` 事件。
- 运行期事件包括 `edge.online`、`edge.offline`、`topology`、`tunnel.ready`、
  `tunnel.closed`。
- 请求为 `{"v":1,"id":"a1","type":"request","cmd":"...","args":{...}}`。
- 结果为 `{"v":1,"id":"a1","type":"result","cmd":"...","ok":true,"data":{...}}`。
- 失败时 `ok:false`，并带 `error{code,message,retryable,hint}`。
- `--json` 下 stdout 只含 JSONL，人类日志走 stderr。

完整协议、错误码与 Python 示例见 [docs/agent.md](docs/agent.md)。

### 退出码

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 运行/IO 错误 |
| 2 | 用法/脚本错误 |
| 3 | 认证或握手失败 |
| 4 | 超时 |
| 5 | 协议版本不匹配 |
| 6 | 传输拨号/监听失败 |
| 7 | edge 或隧道不存在、离线 |
| 130 / 143 | SIGINT / SIGTERM |

## 端口复用

```bash
# 开启 iptables 复用规则（需要 root）
xproxy ctl port-reuse start --rhost 192.168.204.135 --rport 80

# 关闭
xproxy ctl port-reuse stop --rhost 192.168.204.135 --rport 80
```

`--rhost` 与 `--rport` 必填。`--lport` 仅供脚本记录本地重定向端口，程序校验后
不会发送。该功能仅支持 Linux，其它平台在联网前以退出码 `2` 明确拒绝。
使用 `SIGINT`/`SIGTERM` 退出以清理规则。

## 验证

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# 单跳 / 两跳 / 重连 / WS / WSS / bind+dial / SSH pivot / ctl
cargo test --test single_hop
cargo test --test two_hop
cargo test --test reconnect
cargo test --test ws_e2e
cargo test --test wss_e2e
cargo test --test bind_dial
cargo test --test ssh_pivot
cargo test --test ctl_port_reuse
cargo test --test soak

# Docker 两跳 E2E 与静态产物检查
bash tests/docker/run.sh
bash tests/docker/check-static.sh
```

资源 soak 已存在并通过：约 92 秒，FD 稳定，无显著 RSS 增长；与 legacy/Go 的
公平性能对比仍在评估中。

### 当前性能快照

数据泵使用 64 KiB 缓冲区，以平衡系统调用开销、yamux 流控延迟和单流内存占用；
下列数值都基于该固定缓冲区大小，是实测结果，不代表普适保证。

- 独立单跳 TCP：**538.2 / 538.1 / 556.8 MiB/s**（旧 Go 实现均值
  **544.4 MiB/s**，与上述结果同一水平）。
- 明文 WS 单跳均值：**约 657.8 MiB/s**。
- 两跳 TCP：**约 379.4 MiB/s**，负载波动较大；第二跳中继存在实际成本。
- 旧 Go 等价两跳配置未能完成拓扑注册，因此没有可信的 Go 两跳比值；这不表示
  所有传输方式都与旧实现持平。

复现命令与环境说明将记录在
[`tests/bench/README.md`](tests/bench/README.md)。

协议、传输、WSS 部署与故障排查见 [docs/protocol.md](docs/protocol.md)、
[docs/transport.md](docs/transport.md)、[docs/deploy-wss.md](docs/deploy-wss.md)、
[docs/troubleshooting.md](docs/troubleshooting.md)。
