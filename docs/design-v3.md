# XProxy v3 设计契约（冻结）

本文件是实现的唯一契约。子代理不得修改模块边界、公共 API、协议字段和退出码。
任何变更必须先由主代理评审并更新本文件。

## 1. 定位

面向授权渗透测试的轻量多跳通道工具：树形拓扑、每跳 Noise 加密、yamux 多路复用、
人与 AI Agent 共用一套控制面。单二进制、无 OpenSSL、musl 静态发布。

## 2. 架构与模块边界

```text
TCP → [TLS/WSS] → Noise 帧 → yamux → streams
```

| 模块 | 目录 | 职责 | 负责 |
|---|---|---|---|
| core | `src/core/` | PeerId、Topology actor、SessionTable、错误 | A |
| wire | `src/wire/` | Noise 握手、CBOR 控制报文、yamux 会话 | A |
| transport | `src/transport/` | TCP/WS/WSS、TLS、重连、心跳、背压 | B |
| platform | `src/platform/` | 平台 shell、进程组/Job Object、控制台关闭事件 | A+C |
| hub | `src/hub/` | hub 运行时、监听、转发目标 | A+C |
| edge | `src/edge/` | SOCKS5、正/反转发、文件、exec、pivot | A+C |
| control | `src/control/` | Command、Executor、JSONL、TTY、shorthand | C |
| ctl | `src/ctl.rs` | port-reuse 等工具命令 | C |

yamux 的 **stream 0 固定为控制流（RPC）**；每个业务会话一条独立 stream。

## 3. 公共 API（冻结）

```rust
#[async_trait]
pub trait Transport {
    async fn bind(&self, addr: &str) -> anyhow::Result<Listener>;
    async fn connect(&self, addr: &str) -> anyhow::Result<Link>;
}

pub struct LinkConfig { /* mode, tls, keepalive, idle_timeout, write_timeout, retry */ }

pub struct Session { /* noise + yamux */ }
impl Session {
    pub async fn handshake(link: Link, cfg: &NoiseConfig) -> anyhow::Result<Session>;
    pub async fn rpc(&self, req: ControlMsg) -> anyhow::Result<ControlMsg>; // req_id + 超时
    pub async fn open_stream(&self, kind: StreamKind) -> anyhow::Result<Stream>;
    pub async fn accept_stream(&self) -> anyhow::Result<Stream>;
}

pub struct Topology { /* epoch, peers, routes 均私有 */ }
impl Topology {
    pub fn route_next(&self, dst: PeerId) -> Option<PeerId>;
    pub fn apply_sync(&mut self, sync: Sync) -> anyhow::Result<()>;
    pub fn on_link_down(&mut self, peer: PeerId) -> Vec<PeerId>;
}
```

## 4. 协议

### 4.1 握手
- `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`。
- 密码经 HKDF 得 PSK；客户端 Noise static **每连接临时生成**。
- `prologue = chain_id`，绑定目标链路，防跨跳重放。
- 握手后双向发送加密 `Hello{version, peer_id, role}`，确认后才进入 yamux。
- 每跳独立密钥，24h 或空闲时重握手。

### 4.2 帧与复用
- TCP：`length_delimited(u16)`，对齐 Noise 65535 上限。
- WS：一个 binary message = 一个 Noise message，不再叠长度前缀。
- yamux：默认流控，连接级 1GiB 上限；控制流独立，避免被大文件流饿死。

### 4.3 控制报文（CBOR）
```cbor
Hello{version, peer_id, role, capabilities}
Sync{epoch, entries:[{id, parent}]}
Open{req_id, kind, target}          // connect / listen / dial_back / exec / file_push / file_pull / shell
OpenAck{req_id, stream_id, ok, error}
Ping / Pong
Close{stream_id, reason}
```
所有 `Open/OpenAck` 必须携带 `req_id` 与 `stream_id`。

### 4.4 转发语义（写死）
- `forward local <rhost> <rport> <lport>`：hub 监听 `lport`，向 edge 发 `Open{connect, rhost:rport}`。
- `forward remote <lhost> <lport> <rport>`：hub 向 edge 发 `Open{listen, rport}`；edge 接受后回发
  `Open{dial_back, lhost:lport}`，hub 拨通并**等待 OpenAck 后才进入数据转发**。

## 5. Agent 控制面（JSONL）

```json
{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080","edge":1}}
{"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1","listen":"127.0.0.1:1080"}}
{"v":1,"type":"event","event":"edge.online","data":{"edge":1,"addr":"10.0.0.11:51234"}}
```

- 启动先发 `hello`，监听就绪发 `event:ready`；`--json` 时 stdout 只含 JSONL，人类日志走 stderr。
- TTY、`-c/--script`、JSONL 共用同一 `Command` 与 `Executor`。
- shorthand：`--wait N --edge 1 --socks 1080 --stay --json` → `wait; topo; enter; proxy socks`。
  长隧道（socks/forward/bind/ssh）必须 `--stay`，否则返回用法错误。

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

## 6. 命令清单

`topo`（别名 `topology`）、`wait`、`enter`、`leave`、`show`、`label`、`bind`、`dial`、`ssh`、`exec`、
`file push`、`file pull`、`proxy socks`、`forward local`、`forward remote`、
`tunnel list`、`tunnel close`、`help`、`exit`。

## 7. 硬约束（来自 Go 版教训）

1. 禁止包级全局可变状态；注册表归 actor 所有。
2. 禁止无类型 channel 与 EOF 哨兵；使用有界 channel + 显式取消。
3. 每个请求/响应必须带关联 ID，所有等待必须有超时。
4. 会话必须有监督任务与看门狗；分配失败返回 `Result`，不得用合法 ID 当哨兵。
5. 禁止火忘式命令；CLI 的 `ok` 必须反映真实操作结果。
6. 重连必须触发拓扑重同步（`Sync.epoch`），链路断开即剪枝并销毁相关会话。
7. 控制面与数据面分离，任何慢消费者不得阻塞整条链路。

## 8. 技术选型

tokio、snow、yamux、tokio-tungstenite、tokio-rustls/rustls（`ring`，禁 `aws_lc_rs`）、
clap、serde + ciborium（线上）、serde_json（控制面）、tracing、bytes、dashmap、tokio-util。
平台依赖按 target 限定：Unix 使用 `libc` 做进程组信号，Windows 使用 `windows-sys`
做 Job Object 与线程恢复；不改变其它平台的依赖图。
发布：musl 静态，`lto=fat codegen-units=1 panic=abort strip=symbols`，`cargo zigbuild`。

## 9. 验收

- `cargo fmt/clippy/test` 全绿。
- 单跳与两跳：SOCKS5、`forward local`、`forward remote`、`file push/pull`、`exec` 全通。
- WSS 自签链路可用，Docker 多跳 E2E 通过。
- 断线重连后隧道恢复，无内存/FD 泄漏。
- 与 `legacy/go` 同机吞吐对比无显著回退。

## 10. v3.x additive CLI/transport knobs（主代理已批准）

本节仅记录向后兼容的传输增量；不修改 §3–§9 的冻结协议、公共 API、控制面
JSONL 或退出码，默认行为保持不变。

- `--proxy URL`：hub/edge 的出站拨号代理，仅用于 `--connect`。支持
  `http://`、`https://`（HTTP CONNECT）和 `socks5://`、`socks5h://`
  （SOCKS5），可带 userinfo。URL 只接受 scheme + 可选 userinfo + host +
  port；path/query/fragment、bare IPv6、非法 host/port 在联网前以退出码 `2`
  拒绝，日志/错误中的凭证脱敏。未设置时 `LinkConfig.proxy = None`，行为不变。
- `--decoy-backend URL`：WS/WSS 监听端对非 Upgrade HTTP 请求的真实后端，
  仅接受 `http://host[:port]`（无 path/query/fragment/userinfo）。未设置时
  继续使用原有静态诱饵页；该 flag 不改变 WebSocket、Noise 或控制面协议。
- `--keepalive DURATION`：listen/connect 均可用的 TCP keepalive 间隔。未设置
  时保持 30s；`0s` 写入 `None` 禁用；其它值写入 `LinkConfig.keepalive`。
  应用层 wire ping 仍固定 30s。
- `--retry-min`、`--retry-max`、`--retry-count`：仅 connect 模式可用；未设置
  任何 retry flag 时 `LinkConfig.retry = None`，运行时保持旧角色策略
  （hub 10s / edge 5s 上限、500ms initial、factor 2、无 jitter、无限次数）。
  设置任一 flag 时构造 `RetryPolicy`：未指定项沿用角色默认值，min/max 必须
  >0 且 max>=min，count 0 表示无限、N>=1 为 `Some(N)`；Supervisor 算法与
  `XT::supervisor` 公共行为不变。
- 平台执行模型：`exec` 在 Unix 使用 `/bin/sh -c`，Windows 使用
  `cmd.exe /S /C`；JSON argv 保留既有 POSIX `/bin/sh` 引用契约，Windows 原始
  字符串/对象命令按 cmd 语义执行，不通过改变 wire target 来猜测目标 OS。
  所有 exec/SSH 子进程在 Unix 进入独立 process group，Windows 在恢复初始线程前
  加入 `KILL_ON_JOB_CLOSE` Job Object；显式清理和意外 drop 都杀整棵树。
- 平台关闭事件：Unix 保持 SIGINT=130、SIGTERM=143；Windows Ctrl-C/Break=130，
  console close/logoff/shutdown=143。`ctl port-reuse` 仅 Linux 可用，其它平台
  在联网前以退出码 `2` 明确拒绝。Windows 文本语法保留盘符/UNC 反斜杠，文件
  路径继续使用 `PathBuf`。
- 发布资产使用裸二进制 `xproxy.linux-amd64`、`xproxy.linux-arm64`、
  `xproxy.linux-arm` 与 `xproxy.windows-amd64.exe`，附统一 `SHA256SUMS`；不使用
  tar.gz/zip 或逐资产 `.sha256`。Windows 目标为 `x86_64-pc-windows-msvc` 且启用
  `+crt-static`，仍依赖 Windows 系统 DLL，不宣称零系统依赖。

部署与运维说明见 [`deploy-wss.md`](deploy-wss.md) 和
[`transport.md`](transport.md)。
