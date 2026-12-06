# XProxy 传输层（Rust 实现）

本文描述当前 Rust 二进制的传输行为。协议与加密的冻结契约见
[design-v3.md](design-v3.md)；WSS 的前置反代部署见
[deploy-wss.md](deploy-wss.md)。

## 1. 总体结构

```text
TCP -> [TLS/WSS] -> Noise 帧 -> yamux -> streams
```

- `--transport tcp`（默认）：裸 TCP，Noise 帧使用 `u16` 长度前缀。
- `--transport ws`：明文 WebSocket；一个 binary message 承载一个 Noise message。
- `--transport wss`：WebSocket over TLS；TLS 使用 rustls/ring，ALPN 默认
  `http/1.1`。
- 每一跳独立建立连接并独立进行 Noise 握手；WS/WSS 只替换底层字节流，
  不改变 yamux 会话、拓扑或控制面协议。
- 当前实现使用 HTTP/1.1 Upgrade 建立 WebSocket；不支持 HTTP/2
  multiplexing，也不要求自定义 `Sec-WebSocket-Protocol`。

## 2. 地址与监听

| 模式 | `--connect` 地址 | `--listen` 地址 |
|---|---|---|
| `tcp` | `host:port` | `host:port` |
| `ws` | `ws://host[:port][/path]` 或 `host:port` | `host:port` |
| `wss` | `wss://host[:port][/path]` 或 `host:port` | `host:port` |

- `--listen` 始终是裸 `host:port`；URL scheme 由 `--transport` 决定。
- WS/WSS 的 `--connect` 完整 URL 中 path 会保留；裸 `host:port` 使用默认
  path `/`。
- 监听端按 HTTP method、`Upgrade: websocket`、`Connection: upgrade` 和
  `Sec-WebSocket-Key` 分类，不强制校验 path；前置反代应把期望的 path 原样
  转发到监听端。
- WSS 监听端需要证书/私钥；WSS 拨号端可使用系统根、`--tls-ca`、
  `--tls-fingerprint`、`--tls-server-name` 或仅实验环境的
  `--tls-skip-verify`。CLI 不暴露客户端证书 mTLS 参数。

## 3. 传输 flags

两个角色（`hub` 与 `edge`）使用同一组传输参数：

| Flag | 作用 |
|---|---|
| `--transport tcp\|ws\|wss` | 选择底层传输，默认 `tcp`。 |
| `--proxy URL` | 仅用于 `--connect` 拨号的上游 HTTP CONNECT / SOCKS5 代理。 |
| `--decoy-backend URL` | WS/WSS 监听端对非 Upgrade 请求使用的真实 HTTP 后端。 |
| `--keepalive DURATION` | TCP keepalive 间隔；未传 30s，`0s` 禁用；listen/connect 均可用。 |
| `--retry-min DURATION` | 重连退避下限；仅 connect；未传 500ms。 |
| `--retry-max DURATION` | 重连退避上限；仅 connect；未传 hub 10s / edge 5s。 |
| `--retry-count N` | 重连次数上限；仅 connect；0 无限，N>=1 为 `Some(N)`。 |
| `--tls-cert` / `--tls-key` | WSS 监听端证书链与私钥，必须成对提供。 |
| `--tls-ca` | WSS 拨号端额外信任的 CA bundle，可重复。 |
| `--tls-fingerprint` | WSS 拨号端固定服务端叶证书 SHA-256 指纹。 |
| `--tls-server-name` | WSS 拨号端覆盖 SNI/证书名。 |
| `--tls-skip-verify` | 仅自签实验环境跳过证书校验；与 `--tls-fingerprint` 互斥。 |

### 3.1 `--proxy`

`--proxy` 是 XProxy **自己发起出站连接**时使用的代理，不是前置反向代理：

```bash
xproxy hub --connect 10.0.0.5:9999 --passwd 'ChangeMe!' \
  --proxy http://user:pass@proxy.example:3128
```

- 只允许配合 `--connect`；`--listen`-only 或没有 `--connect` 时传参是用法错误
  （退出码 `2`）。
- 支持 `http://`、`https://`、`socks5://`、`socks5h://`，可带
  `user:pass@` userinfo。
- URL 只接受 scheme + 可选 userinfo + host + port：
  - 不允许 path、query、fragment；
  - bracket 内必须是合法 IPv6；bare IPv6 必须加 bracket；
  - host 不接受空白、控制字符和反斜杠；
  - 非法 URL/端口在打开监听或拨号前以退出码 `2` 拒绝。
- 错误与 `Debug` 输出中的 userinfo 会被脱敏。
- 代理隧道建立完成后，TCP/WS/WSS 都复用同一底层拨号路径；默认
  `--proxy` 不存在时行为不变。
- `https://` 代理的 TLS 只保护到代理本身；目标侧 Noise 仍然独立。

### 3.2 `--decoy-backend`

`--decoy-backend` 让 WS/WSS 监听端把非 WebSocket Upgrade 的普通 HTTP
请求反向代理到真实站点；未设置时继续使用默认静态诱饵页：

```bash
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080
```

- 仅对 `--listen` 且 `--transport ws|wss` 有意义；TCP 没有 HTTP 面。
- 后端 URL 只接受 `http://host[:port]`：
  - 不接受 HTTP 以外的 scheme、base path、query、fragment 或 userinfo；
  - IPv6 必须使用 bracket；
  - 非法 URL 在启动前以退出码 `2` 拒绝。
- 普通 HTTP 请求会转发 method、path、query 和请求体；请求/响应按后端选择的
  `Content-Length`、chunked 或 EOF framing 处理，并过滤 hop-by-hop headers。
- 请求体上限 **1 MiB**（超出返回 `413`），单个请求/响应 head 上限
  **16 KiB**；不支持的 `Expect` 返回 `417`，畸形请求返回 `400`。
- 后端 DNS/拒绝连接/畸形响应返回 `502`；后端 connect 或响应 head 超时返回
  `504`。
- 后端 connect 使用 `LinkConfig.connect_timeout` 默认 **10s**；响应 head
  **10s**；双向 body 读空闲 **30s**；向客户端写 **10s**。
- decoy 请求在独立任务中执行并占用 listener 的 accept-concurrency permit；
  已建立的 WS 连接和后续 WS 握手不会被单个慢后端阻塞，但 decoy 与 WS 共享
  accept 并发预算。
- 真实后端只支持明文 HTTP；当前没有 TLS-to-backend。
- 该 flag 只影响 listener 的非 Upgrade 请求，不改变 WebSocket 或 Noise 路径。

## 4. 保活、超时与重连

### 4.1 keepalive

- `--keepalive` 未传：保持当前默认 **30s**（`LinkConfig.keepalive =
  Some(30s)`）。
- `--keepalive 0s`：写入 `None`，禁用 TCP keepalive。
- 其它值：写入 `LinkConfig.keepalive`，单位沿用 `parse_duration` 的
  `s`/`ms`/`m`/`h`。
- listen-only 与 connect 模式都可用。
- TCP_NODELAY 始终开启；应用层 liveness ping 固定 **30s**，不受
  `--keepalive` 影响。

### 4.2 retry

- `--retry-min`、`--retry-max`、`--retry-count` 仅 connect 模式可用；
  listen-only 或没有 `--connect` 时传任一 flag 都是用法错误（退出码 `2`）。
- **未传任何 retry flag**：`LinkConfig.retry = None`；运行时使用角色旧默认：
  - initial **500ms**，factor **2.0**，jitter **0.0**，无限次数；
  - hub 主动拨号上限 **10s**；
  - edge 主动拨号上限 **5s**。
- **只要传了任一 retry flag**：构造 `RetryPolicy`，未指定项使用上述角色
  默认值。
  - `--retry-min` / `--retry-max` 必须 **> 0**，且 `max >= min`；
  - `--retry-count 0` 表示无限（`max_attempts = None`）；
  - `--retry-count N`（N>=1）写入 `Some(N)`。
- `Supervisor` 的算法、事件和 `XT::supervisor` 公共行为不变。

### 4.3 固定超时

- 拨号连接超时：默认 **10s**；WS/WSS 握手预算默认 **10s**。
- 链路断开后剪枝 edge 子树并触发拓扑重同步；应用层在途流不会透明迁移。

不要在前置反代/云代理上把空闲超时设置得短于应用层 **30s** ping；具体部署见
[deploy-wss.md](deploy-wss.md)。

## 5. WebSocket framing 与限制

- TCP：Noise 消息使用 `u16` 长度前缀分帧；nonce/AEAD 位于 Noise 消息内部。
- WS/WSS：每个 binary message 是一个 Noise message，不再叠加长度前缀；
  读写适配器保证一条消息不会被合并到另一条消息。
- 单个入站 WS 消息默认上限 **8 MiB**。
- listener 的 accept 并发默认 **1024**；WS 与 decoy 共用该预算。
- listener 读取 HTTP/WS 请求 head 的超时默认 **10s**，head 上限 **16 KiB**。
- 不支持 HTTP/2 WebSocket，也不做 WebSocket 压缩。

## 6. 最小示例

```bash
# TCP + 出站 HTTP CONNECT proxy
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --proxy http://user:pass@proxy.example:3128 \
  --keepalive 45s --retry-min 250ms --retry-max 8s --retry-count 5 \
  --wait 1 --edge 1 --socks 11080 --stay

# WS + 真实 decoy backend（前置反代终止 TLS 时常用）
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080

# WSS listener（XProxy 自己终止 TLS）
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/ca.pem --tls-server-name xproxy.example
```

前置 nginx/Caddy/Cloudflare、证书链、SNI、HTTP/1.1 Upgrade 和长连接超时见
[deploy-wss.md](deploy-wss.md)。
