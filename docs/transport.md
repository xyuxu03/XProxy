# XProxy 传输层设计（TCP / WebSocket / WSS）

> 目标：吸收 chisel 的 HTTP 流量伪装能力，同时保留 XProxy 的多跳树形拓扑、v3 全帧加密和“简单脚本工具”的定位。
> 结论：不改协议、不改拓扑、不加常驻服务；只在 `netio` 下增加一层可插拔传输。

## 1. 目标与非目标

### 目标

- `-transport tcp`：保持现有裸 TCP 行为，完全向后兼容。
- `-transport ws`：把每条节点连接（控制连接 + 数据连接）包装成 WebSocket，流量看起来是标准 HTTP/1.1 `Upgrade: websocket`。
- `-transport ws -tls`：`wss://`，支持证书、CA、mTLS、SNI、SHA-256 指纹固定。
- `-http-backend <url>`：非 WebSocket 请求反向代理到诱饵站点；未配置时返回 `/health`、`/version` 或 404。
- `-proxy <url>`：客户端支持 HTTP CONNECT 和 SOCKS5 上游代理。
- `-ws-keepalive <duration>`：WebSocket ping/pong 保活，检测死连接。
- 多跳：每一跳独立建立 WS/WSS 连接，v3 帧和路由逻辑不变。
- 所有平台（linux amd64/386、macos、windows、arm/mips IoT）都能编译；WS 在 IoT 上同样可用（仅端口复用不可用）。

### 非目标

- 不做 HTTP/2  multiplexing、domain fronting、CDN 专用协议。
- 不把 XProxy 的协议改成 chisel/SSH 兼容。
- 不引入 daemon、Unix socket、HTTP 控制 API。
- 不做 UDP over WebSocket（UDP 是独立特性）。
- 不隐藏“这是 WebSocket”这一事实；能过“只允许 HTTP/HTTPS 出网”的代理，但过不了会检查 `Upgrade` 头或做深度包检测的设备。

## 2. 为什么是 WebSocket，而不是“普通 HTTP 请求”

chisel 的“HTTP 伪装”本质是：

1. 客户端发标准 HTTP/1.1 请求，带 `Upgrade: websocket` 和 `Sec-WebSocket-Protocol`；
2. 服务端返回 `101 Switching Protocols`；
3. 之后在同一个 TCP 连接上跑二进制帧；
4. 可选 TLS，变成 `wss://`；
5. 非 WebSocket 请求交给 `--backend` 反向代理，返回正常网站。

它并不是把每个 XProxy 帧塞进独立的 HTTP 请求。这样做的好处是：

- 能过大多数只放行 80/443 的出口代理；
- 有标准的 `Origin`、`Host`、`User-Agent`、`Cookie` 等头部可定制；
- 浏览器和普通 HTTP 客户端不会觉得异常。

XProxy 采用同样的模型，但保留自己的 v3 AEAD 帧，因此比 chisel 多一层应用层加密（chisel 的 SSH 层也加密，但 XProxy 的每连接密钥 + 全帧认证更简单直接）。

## 3. 架构

```text
┌──────────────────────────────────────────────────────────┐
│ admin / agent CLI                                         │
│  -transport tcp|ws   -tls   -ws-path   -http-backend ... │
└──────────────────────────┬───────────────────────────────┘
                           │ netio.RegisterTransportFlags()
                           │ netio.ApplyTransportFlags()
┌──────────────────────────▼───────────────────────────────┐
│ netio.TransportConfig (global, 只读)                      │
│  Mode / WSPath / Subprotocol / Headers / TLS / Proxy ...  │
└──────────────────────────┬───────────────────────────────┘
                           │
        ┌──────────────────┴──────────────────┐
        │                                     │
┌───────▼────────┐                   ┌────────▼─────────┐
│ netio.InitNode │                   │ netio.InitTCP    │
│ 控制连接        │                   │ 数据连接          │
└───────┬────────┘                   └────────┬─────────┘
        │                                     │
        └──────────────┬──────────────────────┘
                       │ Dial / Listen
        ┌──────────────▼──────────────────────┐
        │ netio transport                    │
        │  tcp: net.Dial / net.Listen        │
        │  ws : gorilla/websocket + wsConn   │
        │  wss: ws + crypto/tls              │
        └──────────────┬──────────────────────┘
                       │ net.Conn
        ┌──────────────▼──────────────────────┐
        │ node.ServerInitConnection /         │
        │ ClentInitConnection                 │
        │  v3 FrameLen | Nonce | AEAD         │
        └─────────────────────────────────────┘
```

关键点：**传输层只提供 `net.Conn` 和 `net.Listener`**，上层 `node`、`protocol`、`crypto` 一行不用改（除了 WS 模式下跳过端口复用探针）。

## 4. 传输 API

```go
package netio

type TransportConfig struct {
    Mode          string        // "tcp" | "ws" | "wss"
    WSPath        string        // 默认 "/ws"
    WSSubprotocol string        // 默认 "xproxy-v1"，空字符串表示不校验
    WSHeaders     http.Header   // 额外请求头
    WSHost        string        // 自定义 Host 头
    WSKeepAlive   time.Duration // 默认 25s，0 表示关闭
    WSReadLimit   int64         // 默认 1 MiB
    TLSCert       string
    TLSKey        string
    TLSCA         string
    TLSSNI        string
    TLSSkipVerify bool
    TLSFingerprint string       // "sha256:<hex>" / "<hex>" / base64
    HTTPBackend   string        // 诱饵反向代理
    Proxy         string        // http:// / https:// / socks5://
}

func RegisterTransportFlags(fs *flag.FlagSet) // 注册到 hub/edge 子命令的 FlagSet
func ApplyTransportFlags() error              // flag.Parse() 后调用，构建全局配置
func ConfigureTransport(cfg TransportConfig)  // 测试/嵌入用
func IsWebSocket() bool

func DialNode(ctx context.Context, address string) (net.Conn, error)
func ListenNode(ctx context.Context, address string) (net.Listener, error)
```

`InitNode` / `InitTCP` 内部改为调用 `DialNode` / `ListenNode`；TCP 模式走原来的 `net.DialTCP` / `reuseport.Listen`，行为不变。

## 5. 线格式

WS 模式下，HTTP 升级完成后：

- 每个 `net.Conn.Write` 对应一个 WebSocket **BinaryMessage**；
- v3 帧 `FrameLen(4) | Nonce(12) | AEAD(...)` 原样放在消息里；
- 读侧把多个消息拼成字节流，允许一个 v3 帧跨多个 WS 消息（`wsConn.Read` 负责缓冲）；
- 不使用 TextMessage，不压缩（避免 CRIME 和额外指纹）；
- `Sec-WebSocket-Protocol: xproxy-v1` 用于区分普通 WebSocket 流量；服务端可选校验。

握手顺序：

```text
TCP 模式: PROTOCOL_FEATURE -> Hello -> C0/C0R
WS  模式: HTTP Upgrade -> Hello -> C0/C0R
```

WS 模式跳过 `PROTOCOL_FEATURE`，因为该探针只用于端口复用，而端口复用与 WS 互斥。

## 6. 命令行

admin 和 agent 共用：

```text
-transport tcp|ws|wss       传输方式（默认 tcp）
-ws-path /ws                WebSocket 路径（客户端使用；服务端接受任意路径）
-ws-subprotocol xproxy-v1   Sec-WebSocket-Protocol（空字符串表示不校验）
-ws-host example.com        自定义 Host 头
-ws-header "Name: Value"    额外请求头，可重复
-ws-keepalive 25s           ping 间隔，0 关闭
-ws-read-limit 1048576      单个 WS 消息上限
-tls                        启用 TLS（ws -> wss）
-tls-cert server.crt        服务端证书
-tls-key server.key         服务端私钥
-tls-ca ca.crt              客户端验证 CA；服务端启用 mTLS
-tls-sni example.com        TLS SNI
-tls-skip-verify            客户端跳过证书校验（仅测试/自签）
-tls-fingerprint sha256:... 客户端固定服务端证书指纹（强于 skip-verify）
-http-backend http://...    非 WS 请求的诱饵反向代理
-proxy socks5://...         客户端上游代理（http/https/socks5）
-reconnect                  断线自动重连（默认开启）
-retry-min / -retry-max     重连退避下限/上限（默认 1s / 5m）
-retry-count               失败后的最大重试次数（-1 无限）
```

示例：

```bash
# 服务端（edge 监听）
./xproxy edge --listen 0.0.0.0:443 --passwd test123 \
  --transport ws --tls --tls-cert server.crt --tls-key server.key \
  --http-backend http://127.0.0.1:8080

# 客户端（hub 连接）
./xproxy hub --connect 10.0.0.5:443 --passwd test123 \
  --transport ws --tls --tls-ca ca.crt --ws-host example.com \
  --proxy socks5://127.0.0.1:1080
```

## 7. 安全设计

| 能力 | 实现 |
|---|---|
| 传输加密 | TLS 1.3（`wss`），证书/CA/SNI 可配 |
| 双向认证 | 服务端 `-tls-ca` + 客户端 `-tls-cert/key` |
| 证书固定 | `-tls-fingerprint`，SHA-256，常量时间比较 |
| 应用层加密 | 保留 v3 AEAD（X25519 + PSK + HKDF + ChaCha20-Poly1305） |
| 认证 | 继续使用 `-passwd` 派生 PSK；不引入明文口令 |
| 读放大防护 | `SetReadLimit` 默认 1 MiB |
| 慢速攻击 | `ReadHeaderTimeout` 10s；握手 10s deadline |
| Origin | 默认允许所有 Origin（渗透工具）；可后续加 `-ws-origin` |
| 诱饵 | `-http-backend` 反代；否则 `/health`、`/version`、404 |
| 代理 | HTTP CONNECT / SOCKS5，支持认证 |
| 保活 | ping/pong，默认 25s；超时关闭连接 |
| 日志 | WS 升级失败只记录 debug 级别，避免暴露指纹 |

### 与 chisel 的对比

| 能力 | chisel | XProxy 本设计 |
|---|---|---|
| WebSocket 传输 | ✅ | ✅ |
| TLS / wss | ✅ | ✅ |
| 证书固定 | SSH 指纹 | TLS SHA-256 指纹 |
| mTLS | ✅ | ✅ |
| 诱饵后端 | `--backend` | `-http-backend` |
| 上游代理 | ✅ HTTP/SOCKS5 | ✅ HTTP/SOCKS5 |
| 多路复用 | 单连接 SSH channel | 控制连接 + 每会话数据连接（WS） |
| 多跳树形 | ❌ | ✅ |
| 应用层 AEAD | SSH | ✅ v3 全帧 AEAD |
| 文件传输 | ❌ | ✅ |
| 端口复用 | ❌ | ✅（TCP 模式） |
| UDP | ✅ | ❌（独立特性） |
| 自动重连 | ✅ | ✅ `ConnectSupervisor`（指数退避 + 抖动） |
| 依赖 | SSH + WS | WS + TLS，无 SSH |

## 8. 生命周期与错误处理

- **Dial**：`HandshakeTimeout` 45s（可配），失败返回错误并关闭底层连接。
- **Listen**：`http.Server` 在后台 `Serve`；`Accept` 从 channel 取已升级连接。
- **关闭**：`wsListener.Close` 关闭 HTTP server、listener 和所有活跃 WS 连接；`wsConn.Close` 幂等。
- **背压**：accept channel 容量 128；满时关闭新连接，避免内存无限增长。
- **保活**：每个 `wsConn` 一个 ping goroutine；写失败或读超时关闭连接。
- **重连**：connect 模式的链路由 `ConnectSupervisor` 维护；短连接失败按指数退避重试，稳定超过 5s 后重置退避。
- **并发**：`wsConn` 只允许一个 reader；写用 mutex 保护；`Close` 可并发。
- **错误**：升级失败、子协议不匹配、路径不匹配都走诱饵，不返回 101。

## 9. 测试计划

### 单元测试（`netio`）

- TCP echo：Dial/Listen 往返。
- WS echo：Dial/Listen 往返，大消息（> 1 个 v3 帧）。
- 部分读：`Read` 缓冲区小于消息长度时正确拼接。
- 并发 Accept：多个客户端同时连接。
- 子协议：匹配升级；不匹配走诱饵。
- 诱饵：`/health`、`/version`、404、`-http-backend` 反代。
- TLS：自签证书 + `-tls-skip-verify`；CA 校验；指纹正确/错误；mTLS。
- 保活：短间隔下空闲连接保持；停止 pong 后读超时。
- 代理：HTTP CONNECT 和 SOCKS5 的 dial 路径（可用本地测试代理）。
- 关闭：`Close` 唤醒阻塞 `Accept`/`Read`，无 goroutine 泄漏。

### 集成测试（`node`）

- 现有 TCP 握手测试保持通过。
- 新增 WS 握手：`netio.ListenNode` + `netio.DialNode` + `ServerInitConnection`/`ClentInitConnection` + 交换加密帧。
- 新增 WSS 握手：自签证书 + 指纹固定。
- `go test -race ./...` 必须干净。

### 手工联调

- hub `--transport ws` + edge `--transport ws`：`topology`、`enter`、`proxy socks`、`file push`/`file pull`。
- 两级拓扑：WS 多跳。
- `curl http://server:port/` 返回诱饵页面；`curl -H 'Upgrade: websocket' ...` 不匹配子协议时也返回诱饵。
- `-proxy socks5://...` 通过本地 SOCKS5 代理连接。
- 错误指纹拒绝连接。

## 10. 实施顺序

1. **P0 传输核心**：`TransportConfig`、TCP/WS dial/listen、`wsConn`、`wsListener`、flag 注册、`InitNode`/`InitTCP` 接入。
2. **P1 安全**：TLS/wss、CA、mTLS、SNI、指纹固定、读限制、握手超时。
3. **P2 伪装与代理**：诱饵后端、`/health`、`/version`、自定义头、Host、HTTP CONNECT/SOCKS5 代理、keepalive。
4. **P3 集成**：跳过 WS 模式下的 `PROTOCOL_FEATURE`、admin/agent 接线、多跳联调。
5. **P4 文档与回归**：README/AGENTS、全平台构建、race 测试。

## 11. 风险与对策

| 风险 | 对策 |
|---|---|
| `http.Server` 协商 HTTP/2 导致 Upgrade 失败 | 强制 `NextProtos: ["http/1.1"]`，清空 `TLSNextProto` |
| 多 goroutine 并发写 WS 帧 | `wsConn.writeMu`；ping 用 `WriteControl`（gorilla 允许并发） |
| 读 deadline 被上层清空导致保活失效 | `wsConn` 内部维护 `readDeadline`，`Read` 取 `min(userDeadline, keepaliveDeadline)` |
| 数据连接很多，WS 升级开销 | 每会话一条长连接；后续可做多路复用 |
| 端口复用与 WS 冲突 | 明确报错；文档说明二者互斥 |
| 自签证书易被 MITM | 推荐 `-tls-fingerprint` 或 `-tls-ca`，不推荐裸 `-tls-skip-verify` |
| 关闭时 goroutine 泄漏 | `wsListener` 跟踪活跃连接；测试用 `goleak` 思路检查 |
| 旧客户端/服务端混用 | `-transport` 必须一致；版本不匹配时握手失败并记录 |

## 12. 验收标准

- `go build ./...`、`go vet ./...`、`go test -race ./...` 全绿。
- `bash build.sh` 全平台通过。
- TCP 模式行为与现在完全一致（回归测试）。
- WS/WSS 模式完成 hub+edge 接入、`topology`、`proxy socks`、文件传输、两级拓扑。
- 诱饵、子协议、指纹、代理、keepalive 均有测试覆盖。
- 文档包含完整 flag 说明和 chisel 对比。
