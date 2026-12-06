# WSS 部署：nginx / Caddy / Cloudflare

本文只讨论把 XProxy 的 WebSocket 连接放到 HTTPS 反向代理/云代理后面。传输与
flag 的完整说明见 [transport.md](transport.md)。

## 1. 先分清两条链路

```text
客户端 ==TLS==> nginx/Caddy/Cloudflare ==WS 或 TLS==> XProxy listener
```

- **前置反代终止 TLS**：客户端到反代是 WSS；反代到 XProxy listener 通常转发
  明文 WebSocket。该 listener 使用 `--transport ws`。
- **前置反代透传 TLS**：反代只做 TCP/TLS 转发，XProxy listener 自己终止 TLS。
  该 listener 使用 `--transport wss --tls-cert ... --tls-key ...`。
- XProxy 的 `--proxy` 是 XProxy **自己出站拨号**时使用的 HTTP CONNECT/SOCKS5
  代理，不是这里的入站反向代理；两者不要混用。
- TLS 只保护到终止点。若 Cloudflare 或 nginx 终止 TLS，客户端到 XProxy 不是
  端到端 TLS；XProxy 每跳的 Noise 加密仍然存在，CF/反代看到的只是 Noise 密文。
- `--decoy-backend` 只接管同一个 WS/WSS listener 上的**非 Upgrade** HTTP
  请求；WebSocket Upgrade 仍走 XProxy。

## 2. nginx：终止 TLS，转发明文 WebSocket

适合 xproxy listener 使用 `--transport ws`，由 nginx 负责公网证书：

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name xproxy.example;

    ssl_certificate     /etc/letsencrypt/live/xproxy.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/xproxy.example/privkey.pem;

    location /xproxy {
        proxy_pass http://127.0.0.1:9999;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # 必须明显大于 XProxy 的 30s 应用层 ping。
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_connect_timeout 10s;
        proxy_buffering off;
        proxy_request_buffering off;
    }
}
```

对应 listener：

```bash
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080
```

客户端仍然连接公网 WSS：

```bash
xproxy hub --connect wss://xproxy.example/xproxy --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/to/public-ca.pem
```

注意事项：

- `proxy_http_version 1.1`、`Upgrade` 和 `Connection` 三项不能省；否则只会得到
  普通 HTTP 请求，无法完成 WebSocket Upgrade。
- 该 `server` 不要依赖 HTTP/2 来承载 WebSocket；用 HTTP/1.1 Upgrade 最直接。
  如果同一 nginx 还要提供 HTTP/2 网站，优先为 XProxy 使用独立 `server` 或独立
  端口。
- nginx 到 listener 的 `proxy_read_timeout`/`proxy_send_timeout` 必须大于
  XProxy 的 30s 应用层 ping；上面的 300s 只是示例起点，按实际链路调整。
- `--decoy-backend` 的后端是明文 HTTP；不要把它写成 `https://`，当前实现没有
  TLS-to-backend。
- 证书链文件必须是 leaf + 中间证书的 fullchain；只放 leaf 会让部分客户端验证
  失败。

## 3. nginx：TLS 透传到 XProxy WSS listener

如果希望 XProxy 自己持有证书并终止 TLS，让 nginx 只做 L4 转发：

```nginx
stream {
    upstream xproxy_wss {
        server 127.0.0.1:9999;
    }

    server {
        listen 443;
        proxy_pass xproxy_wss;
        proxy_connect_timeout 10s;
        proxy_timeout 3600s;
    }
}
```

对应 listener：

```bash
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem
```

- 这个模式没有在 nginx 终止 TLS，客户端的 SNI/证书校验直接面对 XProxy；
  `--tls-server-name` 只在 XProxy **拨号端**需要覆盖 SNI 时使用。
- `stream` 的 443 不能和同一地址上的 `http` server 同时直接 bind；需要独立
  IP/端口，或用 `ssl_preread` 做 SNI 分流。
- `proxy_timeout` 要大于 30s 应用层 ping。

## 4. Caddy

Caddy 的 `reverse_proxy` 原生处理 WebSocket Upgrade，适合“Caddy 终止 TLS、
XProxy listener 使用 `--transport ws`”的模式：

```caddyfile
xproxy.example {
    handle /xproxy* {
        reverse_proxy 127.0.0.1:9999 {
            header_up Host {host}
            header_up X-Forwarded-For {remote_host}
            flush_interval -1
        }
    }
}
```

- Caddy 自动申请/续期公网证书；私有 CA 场景可使用 Caddy 的 `tls` 配置。
- `flush_interval -1` 关闭响应缓冲，适合长连接；不要把它设置成会周期性截断
  WebSocket 的值。
- 如果 XProxy 使用 `--transport wss` 自己终止 TLS，标准 Caddy 的
  `reverse_proxy` 会再次终止 TLS，不再是 TLS 透传；这种模式请用 L4/TCP
  转发（或直接把 XProxy WSS 端口暴露给可信前置层）。
- 同样保持 Upgrade/Connection 语义，并确认上游使用 HTTP/1.1。

## 5. Cloudflare

Cloudflare 代理（DNS 记录使用橙色云）可以承载 WebSocket，但要注意：

```text
客户端 --WSS--> Cloudflare --TLS/WS--> 源站
```

- **TLS 模式**：源站使用有效证书时选 Full (strict)；源站证书不受公网信任时
  只能用 Full（不建议长期使用）；Flexible 会让 Cloudflare 到源站走明文，
  不推荐。
- 若 Cloudflare 直接连 XProxy WSS listener，源站需配置公网可信证书；XProxy
  看到的是 Cloudflare 发起的 TLS，**不是**客户端到 XProxy 的端到端 TLS。
- 更常见的组合是：Cloudflare -> 源站 nginx/Caddy（终止 TLS）-> XProxy
  `--transport ws` listener。此时 `--decoy-backend` 仍可用，Noise 仍然存在。
- 客户端连接 URL 要带上前置层路由的 path，例如：

  ```bash
  xproxy hub --connect wss://xproxy.example/xproxy --passwd 'ChangeMe!' \
    --transport wss --tls-ca /path/to/public-ca.pem
  ```

- Cloudflare 的 WebSocket/HTTP 空闲超时随套餐、代理设置和源站配置变化，
  本文不写死具体秒数。实际部署时把 Cloudflare/源站反代的 idle/read timeout
  设置为**明显大于 30s**，并在目标套餐上验证；XProxy 当前应用层 ping 间隔是
  30s。
- 不要让 Cloudflare 缓存 WebSocket 路径；Upgrade 请求必须透传到源站。
- Cloudflare 终止 TLS 不会隐藏“这是 WebSocket”这一事实；Noise 保护的是
  XProxy 载荷，不是协议外形。

## 6. 证书、SNI 与校验清单

- 监听端：`--tls-cert` 使用 fullchain，`--tls-key` 使用对应私钥；两者必须
  成对提供，且只用于 `--transport wss`。
- 拨号端：优先使用系统根；私有 CA 用 `--tls-ca`；需要固定叶证书时用
  `--tls-fingerprint`；连接 IP 或前置层证书名与目标 host 不一致时用
  `--tls-server-name`。
- `--tls-skip-verify` 只适合自签实验环境，不应作为生产默认。
- 前置反代必须保留 `Upgrade`/`Connection`，使用 HTTP/1.1 到上游，并关闭会
  截断长连接的响应/请求缓冲。
- 所有长连接超时必须大于 30s 应用层 ping；不要依赖 Cloudflare 的固定空闲
  秒数作为设计保证。
- 如果只让前置层处理普通网站，XProxy listener 只应接收约定的 path；不要让
  全站流量都落到 `--decoy-backend`，除非那正是期望行为。
