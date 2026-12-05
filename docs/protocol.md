# 协议与加密

XProxy 使用 v3 线协议。所有控制连接与数据连接共用同一套帧格式和传输层。

## 帧格式

```text
FrameLen(4) | Nonce(12) | AEAD(plaintext)

plaintext:
Version(1) | MsgType(2) | SessionID(2) |
SrcHashID(32) | DstHashID(32) | PayloadLen(4) | Payload
```

- 所有整数大端。
- 整个内层消息被 AEAD 认证/加密，CmdType、源/目的节点和长度都不以明文出现。
- 每帧使用随机 nonce。
- 帧长、版本、截断和篡改都有明确错误。
- 不对 payload 做二次加解密。

## 握手

1. **TCP** 先交换 `PROTOCOL_FEATURE` 做端口复用探测；**WS** 由 HTTP Upgrade 充当判别，跳过该步骤。
2. 双方交换 X25519 `Hello`（版本 + 随机数 + 公钥）。
3. 以 ECDH + PSK + HKDF-SHA256 派生每连接密钥。
4. 以加密帧完成 `C0` / `C0R`。

`--passwd` 设置的密码只作为 PSK 参与密钥派生，不直接作为会话密钥。密码错误会在解密 `C0` 时失败，节点不会注册。

## 密钥与认证

- 每连接独立密钥，历史抓包无法仅凭密码解密。
- 缺失、空或仅空白的 `--passwd` 会在打开任何监听或拨号之前以退出码 `2` 拒绝；非空白密码按字节原样保留。
- 生产环境必须使用强密码。

## 数据通道

控制连接承载命令、拓扑同步和会话控制；SOCKS / 端口转发按 `SessionID` 建立独立数据通道，与控制连接走同一套 transport。

## 路由

数据包按 `DstHashID` 寻址。非本机包由 edge 沿路由表转发一跳；树形拓扑保证 hub 到每个节点的路径唯一。

## 拓扑同步

hub 交互命令 `topology` 触发二进制拓扑同步：

```text
EntryCount(u32) {
  Parent(32)
  ChildCount(u16)
  Child(32)*
}
```

admin 据此重建树形视图并分配节点编号。
