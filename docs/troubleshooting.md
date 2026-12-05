# 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| `unknown node` | 先执行 `topology` 同步拓扑和编号，或使用 `--wait`。 |
| `not_connected` | 所选节点已掉线；重新执行 `topology` 与 `enter`，或等待重连。 |
| 握手失败 / `auth_failed` | hub 与 edge 的 `--passwd` 不一致。 |
| `timeout` | 增大 `--wait-timeout`，检查 edge 是否在线、网络是否可达。 |
| `transport_error` | 传输拨号或监听失败；检查 `--listen`/`--connect` 地址与防火墙。 |
| `protocol_error` | 两端协议版本不一致；升级同一链路上的所有二进制。 |
| `invalid_argument` | 参数或脚本语法错误；执行 `help` 查看 v3 语法。 |
| `unknown_command` | v3 已删除旧拼写；使用 `topology`、`enter`、`proxy socks` 等完整命令名。 |
| 隧道建立后进程退出 | 批量模式加 `--stay`，否则命令结束会关闭监听。 |
| JSON 输出混入日志 | 使用 `--json`；人类可读输出会转到 stderr。 |
| `invalid JSONL request` | 每行必须是一个完整 JSON 对象，不能有多余文本。 |
| `ctl port-reuse` 连接失败 | 检查 `--rhost`、`--rport` 与 TCP 连通性；失败退出码为 `6`。 |
| iptables 规则残留 | 用 `SIGINT`/`SIGTERM` 退出（退出码 `130`/`143`），或执行 `xproxy ctl port-reuse stop --rhost <host> --rport <port>`。 |
| `--socks` 报用法错误 | `--socks` 必须同时提供 `--node`。 |
| `--wait-timeout` 报用法错误 | 该参数必须与 `--wait` 一起使用，且不小于 `1s`。 |
| `forward remote` 监听未出现 | 确认 edge 已接受 `bind`，且 `lhost`/`lport` 使用数值 IP。 |

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 运行/IO 错误 |
| 2 | 用法/脚本错误 |
| 3 | 认证或握手失败 |
| 4 | 超时 |
| 5 | 协议版本不匹配 |
| 6 | 传输拨号/监听失败 |
| 7 | 节点或隧道不存在、离线 |
| 130 / 143 | SIGINT / SIGTERM |

相关文档：[控制面协议](agent.md) · [协议与加密](protocol.md) · [传输层](transport.md)
