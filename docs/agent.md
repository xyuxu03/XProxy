# XProxy for AI agents

XProxy is one static binary with four subcommands: `hub`, `edge`, `ctl`, and
`version`. A **hub** is the control root. **Edges** connect to a parent and form
a tree, so one hub process can drive every edge. This page is the scriptable
contract: flags, JSONL events, exit codes, and copy-paste examples. Everything
is bash- or Python-only; no client library is required.

> Use XProxy only on systems where you have explicit authorization.

## 1. Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (including `help`, `exit`, and a clean signal shutdown). |
| `1` | Runtime or local I/O failure. |
| `2` | Usage, flag, or script error. |
| `3` | Authentication or Noise handshake failure (password mismatch). |
| `4` | Timeout. |
| `5` | Protocol version mismatch or malformed control frame. |
| `6` | Transport dial or listen failure. |
| `7` | Edge or tunnel not found, or edge offline. |
| `130` | Interrupted by `SIGINT`. |
| `143` | Terminated by `SIGTERM`. |

`xproxy hub` returns these codes for batch and JSONL sessions. A failed batch
command stops the batch and exits with that command's code. An invalid flag
exits `2` before any network work. `xproxy ctl port-reuse` uses the same table:
`6` when the TCP trigger cannot be delivered, `4` on connect timeout.

## 2. JSONL protocol

Pass `--json` to `xproxy hub` to get one JSON object per line on **stdout**.
Human-readable logs, banners and prompts go to **stderr**. Never mix the streams
when parsing.

Every message carries `v` (protocol version, currently `1`). The three `type`
values are `request`, `result`, and `event`.

### 2.1 Startup: `hello` and `ready`

Before reading any request the hub emits `hello`. Once every requested listener
is bound it emits `ready`. Both are events:

```json
{"v":1,"type":"event","event":"hello","data":{"version":"3.2.0","protocol":1,"commands":["topo","topology","wait","enter","leave","show","label","bind","dial","ssh","exec","file push","file pull","proxy socks","forward local","forward remote","tunnel list","tunnel close","help","exit"]}}
{"v":1,"type":"event","event":"ready","data":{"listen":"127.0.0.1:1080"}}
```

### 2.2 Request

```json
{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080","edge":1}}
```

| Field | Type | Notes |
|---|---|---|
| `v` | number | Protocol version, `1`. |
| `id` | string | Correlation id, echoed in the result. |
| `type` | string | `"request"`. |
| `cmd` | string | Canonical command name. Nested commands keep both words: `proxy socks`, `forward local`, `file push`. |
| `args` | object \| array \| string | Structured arguments. An object is the documented form; an array is treated as positional arguments. |
| `line` | string | Optional escape hatch: a raw command line using the TTY grammar. When present it overrides `cmd`/`args`. |

### 2.3 Result

```json
{"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1","listen":"127.0.0.1:1080"}}
{"v":1,"id":"a2","type":"result","cmd":"enter","ok":false,"error":{"code":"unknown_edge","message":"unknown edge \"9\".","retryable":false,"hint":"run `topo` after the edge connects, or use --wait."}}
```

`ok` reflects the real operation result. `data` is present only on success and
`error` only on failure. `error.retryable` tells an agent whether the same
request may succeed later.

Batch (`-c`/`--script`) results have no request id and use `"id":"?"`; correlate
them by `cmd` and order. A successful listener command (`proxy socks`,
`forward local`, `forward remote`, `bind`) is followed by an
`{"v":1,"type":"event","event":"ready","data":{"listen":"<addr>"}}` event.

### 2.4 Events

Events have no `id`; they are asynchronous state changes and may interleave with
results. Current event names and payloads are:

```json
{"v":1,"type":"event","event":"edge.online","data":{"edge":1,"id":"<peer-id>","label":"edge@example"}}
{"v":1,"type":"event","event":"edge.offline","data":{"edge":1,"id":"<peer-id>"}}
{"v":1,"type":"event","event":"topology","data":{"epoch":5}}
{"v":1,"type":"event","event":"tunnel.ready","data":{"tunnel_id":"t1","kind":"socks","detail":"socks5 127.0.0.1:1080"}}
{"v":1,"type":"event","event":"tunnel.closed","data":{"tunnel_id":"t1","reason":"closed by operator"}}
```

`hello` and `ready` are startup/listener events; the remaining events describe
runtime topology and tunnel changes.

### 2.5 Error codes

| `error.code` | Exit | Retryable | Meaning |
|---|---|---|---|
| `invalid_argument` | 2 | no | Bad flag, bad argument or malformed script line. |
| `unknown_command` | 2 | no | Command is not in the v3 grammar. |
| `not_selected` | 2 | no | Edge-scoped command ran without `enter`. |
| `script_error` | 2 | no | `--script` file could not be read or parsed. |
| `unknown_edge` | 7 | no | Edge number or peer id is not in the topology. |
| `not_connected` | 7 | yes | Selected edge is offline. |
| `unknown_tunnel` | 7 | no | Tunnel id is not registered. |
| `timeout` | 4 | yes | Operation exceeded its deadline. |
| `auth_failed` | 3 | no | Password mismatch during the Noise handshake. |
| `protocol_error` | 5 | no | Wire version or frame error. |
| `transport_error` | 6 | yes | Transport dial or listen failure. |
| `io_error` | 1 | no | Local I/O failure. |
| `runtime_error` | 1 | no | Unclassified runtime failure. |

## 3. Command reference

| `cmd` | `args` | `data` |
|---|---|---|
| `topo` (alias `topology`) | `{}` | `{"epoch":5,"root":"<id>","entries":[{"number":0,"id":"<hub-id>","parent":null,"label":"hub","description":"","direct":true,"role":"hub"},{"number":1,"id":"<id>","parent":0,"label":"edge@...","description":"...","direct":true,"role":"edge"}]}` |
| `wait` | `{"count":1,"timeout_seconds":30}` | `{"count":1,"edges":[1]}` |
| `enter` | `{"edge":1}`, `{"edge":"<label>"}`, or `{"id":"<peer-id>"}` | `{"number":1,"id":"<id>","label":"...","online":true}` |
| `leave` | `{}` | `{"context":"hub"}` |
| `show` | `{}` | `{"number":1,"id":"<id>","label":"...","online":true,"description":"..."}` or `{"context":"hub"}` |
| `label` | `{"label":"prod"}` / `{"description":"prod"}` / `{"clear":true}` / `{}` | `{"description":"..."}` |
| `bind` | `{"port":1080}` | `{"tunnel_id":"t1","port":1080,"listen":"0.0.0.0:1080","detail":"..."}` |
| `dial` | `{"ip":"10.0.0.5","port":80}` | `{"number":1,"id":"<id>","label":"..."}` |
| `ssh` | `{"user":"root","host":"10.0.0.5","ssh_port":22,"dport":80,"key":"/path/client_key"}` | `{"number":1,"id":"<id>","label":"..."}` |
| `exec` | `{"command":"uname -a"}` or a string/array of arguments | `{"output":"...","exit_code":0,"signal":null,"status":"exit","human":"..."}` |
| `file push` | `{"local":"/tmp/a","remote":"/tmp/b"}` | `{"bytes":N}` |
| `file pull` | `{"remote":"/tmp/a","local":"/tmp/b"}` | `{"bytes":N}` |
| `proxy socks` | `{"listen":"127.0.0.1:1080","edge":1}` | `{"tunnel_id":"t1","listen":"127.0.0.1:1080","detail":"..."}` |
| `forward local` | `{"rhost":"10.0.0.5","rport":80,"lport":18080}` | `{"tunnel_id":"t1","listen":"0.0.0.0:18080","detail":"..."}` |
| `forward remote` | `{"lhost":"10.0.0.5","lport":80,"rport":18081}` | `{"tunnel_id":"t1","listen":"0.0.0.0:18081","rport":18081,"remote_bind":18081,"detail":"..."}` |
| `tunnel list` | `{}` | `{"tunnels":[{"id":"t1","kind":"socks","edge":1,"detail":"socks5 127.0.0.1:1080","recovering":false}]}` |
| `tunnel close` | `{"id":"t1"}` | `{"closed":"t1"}` |
| `help` | `{}` | `{"usage":"..."}` |
| `exit` | `{}` | `{"exit":true}` |

`topo` is the canonical command; `topology` remains an accepted alias. The
runtime event is still `topology`.

`exec` is command-oriented: provide `exec <command...>` (or an equivalent
JSON string/array/object). Text and JSON string/object forms preserve the shell
snippet exactly; a JSON array is an argv list and is shell-quoted for `/bin/sh`.
Execution uses `/bin/sh -c` on Unix and `cmd.exe /S /C` on Windows; JSON argv
keeps the POSIX quoting contract, while Windows shell snippets use cmd syntax.
Every exec/SSH child belongs to a process group (Unix) or Job Object (Windows),
so explicit cleanup and transport teardown kill the whole process tree. There is
no interactive remote shell mode; the TTY frontend is only a local control
shell. Result data reports collected output plus the real termination status:

- `exit_code`: numeric exit code, or `null` when not an exit.
- `signal`: signal number, or `null` when not signal-terminated.
- `status`: `"exit"`, `"signal"`, or `"unknown"`.
- `human`: pre-rendered output plus a status line for non-clean termination.

A nonzero exit code is a completed operation with `ok:true`; it is not reported
as a generic failure or fake success.

`file push` returns `{"bytes":N}` only after the remote sink returns its
byte-counted completion receipt. `file pull` returns `{"bytes":N}`. The
control result does not include a SHA-256 field; the E2E suite independently
checks source and destination checksums.

`proxy socks`, `forward local`, `forward remote`, `bind` and `ssh` keep
listeners open. In batch mode they require `--stay`; otherwise the command fails
with `invalid_argument` (exit `2`) because the process would exit and close the
listener immediately.

## 4. Shorthand flags

These flags expand to a batch script. They are evaluated before `-c`/`--script`
statements, in this order:

```text
wait N T
topo
enter EDGE
proxy socks PORT
forward local RHOST RPORT LPORT    # one per --forward-local
forward remote LHOST LPORT RPORT   # one per --forward-remote
```

| Flag | Expands to | Notes |
|---|---|---|
| `--wait N` | `wait N <seconds>` | Automation readiness barrier: wait until at least `N` edges are online in the hub registry, including deeper hops. Interactive use can omit it. |
| `--wait-timeout 30s` | timeout argument for `--wait` | Duration; minimum `1s`. Default `30s`. Requires `--wait`. |
| `--edge <id\|number\|label>` | `topo; enter <edge>` | Accepts a numeric edge number, stable peer id, or stable label. |
| `--socks <port>` | `proxy socks <port>` | Requires `--edge`. Port `1..65535`. |
| `--forward-local rhost:rport:lport` | `forward local rhost rport lport` | Repeatable; the hub listens, the edge selected by `--edge` is the egress. |
| `--forward-remote lhost:lport:rport` | `forward remote lhost lport rport` | Repeatable; the edge selected by `--edge` listens, the hub is the egress. |
| `--stay` | — | Keep listeners open after the batch finishes. |
| `--json` | — | Emit JSONL on stdout. |
| `--no-banner` | — | Suppress the interactive banner. |

A shorthand-only invocation is batch mode. Without `--stay` it exits after the
listeners are created, which closes them; always pass `--stay` for a tunnel.

## 5. Copy-paste examples

### 5.1 Single hop: SOCKS5

```bash
# Terminal 1: the edge listens for the hub.
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# Terminal 2: the hub connects, waits for the edge, and starts SOCKS5.
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay --json
```

Equivalent scripted form:

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  -c 'wait 1 30; topo; enter 1; proxy socks 11080' --stay --json
```

Drive it:

```bash
curl --socks5-hostname 127.0.0.1:11080 http://10.0.0.5/
```

### 5.2 Two hops: `hub -> edge1 -> edge2`

```bash
# Terminal 1: edge1 accepts the hub and edge2.
xproxy edge --listen 0.0.0.0:9999 --passwd 'ChangeMe!'

# Terminal 2: edge2 connects to edge1.
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!'

# Terminal 3: the hub connects to edge1, waits for both edges, selects edge2.
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 --socks 11080 --stay --json
```

`--wait 2` waits until both edge1 and the deeper edge2 are online. `enter 2`
selects the second edge; labels such as `edge@127.0.0.1:9999` are also accepted
by `enter`/`--edge`.

### 5.3 `forward local` and `forward remote`

```bash
# Hub listens on 18080 and reaches 10.0.0.9:80 through edge 2.
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 -c 'forward local 10.0.0.9 80 18080' --stay --json

# Edge 2 listens on 18081 and tunnels back to 10.0.0.9:80 via the hub.
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 -c 'forward remote 10.0.0.9 80 18081' --stay --json

curl http://127.0.0.1:18080/
curl http://127.0.0.1:18081/
```

`forward local` requires an IP in `rhost`; `forward remote` requires an IP in
`lhost`. Use numeric IPs, not DNS names.

### 5.4 File transfer

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 -c 'file push ./payload.bin /tmp/payload.bin; file pull /etc/hostname ./hostname' --json
```

### 5.5 JSONL request/response

```bash
printf '%s\n' \
  '{"v":1,"id":"1","type":"request","cmd":"topo"}' \
  '{"v":1,"id":"2","type":"request","cmd":"enter","args":{"edge":1}}' \
  '{"v":1,"id":"3","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:11080"}}' \
  '{"v":1,"id":"4","type":"request","cmd":"exit"}' \
| xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' --json --stay
```

### 5.6 Port-reuse trigger

```bash
xproxy ctl port-reuse start --rhost 10.0.0.5 --rport 80 --json
# {"v":1,"id":"ctl","type":"result","cmd":"port-reuse start","ok":true,"data":{"action":"start","rhost":"10.0.0.5","rport":80,"lport":0,"address":"10.0.0.5:80"}}

xproxy ctl port-reuse stop --rhost 10.0.0.5 --rport 80 --json
```

`--rhost` and `--rport` are required. `--lport` is accepted for iptables scripts
and echoed in `data`, but is not sent; the trigger only toggles existing rules.
The magic strings are `rkon` (start) and `rkoff` (stop).

### 5.7 WSS transport

`--transport` accepts `tcp` (default), `ws`, and `wss`. WSS uses
rustls/ring and exposes these flags on both `hub` and `edge`:

| Flag | Notes |
|---|---|
| `--transport wss` | WebSocket over TLS. |
| `--proxy URL` | Outbound dialing only: HTTP CONNECT (`http://`, `https://`) or SOCKS5 (`socks5://`, `socks5h://`), optional userinfo. |
| `--decoy-backend URL` | WS/WSS listener only: reverse-proxy non-Upgrade requests to a plain `http://host[:port]` backend. |
| `--keepalive DURATION` | TCP keepalive interval; omitted 30s, `0s` disables. |
| `--retry-min DURATION` | Reconnect backoff floor; connect-only; default 500ms. |
| `--retry-max DURATION` | Reconnect backoff ceiling; connect-only; default hub 10s / edge 5s. |
| `--retry-count N` | Reconnect attempt cap; connect-only; 0 = unlimited, N>=1 = Some(N). |
| `--tls-cert PEM` / `--tls-key PEM` | WSS listener certificate chain and private key; both required together. |
| `--tls-ca PEM` | Extra CA bundle(s) for WSS dials; repeatable. |
| `--tls-fingerprint SHA-256` | Pin the WSS server leaf certificate by 64-hex SHA-256 fingerprint. |
| `--tls-server-name NAME` | Override SNI/certificate name for WSS dials. |
| `--tls-skip-verify` | Skip certificate verification for self-signed lab use; mutually exclusive with `--tls-fingerprint`. |

TLS flags require `--transport wss`. Listener flags are cert/key; dial flags are
CA, fingerprint, SNI, or skip-verify. Client-certificate mTLS is not exposed on
the CLI.

`--proxy` is connect-only and rejected with exit `2` for listener-only or
connect-less invocations. Its URL accepts no path/query/fragment; bare IPv6 must
be bracketed; malformed scheme/host/port exits `2` before network work, and
credentials are redacted from logs/errors/`Debug`. It is not the front reverse
proxy from the deployment guide.

`--decoy-backend` requires `--listen` with `--transport ws|wss`; it accepts only
an `http://host[:port]` authority (no path, query, fragment, userinfo, or
`https` backend). Without it the static decoy page is unchanged. Ordinary
requests forward method/path/query/body; request bodies are capped at 1 MiB and
heads at 16 KiB, hop-by-hop headers are filtered, and backend failures map to
502/504 (oversized/unsupported requests to 413/417). Slow backend exchanges use
the listener accept-concurrency budget without blocking established WebSockets.

`--keepalive` omitted keeps the TCP keepalive at 30s; `0s` stores `None`
(disabled), and any other duration overrides `LinkConfig.keepalive`. The wire
application ping remains fixed at 30s.

`--retry-min`/`--retry-max`/`--retry-count` are connect-only: any of them with a
listener-only/connect-less invocation exits `2`. With no retry flag,
`LinkConfig.retry = None` and the runtime keeps the legacy role policy: hub 10s
/ edge 5s ceiling, 500ms initial, factor 2, no jitter, unlimited. Any retry flag
constructs a `RetryPolicy`: unspecified values use those role defaults; min/max
must be >0 and max>=min; `--retry-count 0` means unlimited and N>=1 stores
`Some(N)`. The supervisor algorithm is unchanged.

```bash
# WSS listener
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-cert /path/fullchain.pem --tls-key /path/privkey.pem

# WSS dialer (choose CA, fingerprint, or skip-verify)
xproxy edge --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport wss --tls-ca /path/ca.crt --tls-server-name xproxy.example

# Hub dialing out through an HTTP CONNECT proxy
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --proxy http://user:pass@proxy.example:3128

# Tune keepalive and reconnect policy (connect-only)
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --keepalive 45s --retry-min 250ms --retry-max 8s --retry-count 5

# WS listener with a real HTTP decoy backend
xproxy edge --listen 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --transport ws --decoy-backend http://127.0.0.1:8080
```

nginx/Caddy/Cloudflare deployment details: [deploy-wss.md](deploy-wss.md).

## 6. Python client

```python
#!/usr/bin/env python3
"""Drive xproxy hub over JSONL. Requires only the standard library."""
import json
import subprocess
import sys


def run_session(commands, *, listen="127.0.0.1:9999", passwd="ChangeMe!"):
    proc = subprocess.Popen(
        ["xproxy", "hub", "--connect", listen, "--passwd", passwd, "--json", "--stay"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin and proc.stdout
    try:
        for index, (cmd, args) in enumerate(commands, start=1):
            request = {"v": 1, "id": str(index), "type": "request", "cmd": cmd, "args": args}
            proc.stdin.write(json.dumps(request) + "\n")
            proc.stdin.flush()

            while True:
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("hub closed the stream")
                message = json.loads(line)
                if message.get("type") == "event":
                    print("event:", message["event"], message.get("data"), file=sys.stderr)
                    continue
                if message.get("id") == str(index):
                    if not message.get("ok"):
                        raise RuntimeError(message["error"])
                    yield message["data"]
                    break
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    for data in run_session([
        ("topo", {}),
        ("enter", {"edge": 1}),
        ("proxy socks", {"listen": "127.0.0.1:11080"}),
    ]):
        print(json.dumps(data))
```

### 6.1 Minimal SOCKS helper

```python
import contextlib
import subprocess
import time


@contextlib.contextmanager
def socks(port=11080, listen="127.0.0.1:9999", passwd="ChangeMe!"):
    proc = subprocess.Popen(
        ["xproxy", "hub", "--connect", listen, "--passwd", passwd,
         "--wait", "1", "--edge", "1", "--socks", str(port),
         "--stay", "--json"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.0)  # replace with a `ready` event read for strict scripts
        yield f"127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(timeout=5)
```

## 7. Scripting patterns

### 7.1 Fail the shell on any command error

`xproxy hub` exits with the failing command's code, so `set -e` is enough:

```bash
set -euo pipefail
xproxy hub --listen 127.0.0.1:19999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay --json
```

### 7.2 Collect only failures with jq

```bash
xproxy hub --listen 0.0.0.0:9999 --passwd 'ChangeMe!' \
  --wait 1 --edge 1 --socks 11080 --stay --json \
  | jq -c 'select(.ok == false)'
```

### 7.3 Read a script from a file

```bash
cat > ops.txt <<'EOF'
# comments and blank lines are ignored
wait 2 30
topo
enter 2
proxy socks 11080
forward local 10.0.0.9 80 18080
forward remote 10.0.0.9 80 18081
EOF

xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' --script ops.txt --stay --json
```

### 7.4 Wait for a remote edge

`--wait` is an automation readiness barrier, not a proxy feature. Interactive
users can skip it and run `topo`/`enter` after the edge appears. Scripts use it
to avoid the startup race. `--wait N` counts online edges in the hub registry,
including edges behind an edge. For a two-hop tree, wait for both edges then
select the deep edge:

```bash
xproxy hub --connect 127.0.0.1:9999 --passwd 'ChangeMe!' \
  --wait 2 --edge 2 --socks 11080 --stay --json
```

For explicit control, `wait 2 60; topo; enter 2` has the same effect.

### 7.5 Reconnect behavior

A dropped link prunes its edge subtree and destroys related sessions, then
triggers a topology resync. Restarting an edge with the same stable label
recovers label-pinned SOCKS/forward-local selection and re-arms forward-remote
listeners; it does not migrate in-flight application streams.

### 7.6 Clean shutdown

Send `SIGINT` or `SIGTERM` (exit `130`/`143`) so iptables rules and listeners
are cleaned up. `kill -9` can leave rules behind.

## 8. Docker verification

Docker and Docker Compose are enough. The script builds the binary, starts
`hub`, `edge1`, `edge2`, and a target HTTP service, then asserts SOCKS5,
`forward local`, `forward remote`, `file push` and `file pull` through two hops:

```bash
bash tests/docker/run.sh
# Keep the compose project running for debugging:
KEEP=1 bash tests/docker/run.sh

# Verify the runtime image ships a static ELF binary.
bash tests/docker/check-static.sh
```

The script prints one `PASS` or `FAIL` line per assertion and exits non-zero if
any assertion fails. It tears the compose project down on exit unless `KEEP=1`.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `unknown edge` | Run `topo` after the edge connects, or use `--wait`. |
| `not_connected` | The selected edge dropped; re-run `topo` and `enter`. |
| `timeout` | Increase `--wait-timeout` or check that the edge uses the same `--passwd`. |
| `auth_failed` | Hub and edge passwords differ. |
| No JSON output | `--json` must be on the same `xproxy hub` or `xproxy ctl` command. |
| Tunnel closes immediately | Add `--stay`. |
| `invalid JSONL request` | One JSON object per line; no trailing prose. |
| `protocol_error` | The peer speaks a different protocol version; upgrade both ends. |
| `transport_error` from ctl | Check `--rhost`, `--rport` and TCP reachability. |

See also [protocol.md](protocol.md), [transport.md](transport.md), and
[troubleshooting.md](troubleshooting.md).
