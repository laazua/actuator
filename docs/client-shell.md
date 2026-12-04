# 客户端 shell 调用 actuator

## 结论

`actuator` **不是 HTTP 服务**，也没有单独的 client CLI。客户端 shell 需要直接调用 **Linux TCP + 长度前缀 JSON 协议**。

最可靠的 shell 方式是用 `python3` 发送原始 TCP 帧；不要用 `printf JSON | nc host port`，因为服务要求先发 **4 字节大端序 `uint32` 正文长度**，再发 JSON body。`nc` 本身不会自动加长度头。

---

## 1. 启动服务

```bash
mkdir -p /tmp/actuator-upload

export ACTUATOR_AUTH_CREDENTIAL='change-me'

./target/build/bin/actuator \
  --listen-host 127.0.0.1 \
  --port 9000 \
  --auth-user admin \
  --upload-root /tmp/actuator-upload \
  --command-allow /bin/echo,/bin/true
```

- `ACTUATOR_AUTH_CREDENTIAL` 等价于 `--auth-credential`，推荐用环境变量避免命令行泄露。
- 明文/TLS `tls-client-auth=off` 时 `--auth-user`/`--auth-credential` 必填；`--tls-client-auth=required` 且 cert/key/ca 完整时可同时省略（纯 mTLS 认证，禁用密码登录）。
- `--command-allow` 可省略；省略时不额外做 allowlist。若设置，`command` 必须精确匹配，如 `/bin/echo`。
- `--listen-host` 省略时代码默认 `127.0.0.1`，但建议显式传入。
- SIGINT/SIGTERM 优雅退出。
- 完整参数见 [README](../README.md#运行服务actuator)。

---

## 2. 协议格式

每个 frame：

```text
+---------------------------+---------------------------+
| 4-byte big-endian body_len| UTF-8 JSON body           |
+---------------------------+---------------------------+
```

请求：

```json
{"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":"..."}}
```

响应：

```json
{"v":1,"id":"1","ok":true,"code":"OK","msg":"...","data":{}}
```

- 同一 TCP 连接可以连续发多个 frame。
- 默认需先在**同一连接** `auth.login` 成功，再发 `command.exec` / `file.upload`；若服务端启用 `--tls-client-auth=required` 且客户端证书验证通过，该连接视为已认证，可免 `auth.login` 直接执行业务请求（旧密码模式仍兼容）。若服务端为 mTLS required 且未配置密码认证，`auth.login` 返回 `FORBIDDEN`（`msg="password authentication disabled"`）。
- `id` 会原样关联响应；建议每个请求唯一。
- 正文默认上限 `1MiB`，硬上限 `16MiB`。
- 不支持 HTTP、文本换行协议。支持 TLS（配置 `--tls-cert/--tls-key` 后端口为 TLS-only，TLS 1.2+）；可选 mTLS（`--tls-client-auth=required` + `--tls-ca`）。明文模式仅用于受信任开发环境。
- 未认证返回 `UNAUTHORIZED`；同一连接未认证期间凭据验证失败累计 5 次后返回 `UNAUTHORIZED` 并关闭连接（格式错误不计，认证成功清零）；非法 JSON/帧返回协议错误。

---

## 3. shell 调用 `command.exec`

```bash
ACTUATOR_AUTH_CREDENTIAL='change-me' python3 - <<'PY'
import socket, json, struct, os

HOST = "127.0.0.1"
PORT = 9000

def frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body

def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf

def read_frame(sock):
    n = struct.unpack(">I", read_exact(sock, 4))[0]
    return json.loads(read_exact(sock, n).decode("utf-8"))

with socket.create_connection((HOST, PORT)) as s:
    s.sendall(frame({
        "v": 1,
        "id": "1",
        "type": "auth.login",
        "payload": {
            "username": "admin",
            "credential": os.environ["ACTUATOR_AUTH_CREDENTIAL"]
        }
    }))
    print("login:", read_frame(s))

    s.sendall(frame({
        "v": 1,
        "id": "2",
        "type": "command.exec",
        "payload": {
            "command": "/bin/echo",
            "args": ["hello", "world"],
            "timeout_ms": 5000,
            "idempotency_key": "optional-dedup-key"
        }
    }))
    print("command:", read_frame(s))
PY
```

注意：`ACTUATOR_AUTH_CREDENTIAL` 给服务端环境，客户端 shell 里也需要同一个凭据；示例中客户端读取 `os.environ`，不要把真实凭据写进脚本。

### 证书生成（可选）

可用内置子命令生成测试证书（无需外部 `openssl` CLI）：

```bash
./target/build/bin/actuator certs generate --dir ./certs --server-san DNS:localhost,IP:127.0.0.1
# 多节点复用同一 CA：
./target/build/bin/actuator certs server --ca ./certs/ca.crt --ca-key ./certs/ca.key \
  --out-dir ./certs/node2 --server-san DNS:node2,IP:10.0.0.2
```

### TLS 客户端（服务端启用 `--tls-cert/--tls-key` 时）

```bash
ACTUATOR_AUTH_CREDENTIAL='change-me' python3 - <<'PY'
import socket, json, struct, os, ssl

HOST, PORT = "127.0.0.1", 9000
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # 测试/自签证书；生产应配置受信 CA 并校验主机名

def frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body

def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: raise EOFError
        buf += chunk
    return buf

def read_frame(sock):
    n = struct.unpack(">I", read_exact(sock, 4))[0]
    return json.loads(read_exact(sock, n).decode("utf-8"))

with socket.create_connection((HOST, PORT)) as raw:
    with ctx.wrap_socket(raw, server_hostname=HOST) as s:
        s.sendall(frame({"v":1,"id":"1","type":"auth.login","payload":{"username":"admin","credential":os.environ["ACTUATOR_AUTH_CREDENTIAL"]}}))
        print(read_frame(s))
PY
```

### mTLS 客户端（服务端启用 `--tls-client-auth=required` 时）

服务端需配置 `--tls-cert --tls-key --tls-ca <ca.crt> --tls-client-auth required`。客户端需提供受信 CA 签发的证书；连接验证通过后可直接执行业务请求，无需 `auth.login`（旧密码模式仍可用）。

```bash
python3 - <<'PY'
import socket, json, struct, ssl

HOST, PORT = "127.0.0.1", 9000
ctx = ssl.create_default_context(cafile="ca.crt")  # 信任服务端证书的 CA/证书
ctx.load_cert_chain(certfile="client.crt", keyfile="client.key")
ctx.check_hostname = False  # 测试环境；生产应启用主机名校验

def frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(body)) + body

def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: raise EOFError
        buf += chunk
    return buf

def read_frame(sock):
    n = struct.unpack(">I", read_exact(sock, 4))[0]
    return json.loads(read_exact(sock, n).decode("utf-8"))

with socket.create_connection((HOST, PORT)) as raw:
    with ctx.wrap_socket(raw, server_hostname=HOST) as s:
        s.sendall(frame({"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo","args":["hello-mtls"]}}))
        print(read_frame(s))
PY
```

### `command.exec` payload

```json
{
  "command": "/bin/echo",
  "args": ["hello", "world"],
  "timeout_ms": 5000,
  "idempotency_key": "optional-dedup-key"
}
```

- `command` 必填，`args` 可选数组。
- `timeout_ms` 可选，范围 `1..300000`，默认服务端 `--command-timeout-ms`。
- `idempotency_key` 可选；同一连接、同 key + 同 `command/args/timeout_ms` 重复请求不会重复执行，返回一致结果；同 key 不同请求返回 `CONFLICT`。
- 未知字段会被拒绝。
- **不走 shell**，是 `fork/execvp` + argv；不能直接发 `command:"ls -la"`。要传参数放 `args`。若需要 shell 语义，可显式 `command:"/bin/bash", args:["-lc","..."]`，但 `/bin/bash` 也要通过 allowlist；当前项目安全目标是避免 shell 注入。
- `command.exec` 成功 `ok=true` 不等于 `exit_code=0`；要检查 `data.exit_code`。

成功响应里 `data` 包含：

```json
{
  "exit_code": 0,
  "stdout": "hello world\n",
  "stderr": "",
  "timed_out": false,
  "truncated": false,
  "duration_ms": 1,
  "idempotency_key": "optional-dedup-key"
}
```

`stdout/stderr` 有界截断；超时返回 `code="TIMEOUT"`；命令不存在/执行失败返回 `EXEC_FAILED`；并发/去重满返回 `BUSY`；未认证返回 `UNAUTHORIZED`；策略拒绝返回 `FORBIDDEN`。

---

## 4. `file.upload` payload

同一连接、已认证后发送：

```json
{
  "v": 1,
  "id": "3",
  "type": "file.upload",
  "payload": {
    "upload_id": "u1",
    "path": "hello.txt",
    "offset": 0,
    "eof": true,
    "total_size": 4,
    "data_b64": "ZGF0YQ=="
  }
}
```

- `path` 只能在 `upload_root` 内，拒绝穿越/symlink 逃逸。
- 数据需 base64。
- 分块顺序 `offset` 必须匹配。
- `total_size` 指总字节数。
- `eof=true` 最后块提交。

---

## 5. 为什么 `nc` 不能直接用

```bash
# 不要这样：缺少 4-byte 长度头，服务也不会像行协议那样按换行解析
printf '%s\n' '{"v":1,"id":"1","type":"command.exec","payload":{"command":"/bin/echo"}}' | nc 127.0.0.1 9000
```

需要至少手动补齐 `struct.pack(">I", len(body)) + body`；但仍要处理响应的 `read_exact(4)+body_len`、先认证、同连接，因此推荐上面的 `python3`。
