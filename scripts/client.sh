python3 - <<'PY'
import socket, json, struct, ssl

HOST, PORT = "127.0.0.1", 9443

ctx = ssl.create_default_context(cafile="pki/ca.crt")      # 信任服务端证书的 CA
ctx.load_cert_chain(certfile="pki/client.crt", keyfile="pki/client.key")  # 客户端证书
ctx.check_hostname = False  # 测试环境；生产应启用主机名校验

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

with socket.create_connection((HOST, PORT)) as raw:
    with ctx.wrap_socket(raw, server_hostname=HOST) as s:
        s.sendall(frame({
            "v": 1, "id": "1", "type": "command.exec",
            "payload": {"command": "/bin/echo", "args": ["hello"]}
        }))
        print(read_frame(s))
PY