# actuator

## [初始化项目](docs/actuator-init.md)

## 构建与测试

```bash
# 配置（Release，默认）
cmake -S . -B target/build

# 配置 Debug
cmake -S . -B target/build -DCMAKE_BUILD_TYPE=Debug

# 构建
cmake --build target/build -j

# 运行全量测试
ctest --test-dir target/build --output-on-failure

# 一键回归（CTest label）
ctest --test-dir target/build -L regression --output-on-failure

# 一键回归（CMake target，含依赖构建+日志目录创建+回归执行）
cmake --build target/build --target regression
```

> 测试可执行产物输出到 `target/build/test/`。全量与回归均通过 `ctest --test-dir target/build --output-on-failure` / `-L regression` 运行。`regression` CMake target 会创建 `target/regression/` 并输出回归日志 `target/regression/ctest-regression.log`；CTest 默认日志位于 `target/build/Testing/Temporary/LastTest.log`。

## 运行服务（actuator）

`actuator` 启动 TCP 服务：长度前缀协议 + JSON 命令/通信格式，客户端交互需安全认证；日志输出到 **stderr**，不包含凭据、payload 或其他敏感信息。**无参数运行 `./target/build/bin/actuator` 会因缺少必需配置而 fail-fast（输出非敏感错误，退出码非 0，不启动监听）。** 同一连接未认证期间凭据验证失败累计 5 次将返回 `UNAUTHORIZED` 并关闭连接（格式错误不计，认证成功清零）。

配置 `--tls-cert` + `--tls-key` 后监听端口为 **TLS-only**（TLS 1.2+，禁用弱协议/压缩/重协商）；未配置时保持明文模式并输出 `event=tls_disabled ... code=TLS_NOT_CONFIGURED` 风险日志。配置 `--tls-client-auth=required` + `--tls-ca` 可启用 mTLS：客户端证书验证通过后该连接免 `auth.login`，旧 username+password 模式仍保留兼容。TLS 模式下 `max_write_queue_bytes` 仍是硬上限，计入密文发送队列/wbio/pending plaintext 预算，记录膨胀可能需要运维调大。

```bash
# 凭据推荐用环境变量，避免命令行参数泄露（CLI 参数对 ps/历史可见）
export ACTUATOR_AUTH_CREDENTIAL='s3cret'

mkdir -p ./target/upload_root   # upload-root 必须是已存在目录

./target/build/bin/actuator \
  --listen-host 127.0.0.1 \
  --port 9090 \
  --auth-user admin \
  --upload-root ./target/upload_root
```

mTLS required 纯证书认证（无密码）示例：

```bash
mkdir -p ./target/upload_root

./target/build/bin/actuator \
  --listen-host 127.0.0.1 \
  --port 9443 \
  --upload-root ./target/upload_root \
  --tls-cert server.crt \
  --tls-key server.key \
  --tls-ca ca.crt \
  --tls-client-auth required
```

### 证书生成（`certs` 子命令）

使用内置 OpenSSL API 生成 TLS/mTLS 证书（不依赖外部 `openssl` CLI）。默认不覆盖已有文件，`--force` 才覆盖；私钥权限 `0600`。

```bash
# 生成 CA + server + client（6 文件：ca.crt ca.key server.crt server.key client.crt client.key）
./target/build/bin/actuator certs generate \
  --dir ./certs \
  --server-san DNS:localhost,IP:127.0.0.1

# 多节点：复用同一 CA 为 node2 签发 server 证书（2 文件：server.crt server.key）
./target/build/bin/actuator certs server \
  --ca ./certs/ca.crt \
  --ca-key ./certs/ca.key \
  --out-dir ./certs/node2 \
  --server-san DNS:node2,IP:10.0.0.2
```

多节点/单客户端场景：每个节点使用自己的 `server.crt/server.key`，复用同一 `ca.crt` 与 `client.crt/client.key`。`certs server` 要求 CA 证书/私钥匹配且 CA 证书为 `CA:TRUE`；错误不回显私钥/证书内容。

### 必需参数

以下参数必须通过 CLI 或对应环境变量提供，否则启动 **fail-fast**（stderr 输出 `actuator: invalid config: <field>: <message>`，非敏感，不回显凭据，不启动服务）：

| CLI | 环境变量 | 说明 |
|-----|----------|------|
| `--listen-host <host>` | `ACTUATOR_LISTEN_HOST` | 监听地址；代码默认 `127.0.0.1`，仍建议显式传入 |
| `--port <port>` | `ACTUATOR_PORT` | 监听端口，整数 0-65535（0 由系统分配，从 `event=listen ... local_port=` 日志获取实际端口） |
| `--auth-user <user>` | `ACTUATOR_AUTH_USER` | 认证用户名。明文/TLS `tls-client-auth=off` 时必填；`tls-client-auth=required` 且 cert/key/ca 完整时可与 `--auth-credential` 同时省略（省略后禁用密码认证） |
| `--auth-credential <secret>` | `ACTUATOR_AUTH_CREDENTIAL` | 认证凭据。明文/TLS `tls-client-auth=off` 时必填；`tls-client-auth=required` 且 cert/key/ca 完整时可与 `--auth-user` 同时省略；**推荐用环境变量**，避免 CLI 泄露；不写入日志/错误 |
| `--upload-root <dir>` | `ACTUATOR_UPLOAD_ROOT` | 文件上传根目录，必须已存在且为目录 |

> mTLS required 半配置（仅提供 auth-user 或 auth-credential 之一）会 fail-fast。

### 可选参数

| CLI | 环境变量 | 默认 | 说明 |
|-----|----------|------|------|
| `--command-allow <csv>` | `ACTUATOR_COMMAND_ALLOW` | 空（沿用命令层校验语义） | 允许执行的命令 allowlist，可重复/逗号分隔；空元素拒绝；CLI 优先于 env |
| `--command-timeout-ms <ms>` | `ACTUATOR_COMMAND_TIMEOUT_MS` | `30000` | 命令超时，1-300000 毫秒 |
| `--max-connections <n>` | `ACTUATOR_MAX_CONNECTIONS` | `1024` | 最大连接数，>0 |
| `--tls-cert <path>` | `ACTUATOR_TLS_CERT` | 未配置（明文） | 服务端 TLS 证书 PEM；与 `--tls-key` 成对配置后监听端口为 TLS-only |
| `--tls-key <path>` | `ACTUATOR_TLS_KEY` | 未配置（明文） | 服务端 TLS 私钥 PEM；与 `--tls-cert` 成对配置；错误不回显路径/内容 |
| `--tls-ca <path>` | `ACTUATOR_TLS_CA_CERT` | 未配置 | 验证客户端证书的 CA PEM；仅在 `--tls-client-auth=required` 时允许配置 |
| `--tls-client-auth <mode>` | `ACTUATOR_TLS_CLIENT_AUTH` | `off` | 客户端证书认证：`off|required`；`required` 时必须配置 `--tls-cert/--tls-key/--tls-ca`，验证通过的连接免 `auth.login` |
| `--help` / `-h` | — | — | 打印用法并成功退出，不启动服务 |

### CLI 与环境变量（`ACTUATOR_*`）规则

- 支持 `--key value` 与 `--key=value`；未知参数 fail-fast，只报参数名不回显可能含密的值。
- **CLI 优先于环境变量**；未提供 CLI 时取 env；仍缺必需项则 fail-fast。
- 凭据用环境变量 `ACTUATOR_AUTH_CREDENTIAL` 传递，避免 CLI `--auth-credential` 泄露（ps/history/审计）；日志与错误绝不回显凭据值。
- 无效配置（未知参数、端口非数字/越界、必需项缺失、`upload-root` 不存在/非目录、命令超时越界等）→ **fail-fast**，非敏感错误输出到 stderr，不启动任何线程/监听。

### 优雅退出

主线程屏蔽 `SIGINT`/`SIGTERM`，由独立 `sigwait` 线程处理：收到 `SIGINT`（Ctrl-C）或 `SIGTERM` 后 `server.stop()`，完成 `server.stop()` → `server.run()` 返回 → 信号线程退出/join → 命令/上传执行器 `stop()`/join → 清空内部分发指针，进程退出码 0（运行期错误非 0）。

## 客户端 shell 调用

服务不是 HTTP，没有单独 client CLI；客户端需要发送 4 字节大端序长度头 + JSON body。`nc` 不能直接 `printf JSON | nc`，推荐用 `python3` shell 脚本。完整 `auth.login` + `command.exec` + `file.upload` 示例、协议格式、字段说明与脱敏注意见 [docs/client-shell.md](docs/client-shell.md)。
