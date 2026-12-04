# Registry

> 驱动核心。新功能/bug优化必须先登记。状态：`todo` | `doing` | `done`。

## 功能点

| ID | 类型 | 描述 | 状态 | 负责人/阶段 | 验收标准 | 提交 | 备注 |
|----|------|------|------|-------------|----------|------|------|
| H-001 | harness | 建立 harness 骨架：AGENTS.md、docs/harness、registry、角色定义、工作流 | done | Evaluator通过 | 满足 actuator-init.md 全部 harness 要求；结构清晰可执行；Evaluator>=9/10 | 见git log | init 创建；Evaluator 9/10 通过，无阻塞项 |
| F-001 | feature | 项目构建系统与基础骨架（CMake、目录、编译选项、target产物） | done | Evaluator通过 | CMake可配置构建C++17/20空服务骨架；`cmake -S . -B target/build`+`cmake --build target/build`成功；产物(bin/lib/test)统一在target/下；src/ tests/目录结构就位；基础编译告警/优化选项启用；CTest/测试命令明确且可运行（至少空烟雾测试）；README或文档记录构建测试命令 | 见git log | 设计9.5/10通过；代码验收9.5/10通过；ctest 1/1 passed |
| F-002 | feature | TCP 服务监听与连接管理（Linux） | done | Evaluator通过 | Linux下可创建监听socket、bind/listen/accept；支持配置监听地址/端口/backlog；接受连接并管理连接生命周期（建立、读写就绪、关闭、异常断开）；支持优雅关闭（停止accept、关闭已有连接、释放资源）；使用非阻塞I/O+epoll（或等价Linux机制）实现低资源高并发连接管理；关键动作有基础日志点（listen/accept/close/error/shutdown），日志接口预留给F-009；不实现长度前缀协议解析（F-003）与业务JSON（F-004）；单元/集成/回归测试通过，产物在target/ | 见git log | 设计9.2/10通过；代码验收9.5/10通过；ctest 6/6 passed |
| F-003 | feature | 长度前缀协议编解码（定长头+正文，长度上限） | done | Evaluator通过 | 定义固定长度头（含正文长度字段，网络字节序）与最大正文长度上限（默认+可配置，非法/超限拒绝）；提供编码（body->frame）与流式解码（bytes->frame）能力，正确处理粘包/半包/多包；解码错误（头非法、长度超限、长度溢出）返回明确错误且不产生无界缓冲；与F-002 `on_data`/`Connection::send`/`context`边界清晰，不实现F-004 JSON/认证/命令；单元测试覆盖正常、粘包、半包、多帧、边界长度、超限、畸形头；集成测试验证经TcpServer收发完整帧；回归`ctest`全通过；产物在target/ | 见git log | 设计9.3/10通过；代码验收9.6/10通过；ctest 8/8 passed |
| F-004 | feature | JSON 命令协议定义与解析（请求/响应/错误码） | done | Evaluator通过 | 定义请求/响应/错误 JSON envelope（含版本、请求ID、类型、payload、状态/错误码/消息字段），结构紧凑可扩展；F-003完整body输入后完成解析/字段校验/响应序列化，不实现F-005认证校验、F-006命令执行、F-007上传业务（仅协议字段/类型占位）；非法JSON、缺字段、类型错误、未知版本/类型、超大/畸形输入安全拒绝并返回明确错误码；错误码枚举稳定可映射；解析/校验失败有日志点（不记录敏感payload）；低分配高性能；单元测试覆盖合法请求、响应、错误码、非法输入、边界；集成测试验证经F-003 FrameDecoder解出body后F-004处理闭环；回归`ctest`全通过；产物在target/ | 见git log | 设计9.4/10通过；代码验收9.6/10通过；ctest 10/10 passed |
| F-005 | feature | 安全认证机制（客户端交互鉴权） | done | Evaluator通过 | 未认证请求拒绝；凭据不明文泄露；认证流程可测试；与F-004 auth占位衔接；连接断开清理重认证；关键日志点不含敏感信息；单元/集成/回归通过 | 见git log | 设计9.3/10通过；代码验收9.6/10通过；ctest 12/12 passed |
| F-006 | feature | Linux 命令执行能力 | done | Evaluator通过 | 执行指定命令并返回结果；超时/错误处理；权限/输入安全限制；执行动作有日志且幂等策略明确；无shell注入；输出有界；不阻塞poll线程 | 见git log | 设计9.2/10通过；代码验收9.4/10通过(修复3阻塞项后复审)；ctest 16/16 passed |
| F-007 | feature | 文件上传到指定路径 | done | Evaluator通过 | 已认证链路上支持file.upload分块上传；upload_root边界校验防穿越/symlink逃逸；分块有界原子提交；同upload_id+同offset+同data幂等，冲突CONFLICT；committed LRU有界；B6 post-false/shutdown收敛；审计日志元数据不含内容/base64/凭据；单元/集成/回归通过 | 见git log | 设计9.4/10通过；代码验收9.4/10通过(修复2阻塞项后复审)；ctest 19/19 passed |
| F-008 | feature | 幂等与安全控制（动作去重/状态校验/权限边界） | done | Evaluator通过 | command.exec连接级有界幂等去重；同key同指纹命中一致结果不重复执行；冲突CONFLICT；in-flight BUSY；allowed_commands策略拒绝FORBIDDEN无副作用；关键决策元数据日志脱敏；单元/集成/回归通过 | 见git log | 设计9.6/10通过；代码验收9.5/10通过；ctest 20/20 passed |
| F-009 | feature | 日志系统（所有动作可审计） | done | Evaluator通过 | 覆盖连接、认证、命令、上传、错误；每条审计日志含时间戳/级别/动作(event)/结果(code/result)/错误信息(如有)；请求链路日志含 request_id，连接级事件含 conn_id；提供可注入的轻量 Logger 实现（时间戳+统一格式），默认低开销；日志不泄露 payload/auth/credential/args/stdout/stderr/原始路径等敏感信息；单元/集成/回归通过，产物在 target/ | 见git log | 设计9.3/10通过；代码验收9.5/10通过(修复2阻塞项后复审：src级protocol_error生产接入、审计集成覆盖补齐)；ctest 24/24 passed |
| F-010 | feature | 集成测试与回归测试套件 | done | Evaluator通过 | 覆盖核心协议(F-003/F-004)、认证(F-005)、命令执行(F-006)、文件上传(F-007)的端到端/集成回归；通过 CTest label+一键入口（`ctest -L regression` 或等价 custom target/脚本）可一键运行；测试/日志/报告等产物落在 `target/`；全量 `ctest --test-dir target/build --output-on-failure` 通过；不新增大而空测试平台。 | 见git log | 设计9.6/10通过；代码验收9.5/10通过；ctest 25/25 passed；regression target产出target/regression/ctest-regression.log |

## Bug/优化记录

| ID | 关联 | 描述 | 状态 | 负责人/阶段 | 提交 | 备注 |
|----|------|------|------|-------------|------|------|
| B-001 | F-005 | `ConnectionHandler` 在 `Authenticator::Create` 失败时静默留下空 `gate_`，`on_data` 可能空指针解引用 | done | Evaluator通过 | 见git log | 设计9.5/10通过；代码验收9.6/10通过；Create工厂fail-fast+脱敏；ctest 26/26 passed |
| O-001 | F-001,F-002,F-004,F-005,F-006,F-007,F-009 | 最小可运行服务引导：`main` 组装 TcpServer+dispatch+auth/command/upload 配置，支持信号优雅关闭 | done | Evaluator通过 | 见git log | 现状 `src/main.cpp` 为占位骨架；项目目标要求 Linux TCP 服务可运行。范围控制为最小CLI/配置+优雅退出，不做守护化/热重载/完整配置中心。 设计9.4/10通过；代码验收9/10通过；ctest 28/28 passed |
| O-002 | F-007 | 启动时清理 upload_root 下陈旧 `.actupload_*.tmp` 临时文件 | done | Evaluator通过 | 仅扫描 upload_root 顶层目录（不递归、不跨目录）；仅匹配 F-007 实际 tmp 模式 `^\.actupload_[0-9a-f]{16}_[0-9]+\.tmp$`；lstat/fstatat 校验普通文件且非 symlink 后才 unlink；best-effort，任一失败仅 warn/error 日志不中断启动；记录清理开始/摘要（scanned/matched/deleted/failed），不记录敏感路径原值；不删除 final 文件/非匹配文件；单测覆盖匹配删除、非匹配不删、子目录不递归、symlink 不删不跟随、unlink 失败不中断；全量 ctest 回归通过。 | 见git log | 设计9.4/10通过；代码验收9.5/10通过；ctest 30/30 passed；regression 30/30。仅顶层清理，子目录陈旧tmp为已接受缺口。 |
| O-003 | F-005 | 认证失败连接级限流/失败计数，缓解暴力猜测 | done | Evaluator通过 | 仅连接级：未认证期间凭据验证失败累计达阈值(5)时，先回 UNAUTHORIZED 再关闭连接；成功认证清零；格式错误不计；连接间互不影响；日志含 event/conn_id/request_id/code/reason 且不含凭据；单元+集成+全量回归通过 | 见git log | 设计9.4/10通过；代码验收9.6/10通过；ctest 29/29 passed；regression 29/29。连接级阈值常量kMaxAuthFailures=5；响应与普通UNAUTHORIZED一致；锁定响应best-effort。 |
| O-004 | F-008 | 抽取 SHA-256 到 `src/common`（或等价公共模块），消除 command 对 upload 的私有实现依赖 | done | Evaluator通过 |  | F-008 §12 记录 command->upload PRIVATE 依赖耦合；纯重构，行为不变，全量回归。设计9.6/10通过；代码验收9.8/10通过；ctest 30/30 passed；regression 30/30。见git log。 |
| O-005 | F-005 | 为认证链路增加 TLS/传输加密支持，避免凭据明文窃听 | done | Evaluator通过 |  | F-005 §10 已知风险；最小可用TLS已落地：OpenSSL TLS1.2+、cert+key TLS-only、未配置明文+Warn、非阻塞epoll WANT_*集成、有界缓冲、日志脱敏。设计9.2/10；代码验收8.2/10后修复B1/B2并复审9.2/10通过；ctest 33/33，regression 33/33。见git log。 |
| O-006 | F-008 | 收敛 command.exec post-false 后 InFlight 保守残留语义 | done | Evaluator通过 |  | F-008 §12 已知风险；已重设计跨线程状态契约：mutex+原子API，worker先CompleteIfInflight(const&)再post；post-false缓存真实CommandResult并收敛，same-fp dedup hit、different-fp CONFLICT、不重执行。设计9.6/10；代码验收9.6/10；ctest 30/30，regression 30/30。见git log。 |
| O-007 | F-009 | 降低 StderrLogger 同步写阻塞对调用线程影响 | done | Evaluator通过 |  | F-009 §11/§13 已知取舍；实现有界异步StderrLogger（双上限队列+单writer+drop newest+event=log_drop内部降级摘要+Flush/dtor drain），Logger接口与既有审计契约兼容。设计9.2/10；代码验收8.7/10后测试修复复审9.3/10通过；ctest 30/30，regression 30/30。见git log。 |
| O-008 | F-003,F-004 | 处理 JSON 分配开销与协议 Status 重复等低优先级技术债 | todo | Planner->Generator |  | F-004 §13/F-003 §12；仅在有证据时优化 nlohmann/json 热点或替换策略；Status 重复仅在三处以上/维护收益明确时抽 common；避免大重构。 |
| O-009 | O-005,F-005 | mTLS 客户端证书认证（最小可用）：CA验证、`tls-client-auth=required`免`auth.login`、兼容旧模式 | done | Evaluator通过 |  |  | 设计9.2/10通过；代码验收8.8/10后补强缺证书/不受信证书集成断言，复审9.2/10通过。最小可用mTLS：CA验证、off|required(默认off)、required握手验证通过免auth.login、旧密码兼容；日志脱敏无证书原文/凭据。ctest 34/34，regression 34/34。见git log。 |
| O-010 | O-009,F-005 | mTLS required(CA验证)模式允许省略用户名/密码配置，禁用密码认证；旧模式仍必填 | done | Evaluator通过 |  |  | 设计9.4/10通过；代码验收9.5/10通过。mTLS required+完整TLS时auth-user/auth-credential可同时省略，password_auth disabled；auth.login返回固定FORBIDDEN(无oracle、不计O-003、不降级)；off/明文仍必填。ctest 34/34，regression 34/34。见git log。 |
| O-011 | O-005,O-009 | 新增CLI子命令生成运行所需证书（CA/服务端/客户端） | done | Evaluator通过 |  |  | 设计9.2/10通过；代码验收8.6/10后修复--help优先级与mTLS无客户端证书失败断言，复审9.4/10通过。`certs generate`生成CA+server+client，`certs server`复用CA签发节点server；OpenSSL库，无外部openssl CLI；默认不覆盖，--force发布契约，私钥0600。ctest 36/36，regression 36/36。见git log。 |

## 状态说明
- `todo`: 已登记未开始
- `doing`: 进行中
- `done`: Evaluator 验收通过(>=9/10)，已提交
