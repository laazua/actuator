# Actuator - AI Agent 项目地图

## 项目概览
- **目标**: Linux 主机上的高性能、低资源 TCP 服务，支持命令执行、文件上传、安全认证、JSON 协议通信。
- **语言**: 现代 C++ (C++17/20)
- **构建/测试产物**: `target/`
- **测试目录**: `tests/` (单元/集成/回归)

## 目录
- `src/` - 源码
- `tests/` - 所有测试
- `docs/actuator-init.md` - 初始化需求
- `docs/harness/` - Harness 系统（驱动核心）

## Harness 入口（必须遵守）
1. **先读** `docs/harness/README.md` 了解流程与角色。
2. **先查** `docs/harness/registry.md`，确认功能点状态；新功能/bug优化必须先登记。
3. **角色隔离**: Planner/Generator/Evaluator 必须委派独立子智能体执行，禁止自评自验。
4. **开发流程**: Planner规划 → Generator设计 → Evaluator评审(>=9/10通过) → Generator实现(TDD) → Evaluator验收(>=9/10通过)。
5. **测试强制**: TDD；每个函数/类写完立刻单测；模块协作做集成测试；功能完成/改动后做回归测试。测试放 `tests/`，产物放 `target/`。
6. **提交**: 每完成一个功能点 git commit，描述清晰。
7. **节约 token**: 子智能体只给必要上下文；复用 registry/文档，不重复探索。
8. **语言**: 所有回答与思考使用中文。
9. **门禁**: Harness 实现完成并经 Evaluator 审核通过后，才开始驱动项目功能开发。

## 关键约束（来自项目目标）
- TCP 服务；长度前缀协议（固定头含正文长度，先读头再读正文；长度上限防内存耗尽）。
- JSON 命令/通信格式，结构良好高效。
- 客户端交互必须安全验证。
- 动作必须幂等且安全；所有动作必须有日志记录。
- 低资源占用，高运行效率。
