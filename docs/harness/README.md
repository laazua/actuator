# Actuator Harness

> 驱动核心：`docs/harness/registry.md`。所有开发围绕 registry 功能点推进。
> 参考：[Anthropic - Harness design for long-running application development](https://www.anthropic.com/engineering/harness-design-long-running-apps)。借鉴点：Planner/Generator/Evaluator 角色分离、结构化交接产物、防止自评偏乐观、通过评审反馈闭环提升质量。

## 1. 角色（必须子智能体隔离）

| 角色 | 职责 | 禁止 |
|------|------|------|
| **Planner** | 拆解需求、更新 registry、定义验收标准与测试范围 | 不写实现代码、不自评 |
| **Generator** | 产出设计/实现代码/测试，按评审意见修改 | 不自评通过 |
| **Evaluator** | 对设计或代码打分(0-10)、列缺陷/风险、给整改意见、判定通过 | 不修改代码、不放水 |

- 每个角色由**独立子智能体**执行，输入仅包含该角色所需上下文（registry 条目、相关文件、上一轮评审）。
- 禁止同一智能体既生成又评审。

## 2. 工作流

```
Planner(规划/登记)
  -> Generator(设计方案)
  -> Evaluator(方案评审, >=9/10通过)
      -> 不通过: Generator改方案 -> Evaluator重审
      -> 通过: Generator实现(TDD:先测后码/同步补测)
              -> Evaluator代码验收(>=9/10通过, 含测试结果)
                  -> 不通过: Generator整改 -> Evaluator重审
                  -> 通过: 更新registry=done, git commit
```

### 评审门槛
- **>=9/10 才通过**。满分10。评分维度：正确性、安全性、幂等性、资源/性能、测试覆盖、可维护性、日志/可观测性、协议/格式符合性。
- Evaluator 输出必须包含：分数、维度评分、阻塞项、非阻塞建议、是否通过、复审范围。
- 评审证据检查清单（按适用性）：长度上限/粘包半包、认证失败路径、幂等重复请求、日志字段(时间/请求ID/动作/结果/错误)、资源指标/约束、测试命令与结果、覆盖范围。

## 3. 测试策略（强制）

| 类型 | 时机 | 位置 |
|------|------|------|
| 单元测试 | 写完函数/类后立刻补测 | `tests/unit/` |
| 集成测试 | 模块/服务组装后验证接口协作 | `tests/integration/` |
| 回归测试 | 功能完成或后续改动后确认无破坏 | `tests/regression/` |

- **TDD**: 新行为先写失败测试再实现；纯重构可先保持既有测试通过再补充测试。写完函数/类后立刻补单测。
- 所有测试产物/构建产物放 `target/`。
- 测试命令与结果记录在对应 registry 条目备注中。

## 4. Registry 规则

- 文件：`docs/harness/registry.md`。
- 每个功能点/bug优化必须登记，字段：ID、类型(feature/bug/harness)、描述、状态(todo/doing/done)、负责人角色流转、验收标准、备注。
- 新功能进入开发前先登记；完成后更新状态与提交 hash。
- 状态仅允许：`todo` / `doing` / `done`。

## 5. Git 规则

- 每完成一个功能点提交一次：`feat|fix|test|harness(<scope>): <描述>`。
- Evaluator 通过后，由执行集成的 Generator/主控更新 registry（状态、提交hash、备注）并提交。
- 提交前确保相关测试通过。

## 6. Token 效率

- 子智能体提示只含：任务、相关 registry 条目、必要文件路径/片段、验收标准。
- 避免全仓扫描；用 grep/glob 定位。
- 评审复用已有评分模板，不重复背景描述。

## 7. 角色提示模板

见 `docs/harness/roles/`：`planner.md`、`generator.md`、`evaluator.md`。
