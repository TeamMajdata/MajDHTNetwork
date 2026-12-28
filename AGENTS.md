# AGENTS.md

本文件适用于仓库根目录及其所有子目录。若更深层目录存在自己的 `AGENTS.md`，以更深层文件为准。

## 项目概览

MajDHTNetwork 是一个基于DHT的文件分发网络协议库，使用`netstandard2.1`框架。

## 仓库结构

- `src/MajDHTNetwork/`：协议库的核心实现。
- `src/MajDHTNetwork.Tests/`：协议库的测试用例。

## 工作方式

1. 阅读根目录 `README.md`和目标目录 README。
2. 用 `rg`/`rg --files` 查找调用方或引用以及平台条件编译分支。
3. 只做完成任务所需的最小改动；不要顺便升级包、重写序列化资产或格式化整个文件树。
4. 行为修复应优先补充最接近该模块的回归测试或验证用例。
5. 为后期维护考虑，编码时应优先考虑最高可读性和最高可维护性，并且改动之后需要进行测试；如果测试集中没有现成的测试用例，应新建测试用例。
6. 运行与改动范围匹配的验证。无法运行硬件或目标测试时，明确记录“未验证”，不得用编译成功推断运行成功。
7. 完成前检查 `git diff --check`、`git status --short` 和最终 diff，确认没有生成文件、秘密或无关改动。

## C# 与 Unity 代码约定

- `.editorconfig` 是格式与命名规则的权威来源，应严格遵守`.editorconfig`的格式和命名规则。C# 使用 4 空格缩进、CRLF、花括号、块级命名空间以及命名空间外的 `using`。
- 所有C#代码不要使用单行语句样式。
- 所有C#代码都应当启用Nullable，并在源码中添加`#nullable enable`
- 为统一代码风格，局部参数尽可能地使用`var`。
- 命名空间应与其职责一致。
- 遵循相邻代码的语言特性和可见性；不要为风格偏好大范围改写已有文件。
- 运行时日志应包含可定位上下文，但不得输出密钥、令牌或用户隐私。
- 所有成员均需添加英文XML文档（Unity message方法非必要可以不添加），文档应说明成员的用途；如果方法有参数，应当说明各个参数的用途；如果方法有返回值，应当说明方法会返回什么；如果方法有可能抛出异常，文档也应当列出可能的异常类型。

## 代码约束

- 布尔表达式过长或逻辑复杂时，必须先按语义将子条件拆分为多个命名清晰的 `bool` 局部变量，再用这些变量组合最终条件。拆分时必须保留原有的求值顺序和短路行为，避免提前执行依赖前置条件的操作。
- 仅当判断条件和两个分支都简短易读时，才允许使用三元运算符 `?:`。同一表达式中最多使用一次 `?:`，禁止嵌套或串联。复杂判断或多分支选择应改用 `if/else` 或 `switch`。
- 禁止在单个文件内声明多个 `class`、`enum` 或 `struct`；需要多个类型时应拆分到独立文件。
- 严禁滥用 `partial`；除非有明确且必要的理由（例如源生成、Unity 序列化或跨文件扩展的既有架构约束），不得将类型拆分到多个 `partial` 声明中。
- 避免方法、构造函数含有过多的形参；当传入参数数量较多时，优先创建新的 `class` 或 `struct` 将多个参数聚合。

## 日志输出

- 应根据`Debug`、`Info`、`Warning`、`Error`4个等级，在合适的位置进行日志输出。

## 测试约定与验证

- 验证范围应与改动匹配，而不是机械运行所有耗时测试，除非显式指定。
- 添加新功能后需要添加对应的测试用例，并确保新功能正常工作。

## Git 提交规范

- 所有提交信息必须使用英文；主题与正文都使用英文，不得包含中文。
- 采用 Conventional Commits 1.0.0：`<type>(<scope>): <subject>`。`scope` 可省略；破坏性变更在 `type` 后加 `!`，并在 footer 写明 `BREAKING CHANGE: ...`。
- 允许的 `type`：
  - `feat`：新增功能或新增兼容行为。
  - `fix`：缺陷修复。
  - `refactor`：不改变行为的重构。
  - `perf`：性能优化。
  - `test`：测试新增或调整。
  - `docs`：文档。
  - `build`：构建系统或依赖。
  - `ci`：持续集成。
  - `chore`：杂项维护。
  - `revert`：回滚提交。
- `scope` 使用小写模块名，例如 `tests`、`docs`。
- `subject` 使用祈使语气，首字母小写，不以句号结尾，不超过 72 个字符（建议 50 以内）。说明“做了什么”，不要使用 `update`、`fix bug`、`WIP` 这类主题。
- 主题与正文之间空一行；正文说明动机、行为变化和兼容性影响，每行不超过 72 个字符，不要只重复主题。
- 正文应使用简短摘要，需要简洁且清晰地描述提交，禁止过长的正文。
- 使用 footer 关联议题：`Fixes: #123`、`Refs: #456`；破坏性变更使用 `BREAKING CHANGE: <description>`。
- 一个提交只包含一个逻辑变更；行为修改与其测试放在同一提交；不要混入无关格式化、重命名或依赖升级。
- 严禁在提交内将AI工具列为共同作者。
- 提交前检查 `git diff --cached`，确认暂存内容与提交信息一致；除非用户明确要求，不要 amend、rebase、force-push 或改写他人提交。

示例：

```text
feat(bgp): add RFC 4271 finite state machine

Implement the Idle through Established states and the
ConnectRetry, Keepalive, and Hold timers against the baseline
implementation.

Refs: #42
```

```text
fix(rip): reject truncated authentication trailers

Validate the packet length before decoding the authentication
trailer, matching BIRD 2.20.0 behavior.

Fixes: #57
```

```text
feat(config)!: require an explicit channel address family

BREAKING CHANGE: implicit IPv4 channels are no longer inferred.
```

## 完成标准

- 改动聚焦且符合现有程序集/目录边界。
- 相关验证已通过，或清楚列出未运行项及原因。
- 没有新增 本地数据、构建产物或秘密。
- 最终说明包含修改内容、验证命令与结果，以及仍存在的平台或硬件验证限制。
