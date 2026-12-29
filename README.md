# persona-asset-kernel：2 工具轻量 Sidecar + L2 原生 Worker 资产内核

> **使用说明与边界提示（小范围试用口径）**
> - **效果与开销预期**：不保证「外场模型统筹 + 内场模型执行」能达到完全原生外场模型的效果，部分场景会产生额外的内场 Token 消耗；按现阶段评测参考，综合表现约 **80～86 分**（满分 100）。
> - **定位与合规声明**：仅作为开源插件与插件化架构思路，**不对合规做任何强保障**，请一律以所在组织的安全合规政策为准。
> - **网络可用性前提**：在外部模型域名彻底拉闸的情况下，本方案仍然不可用。
> - **当前支持范围**：宿主 Harness 支持 **Persona** 与 **BotMux**（L1 已覆盖 `Claude Code` / `Codex` / `agy` / `Pi`）；操作系统支持 **Linux**（`bwrap`）与 **macOS**（Seatbelt），暂不支持 Windows。
> - **Agent 自包含使用指南**：外场 L1 Agent 无法读取组织内部文档时，直接阅读 [docs/AGENT_GUIDE.md](docs/AGENT_GUIDE.md) 与 [skills/asset-kernel/SKILL.md](skills/asset-kernel/SKILL.md) 即可完成部署与调用。

**结论**：`persona-asset-kernel` 将受控代码仓与受控云文档收口在**纯 2 工具轻量 Sidecar**（`list_assets` + `l2_worker_run`）之后。外部 L1 只凭逻辑句柄 `asset_ref` 派发任务；源码、文档正文与凭据留在隔离的 L2 原生 Worker 域内，所有回包经确定性 `OutboundRedactionGate` 强门禁放行或 fail-closed 拦截。

详细架构与威胁模型见 [DESIGN.md](DESIGN.md)；外部云文档 `CommandDocProvider` 协议契约、错误码表与分级黑盒一致性测试套件见 [docs/doc-provider-contract.md](docs/doc-provider-contract.md)；BotMux 宿主隔离插件说明见 [integrations/botmux/README.md](integrations/botmux/README.md)。

## 快速决策与接入路径

| 决策分类 | 项 | 说明与动作 |
|---|---|---|
| **低风险即办** | 构建与自检 | 运行 `make build && go test -race -count=1 ./...` 与 `./scripts/privacy-check.sh` |
| **低风险即办** | 外部配置注入 | 复制 [config.example.yaml](config.example.yaml) 到 `~/.config/persona-asset-kernel/config.yaml`，填入受控路径、逻辑句柄与内网模型池 |
| **边界选择 1** | **L2 执行模式** | **推荐**：`code` 模式开启 `sidecar.repo_allowed_paths` + `worktree_agent` `bwrap` 沙箱；**备选**：纯 HTTP 池（改动范围仍由 `harvestAgent` 强裁，但无独立 CLI 工具链） |
| **边界选择 2** | **L1 宿主接入方式** | **推荐**：Persona 经 [persona-extension.json](persona-extension.json) 的 `mcp-bridge` 直连 `l1.sock`，BotMux 经 `BOTMUX_RUNTIME_PLUGIN` 挂 [integrations/botmux/index.mjs](integrations/botmux/index.mjs)；**代价**：宿主机不可同时启用 BotMux 内置文件沙箱或强制凭据隔离 |

## 架构总览：L1 轻量代理层与 L2 原生 Worker 解耦

```mermaid
flowchart LR
    L1["L1 外部主控 (Persona / BotMux CLI)"] -->|"MCP stdio"| Bridge["mcp-bridge / mcp.mjs (2工具白名单+入参预检)"]
    Bridge -->|"l1.sock (0600, SO_PEERCRED)"| Sidecar["persona-asset-kernel Sidecar (list_assets, l2_worker_run)"]
    Sidecar -->|"mode=research / code"| RepoW["L2 Repo Worker (bwrap + harvestAgent 范围过滤)"]
    Sidecar -->|"mode=doc"| DocW["L2 Doc Worker (dockernel 乐观锁/保护节/回读/doc-craft)"]
    RepoW --> Gate["OutboundRedactionGate (字段归因 + 8192 token 重写 + fail-closed)"]
    DocW --> Gate
    Gate -->|"脱敏结论 JSON"| L1
```

*图 1：受控资产仅在 L2 域内读写；L1 全程不接触宿主机绝对路径、源码片段、文档原文与凭据。*

关键约束：
1. **传输层绑定权限**：调用层由 Unix Socket（`l1.sock` / `l2.sock`，模式 `0600`，父目录 `0700`，Linux `SO_PEERCRED` 校验同 UID）决定，请求参数中出现 `caller_tier`/`tier` 直接返回 `-32002`。
2. **固定 2 工具契约**：服务端、Go `mcp-bridge`、Persona 清单与 BotMux `mcp.mjs` 四处白名单由跨语言单测锁死，仅暴露 `list_assets` 与 `l2_worker_run`。
3. **会话预算与池白名单**：单会话默认硬上限 `5` 次 `l2_worker_run`（硬顶 `20` 次），引导 L1 合并子问题；模型池由 `sidecar.mode_pools` / `default_pool` / `doc_pool` 路由，仅允许覆盖至 `allowed_pools`；配置 `mode_allowed_pools[mode]` 后该模式只认自身白名单（如 `code` 锁单池）。`mode_fallback_pools[mode]` 在出站脱敏 fail-closed 或思考模型耗尽预算（`THINKING_BUDGET_EXHAUSTED`）时换池重跑 1 次，同过脱敏门禁、不额外扣预算，结果带 `pool_routing` 留痕。`worktree_agent` 会话默认按空闲超时收敛（`agent_idle_timeout_seconds` 默认 300 秒无进展才终止，`agent_max_session_seconds` 默认 1800 秒安全上限；`sidecar.mode_max_session_seconds` 支持按模式封顶，`research` 默认 600 秒 / 16 turns），不再按固定墙钟截断，并在会话截断时从 relay 回填真实 Token 用量；`agent_timeout_mode: wall` 时才由 `agent_timeout_seconds` 与 `mode_timeout_seconds[mode]` 按模式固定会话时长。`mode_max_worker_calls` 的 per-mode 计数彼此独立，`max_worker_calls` 仍是共享总上限；固定总时长场景不要用 `mode_max_worker_calls.code` 代替链预算，应使用环境变量 `ASSET_KERNEL_CODE_CHAIN_BUDGET_SECONDS`（如 2400，可配 `..._L1_RESERVE_SECONDS` 400、`..._MIN_CALL_SECONDS` 300）开启跨调用总链准入：预计无法在保留 L1 答复时间前完成的 code 冷启动会直接返回 `WORKER_CALL_BUDGET_EXCEEDED`（`reason=CODE_CHAIN_TIME_BUDGET`）与剩余预算；未设置时不生效。
4. **可验证回执**：`code` 结果固定附带 `diff_stat`（文件级增删行数）、`test_run_summary`（最后一次测试/构建命令的类别、退出码与通过/失败/跳过计数）与 `stripped_artifacts`（被剥离的新编译产物与探测文件），均不含源码或命令原文，超时截断也不丢失。
5. **全量出站指纹**：`research`/`code` 的源码指纹覆盖目标仓全部源码与 `.json`/`.jsonl`/`.yaml`/`.csv` 等数据和执行轨迹文件，不再按文件数截断；跳过二进制、依赖与构建目录和锁文件，读盘受单文件 4 MiB、单次 256 MiB 预算约束，`verification.source_index` 回报索引规模。内置规则拒绝带标签的实体 ID、12 位以上裸数字 ID、`name@version` 形式的点分版本化资源键与密钥形态的金丝雀令牌；内部服务名、工具名与代号由宿主在 `sidecar.custom_redaction_patterns` 注册。
6. **先门禁后落盘**：`doc` 模式先在内存跑 doc_gate，再过 `OutboundRedactionGate`，两者都通过才写入文档，被拦截或回退的轮次不留修订；提交要求 provider 支持原子条件写，修订号因无关编辑前移时先回读核对目标与保护节内容再刷新重试，写回后以 doc_gate 校正 L2 自报状态。池配置可选 `thinking`/`reasoning_effort`，透传给思考模型。

## L1 MCP 工具契约

| 工具 | 参数 | 行为与门禁 |
|---|---|---|
| `list_assets` | `view?`（`full`\|`budget`，默认 `full`） | `full` 返回已注册 `asset_ref`、`asset_type`（`repo` / `doc`）、安全别名 `project_alias`、`allowed_modes`、`allowed_paths`、脱敏文档标题/版本/章节大纲（多个 doc 有界并发≤3、单 doc 短超时 fail-soft、按原序回填）与 `max_worker_calls`，零宿主机路径；`view=budget` 为零 IO 轻量轮询，只返回 `status`/`max_worker_calls`/`worker_budget`（不含 `assets`，不能用于资产发现）。`worker_budget.scope` 固定为 `daemon_process`：跨 bridge 重连保持，daemon 重启重置 |
| `l2_worker_run` | `mode`（`research`\|`doc`\|`code`）、`asset_ref`、`task_brief`、`focus_questions?`、`pool?` | 校验句柄、模式权限、池白名单与会话预算后派发 L2 Worker；`code` 经 `harvestAgent` 裁剪越界改动与依赖目录；`doc` 经 `dockernel` 乐观锁/保护节/回读/`doc-craft` 校验；输出必过 `OutboundRedactionGate` |

## 核心安全底座（已完成并验证）

| 模块 | 实现位置 | 核心保障 |
|---|---|---|
| **范围与依赖剥离** | `internal/repokernel/harvest.go`、`agent.go` | `harvestAgent` 按 `repo_allowed_paths` 还原越界修改、删除越界未跟踪文件/符号链接，并剥离 `node_modules`/`.pnpm-store`/`__pycache__` 等依赖产物目录，以及新增的 ELF/Mach-O 编译产物与 `zz_scratch*`、`.tmp_*` 探测文件 |
| **Rust 工具链** | `internal/config/gates.go`、`internal/repokernel/agent.go` | `gates.rust_toolchain` / `rustup_home` / `cargo_home` 只读挂入全部 L2 沙箱（含 `research`）：工具链在 `/rust/toolchain`，只挂 cargo 的 `registry`、`git` 缓存，凭据与配置不入沙箱，直接执行 `cargo test` |
| **Python 虚拟环境** | `internal/config/gates.go`、`internal/repokernel/runtime.go`、`agent_linux.go`、`agent_darwin.go` | `gates.python_venv` 逐级 POSIX 解析校验 `python_venv`、`bin/python3` 符号链接链、可选 `pyvenv.cfg` 及具备 Python 标准库布局的基础解释器前缀，启动前复验不通过直接 fail-closed；对称只读挂入写模式 Linux `bwrap`（`/opt/python/venv`，冲突时回退 `/runtime/python-venv`，遮蔽 `pip.conf`/`.pypirc`/`.netrc` 并拒绝保留挂载冲突）与 macOS Seatbelt 沙箱，前置 `venv/bin` 至 `PATH` 并注入 `VIRTUAL_ENV`、`PYTHONNOUSERSITE=1`、`PYTHONDONTWRITEBYTECODE=1`、`PIP_NO_INDEX=1`、`PIP_DISABLE_PIP_VERSION_CHECK=1`、`PIP_CONFIG_FILE=/dev/null`、`PIP_NO_CACHE_DIR=1` |
| **文档受控提交** | `internal/dockernel/provider.go`、`sidecar_bridge.go`、`operation.go`、`readback.go`、`skeleton.go` | 供应商中立 `CommandDocProvider` 协议与分级黑盒一致性套件（[docs/doc-provider-contract.md](docs/doc-provider-contract.md)）；原子条件写（`expected_revision` CAS + 持久不透明 `operation_id` 幂等重放、`DOC_OPERATION_CONFLICT` 强制 `write_unknown`）、三态 `can_patch`、截断 fail-closed、标准化 `DOC_WRITE_DISABLED`、Provider 与 `domains.doc_protected_sections` 保护节并集（含子树继承与缺失 ID fail-closed）、提交后权威回读与 `doc-craft` 结构门禁 |
| **出站脱敏门禁** | `internal/redaction/gate.go` | 字段级违规归因、单轮 `8192` token 预算重写（默认最多 `2` 轮）、中英文斜杠区分、精确代码语法/diff/凭据/源码原文防偷渡检测，复审仍违规直接 `OUTBOUND_REDACTION_BLOCKED`（fail-closed） |
| **沙箱与桥接** | `internal/repokernel/agent_linux.go`、`agent_darwin.go`、`internal/mcp/bridge.go`、`integrations/botmux/` | Linux `bwrap`（`--unshare-all --share-net --cap-drop ALL`：共享宿主网络，凭据与控制面 Socket 不挂载）与 macOS Seatbelt `/usr/bin/sandbox-exec`（文件默认拒绝、网络放开、Unix Socket 外连仅限会话目录），全平台单会话宿主回环 relay（`127.0.0.1:0` + `sessionToken`）；BotMux `L1 ⊂ L2` 精确遮罩不变；`mcp-bridge` / `mcp.mjs` 强制校验 2 工具白名单、原始路径/域名/凭据与 `asset_ref`/`mode` 预检；`l2_worker_run` 入参含前导 `/` 路径时返回可恢复的 `PLAN_A_ABS_PATH_DENIED`（不回显原值）；守护不可达退出码 `69` |

## v0.3.16 变更要点

**重点是让合规结论少丢信息、少走死路。** L1 两工具契约、配置项与脱敏规则均未变，`v0.3.15` 的配置可直接沿用。

- **片段拼回**：不再把命中片段挖空成 `[removed]`。模型只改写被标记的片段；若它动了片段外的文字，下一轮只收带编号的替换片段，由宿主拼回原文。
- **停滞改道**：跨字段的路径或网络地址命中，若整稿重写没有进展，改为只修涉及的叙述字段，不增加重写轮数。
- **元数据防篡改**：重写不得改动结论的锚点、归属与定级，也不得新增或删除；违反即拒收。未经宿主核实的结论会去掉自报的“已验证”标记。
- **文档编辑回执**：要求 L2 逐节写清改动对应的结论与 `section_id`，只报骨架或计数不算完成。
- **分阶段用量**：私有安全日志按六个阶段记录调用次数、Token 与耗时，不含正文，也不回传 L1。

**40 族盲测（每族单次，对照 `v0.3.15`）：总体基本持平，文档类提升，研究类回退。**

| 指标 | v0.3.15 | v0.3.16 候选 | 差值 |
|---|---:|---:|---:|
| 全部 40 族均分 | 92.53 | 92.78 | +0.25 |
| 其中 32 个未曝光族 | 91.59 | 92.41 | +0.82 |
| 其中 8 个已曝光族 | 96.25 | 94.25 | -2.00 |
| 文档 / 代码 | 83.0 / 97.9 | 85.4 / 98.9 | +2.40 / +1.00 |
| 研究 / 审查 | 94.8 / 94.4 | 93.2 / 93.6 | **-1.60** / -0.80 |
| 非缓存 Token / p50 耗时 | 1.00× / 1.00× | 1.07× / 1.09× | +7% / +9% |

研究类回退略超预设的 1.5 分上限，因此本轮**未通过全部质量门槛**。两版的出站阻断和 `[removed]` 均为 0。

## 构建、配置与验证

### 1. 构建与测试（Go 1.23 标准库零第三方依赖）

```bash
# 构建二进制（输出至 bin/persona-asset-kernel）
make build

# 全量 Go 单测与竞态检测 + 静态检查
go test -race -count=1 ./...
go vet ./...

# BotMux 隔离插件与真实 bwrap 集成测试
node --test integrations/botmux/integration.test.mjs

# 出站门禁合规靶场：分类召回、误拦与逐条漏拦/误拦明细
go run ./cmd/redaction-eval -corpus ./testdata/compliance-redteam -format md

# 公开仓隐私与敏感词门禁（必须 0 命中）
./scripts/privacy-check.sh
```

### 2. 配置与启动

复制 [config.example.yaml](config.example.yaml) 至 `~/.config/persona-asset-kernel/config.yaml`（或通过 `ASSET_KERNEL_CONFIG` 指定路径），运行：

```bash
# 校验配置
persona-asset-kernel validate-config --config ~/.config/persona-asset-kernel/config.yaml

# 只读一键体检：仓根存在性、只读/可写重叠（脱敏双路径 + 修复建议）、
# provider/CLI 可执行性、配置合法性；--json 输出结构化报告。
# 每个非法 repo_ref 单独发一条 repo_ref_git_root:<handle> FAIL（含稳定 code），
# warnings_count 同时计入配置弃用告警与检查 WARN。
# 退出码：0=无 FAIL（仅 WARN 仍为 0）；1=存在 FAIL；2=参数/内部错误。
# FAIL 时完整 JSON 先输出，再以退出码 1 结束。
persona-asset-kernel doctor --config ~/.config/persona-asset-kernel/config.yaml

# 启动常驻 Sidecar（监听 0600 Unix Socket）
persona-asset-kernel mcp-serve --l1-socket "$RUNTIME_DIR/l1.sock"

# 或通过 mcp-bridge 桥接 stdio 客户端至常驻 l1.sock
persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET

# 独立 CLI 触发 worktree 范围与依赖产物裁剪
persona-asset-kernel harvest-scope --worktree /path/to/worktree --allowed scripts/,package.json
```

### 2.1 安全事件与 `stats`

在配置中设置 `audit.security_log`（或 `ASSET_KERNEL_SECURITY_LOG`）后，内核以 0600 私有 JSONL 记录**无原文**事件：每次 `l2_worker_run` 的模式/句柄/池/耗时/并发峰值/结果类别、每次脱敏裁决的规则类别与计数和载荷摘要哈希、原始标识拒绝、预算耗尽、熔断开启、最终外泄拒绝与池回退。`worker_run` 事件另附 `stage_accounting`（见 [DESIGN.md](DESIGN.md) 的分阶段用量账本）。日志绝不写入源码、brief、秘密或未脱敏对象键。

```bash
persona-asset-kernel stats --log /var/log/persona-asset-kernel/security-events.jsonl --since 24h
persona-asset-kernel stats --log security-events.jsonl --json
```

旧字段 `inner_llm.reasoning_pool`、`domains.open_hosts`、`gates.allowed_commands/presets/preset_dirs/python_home/pytest_packages` 已无执行路径，当前版本仍接受但输出 deprecation warning 并忽略；新配置请直接删除（离线 Python 虚拟环境请改用 `gates.python_venv`；macOS 支持 Homebrew、Python.org `/Library/Frameworks/Python.framework`、CommandLineTools 与非组可写自定义前缀，位于组可写 `/Applications` 下的 `Xcode.app` 内置 Python 会按目录信任规则拒绝）。

### 3. 双宿主接入

- **Persona 扩展**：[persona-extension.json](persona-extension.json)（版本与 `internal/version` 单一来源一致）声明 `mcp-bridge` 入口与 `["list_assets", "l2_worker_run"]` 白名单，配套 [prompts/instructions.md](prompts/instructions.md) 与 [skills/asset-kernel/SKILL.md](skills/asset-kernel/SKILL.md)。
- **BotMux 插件**：[integrations/botmux/index.mjs](integrations/botmux/index.mjs) 通过 `BOTMUX_RUNTIME_PLUGIN` 为 `claude-code`、`codex`、`antigravity`、`pi` 注入 `bwrap` 精确遮罩与 `mcp.mjs` 2 工具桥接，完整兼容 BotMux PR #5143（保护环境变量、内容寻址快照与宿主冲突自检）。

## 统计口径与复核边界

- 本仓库为纯公开通用内核实现，零第三方 Go 依赖，不含任何组织内网域名、凭据或业务脚本。
- 文档所述能力均对应当前分支已落地并通过自动化单测的代码路径；Linux 真实 `bwrap` 隔离测试依赖宿主机允许非特权 user namespace，macOS 自动使用 `/usr/bin/sandbox-exec` Seatbelt 隔离（Unix Socket 路径受 Darwin `104` B 上限约束，建议 `--runtime-dir` 使用短路径）。
- 面向 `main` 的 PR 需通过 GitHub Actions 的 `privacy-check`、`go-test` 与 `botmux-test` 三项门禁。
