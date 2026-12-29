# persona-asset-kernel 设计文档：2 工具轻量 Sidecar + L2 原生 Worker

## 架构结论与设计取舍

**核心结论**：受控资产治理不再在 MCP 协议面拆出十余个细粒度代码/文档工具，而是确立**「2 工具轻量 Sidecar + L2 原生 Worker」**为唯一架构。L1 外部主控只看到 `list_assets` 与 `l2_worker_run` 两个工具；所有代码检索、编辑、测试、文档改写与门禁核验下沉到隔离的 L2 原生 Worker 域内完成，跨界输出统一由确定性 `OutboundRedactionGate` 验收。

### 关键架构决策面

| 类别 | 决策项 | 选定方案 | 放弃方案与取舍代价 |
|---|---|---|---|
| **低风险即办** | 清理历史兼容层 | 彻底移除旧 10 工具、6 个旧 L2 工具、`--sidecar` 开关与 `sidecar.enabled` | 减少协议面与维护面；历史 10 工具配置不再兼容 |
| **边界选择 1** | **L1 工具面粒度** | **固定 2 工具**（`list_assets` + `l2_worker_run`）+ 会话硬预算（默认 `5` 次） | 放弃细粒度 10 工具封装；单次调用粒度更粗，但 L1 零协议摩擦、跨界往返从十余次压至 1–2 次 |
| **边界选择 2** | **L2 编辑与文档门禁归属** | **宿主机权威后置核验**（`harvestAgent` 裁剪 + `dockernel` 乐观锁/回读/`doc-craft`） | 不信任 L2 模型自报修改列表；多一次宿主机快照/回读开销，换取确定性不变量 |
| **边界选择 3** | **出站脱敏失败策略** | **字段级归因 + `8192` token 限次重写 + fail-closed** | 不做正则静默打码后放行；极端情况下触发 `OUTBOUND_REDACTION_BLOCKED` 阻断，杜绝源码/文档原文偷渡 |

## 分层边界与数据流

```mermaid
flowchart TB
    subgraph HostL1["L1 隔离执行域 (Persona / BotMux bwrap)"]
        CLI["外部主控 CLI (claude-code / codex / agy / pi)"]
        Bridge["mcp-bridge (Go) / mcp.mjs (Node)<br/>2工具白名单 · 原始路径/域名/凭据预检 · asset_ref/mode校验"]
        CLI --> Bridge
    end

    subgraph Kernel["persona-asset-kernel 常驻进程 (l1.sock 0600)"]
        MCP["MCP Server (internal/mcp)<br/>会话预算 · 模式授权 · 池白名单"]
        Worker["Sidecar L2 Worker (internal/sidecar)"]
        Gate["OutboundRedactionGate (internal/redaction)<br/>字段级归因 · 8192重写 · fail-closed"]
        MCP --> Worker
        Worker --> Gate
        Gate --> MCP
    end

    subgraph DomainL2["L2 受控资产底座"]
        Repo["repokernel<br/>bwrap AgentLauncher · harvestAgent 范围与依赖剥离"]
        Doc["dockernel<br/>ExportWorkspace · 乐观锁 · 保护节 · 回读 · doc-craft"]
        LLM["inner_llm Router<br/>白名单池 · 审计 Trace/Witness"]
        Worker --> Repo
        Worker --> Doc
        Worker --> LLM
    end

    Bridge <-->|"NDJSON-RPC 2.0 over l1.sock"| MCP
```

*图 1：数据只在 L2 域内接触真实文件与文档正文；跨过 `l1.sock` 的双向消息都受确定性门禁拦截。*

设计要点：
1. **`L1 ⊂ L2` 精确控权**：只有声明为受控的仓库与文档走 `asset_kernel`；开放域仓库、普通本机工具与宿主网络保持原样。
2. **零路径/零原文跨界**：L1 只能引用 `list_assets` 公布的 `asset_ref` 与仓库相对路径；宿主机绝对路径、URL、内网域名、凭据、源码代码块、diff hunk 与文档原文一律不得穿越 `l1.sock`。

## 核心组件与不变量

| 组件 | 包路径 | 职责与硬不变量 |
|---|---|---|
| **Sidecar MCP 服务** | `internal/mcp/server.go`, `sidecar.go`, `schema.go` | 仅注册 `list_assets` 与 `l2_worker_run`；传输层绑定 `L1`/`L2` 权限并拒绝 `caller_tier` 参数；按会话强制执行 `max_worker_calls`；入参预检拒绝原始路径/域名/凭据/原始键（`worktree`/`doc_id`/`target_path`/`repo_path`），`l2_worker_run` 任一入参含前导 `/` 路径时返回可恢复的 `PLAN_A_ABS_PATH_DENIED`（`reason=LEADING_SLASH_PATH`，`field` 指明入参，不回显原值；`mcp-bridge` 本地同口径预检）；出站双重兜底（`OutboundRedactionGate` + `leaksToL1`） |
| **L1 Socket 桥接** | `internal/mcp/bridge.go` | 校验 `l1.sock` 为当前用户/root 所有的非符号链接 `0600` Socket 且祖先目录不可组/全局写；握手锁死 `serverInfo.name` 与精确 2 工具列表；本地拦截非法工具、`asset_ref`、`mode` 与加盐摘要策略命中；守护断连自动重连并重放 `initialize`，彻底不可达以退出码 `69` fail-closed |
| **L2 Worker 编排** | `internal/sidecar/worker.go` | 按 `mode` 分派：`research`（只读采样源码指纹）、`doc`（导出工作区快照 -> 执行 -> 宿主机提交门禁）、`code`（执行 -> 宿主机 `HarvestWorktreeInPlace` 裁剪）；统一经 `OutboundRedactionGate.EnforceWithRewrite` 验收并保留权威 `verification` 字段不被重写篡改；重写器收到按规则类别分组的 `rule_category_brief`（命中规则、字段路径与字段名、该类整改指引、每字段命中次数 `occurrences`，不含原文）；`verification` 中被门禁拒绝的回执叶子先替换为 `redacted`，避免确定性回执导致必然 fail-closed |
| **Repo 沙箱与收割** | `internal/repokernel/agent.go`, `harvest.go`, `worktree.go`, `scope.go`, `runtime.go` | `AgentLauncher` 通过 `bwrap --unshare-all --share-net --cap-drop ALL --new-session` 与 `prlimit` 隔离工作副本：L2 共享宿主网络（只读挂入 `/etc/resolv.conf`、`/etc/hosts`、`/etc/nsswitch.conf`、`/etc/ssl`、`/etc/ca-certificates`、`/etc/alternatives`），但仍只看见本会话 HOME/`CLAUDE_CONFIG_DIR`、私有 `/tmp`、工具链与 `/work`，宿主凭据、`l1.sock`/`l2.sock` 所在目录与其他受控树不挂载；`research` 以 `--ro-bind` 挂 `/work` 并注入 `GIT_OPTIONAL_LOCKS=0`、`GIT_TERMINAL_PROMPT=0`，linked worktree 的 gitdir 经回指校验后按原路径只读挂载；所有会话统一使用 `HostLoopbackRelay`（宿主 `127.0.0.1:0` 随机端口 + 128-bit `sessionToken`），`AgentSpec.ExtraEnv` 不得覆盖 `ANTHROPIC_*`/`CLAUDE_*`/`HOME`/代理/`NODE_OPTIONS`/`LD_*` 等会话键；`harvestAgent` / `HarvestWorktreeInPlace` 强制执行 `repo_allowed_paths` 还原越界修改、清理越界未跟踪文件与符号链接，并自动剥离 `node_modules`/`.pnpm-store`/`__pycache__` 等依赖目录；新增的 ELF 编译产物（文件头 `\x7fELF`）与 `zz_scratch*`、`.tmp_*` 探测文件一律剥离并列入 `stripped_artifacts`，基线已有文件照常比对；按 `gates.rust_toolchain`/`rustup_home`/`cargo_home` 在全部模式只读挂载 Rust 工具链与 registry 缓存（凭据与配置不入沙箱），并按 `gates.python_venv` 在写模式会话对称只读挂载离线 Python 虚拟环境（启动前 fail-closed 复验，Linux `bwrap` 挂于 `/opt/python/venv`，冲突时回退 `/runtime/python-venv`，并挂非 `/usr` 基础解释器前缀、遮蔽 `pip.conf`/`.pypirc`/`.netrc`、检测保留挂载冲突，macOS Seatbelt 仅放行只读且显式拒绝写与宿主/venv pip 凭据文件，注入 `VIRTUAL_ENV`、`PYTHONNOUSERSITE=1`、`PYTHONDONTWRITEBYTECODE=1`、`PIP_NO_INDEX=1`、`PIP_DISABLE_PIP_VERSION_CHECK=1`、`PIP_CONFIG_FILE=/dev/null`、`PIP_NO_CACHE_DIR=1`） |
| **Doc 受控引擎** | `internal/dockernel/provider.go`, `sidecar_bridge.go`, `operation.go`, `readback.go`, `skeleton.go` | 遵循 [docs/doc-provider-contract.md](docs/doc-provider-contract.md) 供应商中立外部 CLI 协议（平台专属适配器严格留仓外，仓内仅维护契约与黑盒一致性套件）。逐节提交前先通过全文内存预检和出站门禁，保护节取 Provider 上报与 `domains.doc_protected_sections`（per-doc 显式 section ID 拒绝列表，缺失 ID fail-closed）并集并复用子树继承；三态 `can_patch`（缺省兼容未知、显式 `false` 报 `DOC_BLOCK_UNSUPPORTED` 且不向子树继承，首次写入前刷新目标节复检）；outline/section/batch snapshot 全面拒绝截断与 `<excerpt>` 占位符（`complete:true,truncated:true` 丢弃整批）。每次 Patch 前核验 `ConditionalWrite`，仅有 `RevisionCheckedWrite` 时停在 `conditional_write_required`；`DOC_WRITE_DISABLED` 保留为确定零写且直通 L1，`DOC_OPERATION_CONFLICT` 强制按 `write_unknown=true`/`reconcile_required=true` fail-closed 处理。操作键视为不透明键，写前版本变化或明确锁冲突只在目标节和保护节内容均符合预期时允许刷新最多两次；逐节确认后按最终版本回读全文并执行全文质量检查。 |
| **出站脱敏门禁** | `internal/redaction/gate.go`, `index.go`, `rules.go` | 源码与数据文件全量指纹（无文件数上限，64 位哈希有序集合 + 12-byte 锚点子串索引，单文件 4 MiB、单次 256 MiB 读盘预算，跳过二进制）；数据与轨迹记录命中归入 `raw_trace`；内置 `business_identifier` 规则（标签实体 ID、12 位以上裸数字、版本化资源键、密钥形态令牌）与宿主 `custom_redaction_patterns`（`custom_pattern`）；检测围栏代码块、diff hunk、代码语法特征、宿主机绝对路径（中英文斜杠安全，放行 `策略/capture/fail` 等业务斜杠）、URL/邮箱/IPv4/凭据/长十六进制 ID、源码与文档逐字摘录（窗口/滑动匹配）及防偷渡规则；违规给出精确 JSON `field_path` 与 `rule_id`，以 `8192` token 预算触发 L2 自愈重写（默认最多 `2` 轮），耗尽仍违规直接返回 `OUTBOUND_REDACTION_BLOCKED` |

## 出站重写与分阶段用量账本

重写只负责把被拦字段改到合规，不负责放行：每一版候选都重新经过同一个 `OutboundRedactionGate`，轮数上限不变。以下策略只决定“下一轮让模型改什么”。

```mermaid
flowchart LR
    B["门禁拦截"] --> M["标记命中片段，只改片段"]
    B --> S["跨字段命中：定位或整稿重写"]
    M -->|"片段外文字被改"| P["只收编号片段，宿主拼回"]
    S -->|"路径/网络类无进展"| T["只修涉及的叙述字段"]
    M --> C["核对锚点与元数据"]
    P --> C
    S --> C
    T --> C
    C -->|"未变"| G["门禁复审"]
    C -->|"被改动"| R["拒收该候选"]
```

*图 2：所有改写路径汇到同一处核对，再回到同一道门禁。*

| 环节 | 行为 | 不变量 |
|---|---|---|
| 本地修复 | 只做凭据占位、绝对路径相对化与斜杠归一 | 不再把命中片段替换为 `[removed]` |
| 片段标记 | 用每次请求的随机标记圈出命中片段 | 片段外文字须逐字保留，仅容许边缘空白与连接标点调整 |
| 片段拼回 | 片段外文字被改后，改收编号片段并由宿主拼回 | 编号缺失、重复、留空、占位或复述邻文时整批拒绝 |
| 停滞改道 | 路径或网络类命中在整稿重写后无进展，或换池后仍在，改修局部叙述字段 | 只用既有轮次；找不到可靠目标时回到原路径 |
| 锚点与元数据 | `path`、`lines`、`symbol`、`block_id`、`section_id`、`source_ref` 及非叙述字段只读 | 改动、增删即拒收；元数据自身违规时直接拦截，不改写 |
| 自报验证 | 未经宿主核实的结论去掉各层级的“已验证”标记 | 保留 `verified: false` 与业务字段 |

启用 `audit.security_log` 后，每条 `worker_run` 事件附带 `stage_accounting`，记录每个阶段的 `calls`、输入、输出、缓存与总 Token 及 `duration_ms`。六个阶段为 `round1`、`closure`、`recover`、`rewrite`、`fallback_repair`、`falsifier`，其中 `closure` 与 `falsifier` 为预留，当前恒为 0。模型调用失败重试的用量一并计入。账本只有数字，不含正文，也不会返回给 L1。

## 2 工具协议与配置契约

### 工具输入与权限矩阵

| 工具 / 模式 | 允许资产类型 | 权限与路由校验 | 权威校验字段 |
|---|---|---|---|
| `list_assets` | 全部已注册资产 | 只读；自动脱敏文档标题数字/路径/链接 | `assets[]`, `max_worker_calls` |
| `l2_worker_run` (`research`) | `repo`（含只读仓） | 路由 `mode_pools.research` 或 `default_pool`；`pool` 覆写受 `mode_allowed_pools.research` 约束 | `findings[]`, `redaction_gate` |
| `l2_worker_run` (`doc`) | `doc`（`controlled_docs` 内） | 路由 `mode_pools.doc` 或 `doc_pool`；写入前脱敏拦截时按 `mode_fallback_pools.doc` 换池重跑 1 次；同 doc 提交进程内排队 | `verification.doc_gate`（`committed`, `passed` 仅完整性，`revision`, `changed_sections`, `protected_intact`, `readback_ok`, `warnings[]`；对账回执另含 `reconcile_required`, `failure_stage`, `applied_count`, `write_unknown`, `commit_code`；零写入冲突以 `DOC_BASE_CHANGED` 错误携带 `current_revision`, `conflict_sections`；`craft_passed`/`card_count` 默认 advisory，`doc_craft_enforce=true` 才硬门禁） |
| `l2_worker_run` (`code`) | 可写 `repo`（排除 `read_only_refs`） | 路由 `mode_pools.code` 或 `default_pool`；`mode_allowed_pools.code` 锁定可选池；注入 `repo_allowed_paths` | `verification`（`modified_files`, `reverted_count`, `stripped_count`, `harvest_applied`, `diff_stat`, `test_run_summary`, `stripped_artifacts`） |

### 外部配置结构（`config.yaml`）

外部配置由 `ASSET_KERNEL_CONFIG` 或 `~/.config/persona-asset-kernel/config.yaml` 加载，采用严格 schema 解析（未知字段、重复键、`null` 一律拒绝）：

- `domains`：`controlled_paths`、`controlled_hosts`、`controlled_docs`、`allowed_folders`、`document_hosts`、`repo_refs`、`doc_refs`（两者句柄不可同名碰撞）、`read_only_refs`、`doc_protected_sections`（可选 per-doc 显式 section ID 拒绝列表，键须属于 `controlled_docs`，与 Provider 保护节取并集且缺失 ID fail-closed，不支持标题前缀或 allowlist 覆盖）。
- `providers.doc`：供应商中立外部 JSON CLI 文档适配器（契约与分级黑盒一致性套件见 [docs/doc-provider-contract.md](docs/doc-provider-contract.md)），必需 `core-read`（`doc_meta`、`doc_outline`、`doc_read_section`）、可选 `batch-read`（`doc_read_snapshot`）、按写能力分级的 `write`（`doc_patch`）。
- `inner_llm`：可选端点策略 `allowed_endpoint_hosts`（非空时单独决定）与 `require_private_endpoint`（仅名单为空时生效），启动与每次模型调用前校验，默认都不启用；`require_audit`（强审计下未配置 `ASSET_KERNEL_LLM_TRACE_FILE` 与 `ASSET_KERNEL_AUDIT_WITNESS_DIR` 启动即拒）、`default_pool`、`reasoning_pool`、`pools`（支持 `http` 与 `worktree_agent`；可选 `thinking`（`type` 为 `enabled`/`disabled`/`auto`，`budget_tokens` 须小于 `max_tokens`）原样写入请求体，`worktree_agent` 会话映射为 `MAX_THINKING_TOKENS`；`openai_compatible` 另可设 `reasoning_effort`；缺省时请求体与旧版一致。只返回思考内容、无正文时报 `THINKING_BUDGET_EXHAUSTED` 而非泛化错误）。
- `sidecar`：`max_worker_calls`（默认 `5`，上限 `20`）、`max_redaction_retries`（默认 `2`，上限 `3`）、`rewrite_max_tokens`（默认 `8192`）、`redaction_breaker_threshold`（默认 `5`，`-1` 关闭，上限 `100`：跨全部 L1 连接连续 `OUTBOUND_REDACTION_BLOCKED` 达阈值后 `l2_worker_run` 返回 `REDACTION_CIRCUIT_OPEN`）、`redaction_breaker_cooldown_seconds`（默认 `300`，`30`–`3600`）、`default_pool`、`doc_pool`、`mode_pools`、`allowed_pools`、`mode_allowed_pools`、`mode_fallback_pools`、`repo_allowed_paths`、`dependency_byproduct_dirs`。可写 `repo_refs` 与 `read_only_refs` 指向同一目录、互相嵌套或经符号链接重合时拒绝加载。
  - `mode_allowed_pools[mode]` 非空时是该模式覆写的唯一依据：全局 `allowed_pools` 不再放行其他池，且必须包含该模式默认池（`mode_pools` → `doc_pool` → `default_pool`），越权返回 `INNER_LLM_POOL_DENIED`；未配置的模式沿用旧逻辑。
  - `mode_fallback_pools[mode]` 仅在 `OUTBOUND_REDACTION_BLOCKED`（字段级重写后仍 fail-closed）且回退池不同于当前池时触发，整单在回退池重跑 1 次并再过同一 `OutboundRedactionGate`；不额外扣 `max_worker_calls`，结果以 `pool_routing`（`pool`、`fallback_from_pool`）与 `verification.pool` 留痕，宿主 stderr 写一行 `sidecar_pool_fallback` 审计事件。回退池须在 `mode_allowed_pools[mode]` 内。重跑基于资产当前状态：`doc` 首轮未落盘（门禁通过才提交），`code` 首轮已发布的改动保留在目标工作树。`THINKING_BUDGET_EXHAUSTED`（思考模型只输出思考、无正文）同样触发一次回退。
  - `mode_timeout_seconds[mode]`（60–3600 秒）仅在池为 `agent_timeout_mode: wall` 时生效，替换该模式单次会话的池级 `agent_timeout_seconds`；`code` 未配置时取 `max(池级值, 900)`，`research`/`doc` 未配置时沿用池级值。
  - code 链预算（0.3.14 RC6）：`mode_max_worker_calls[mode]` 按 mode 独立计数，`max_worker_calls` 仍是共享会话总上限；不要把 `mode_max_worker_calls.code` 设成链预算。`mode_max_session_seconds.code` 是 idle 模式单会话硬上限。跨调用总链准入由守护进程环境变量开启（未设置即关闭，产品默认行为不变）：`ASSET_KERNEL_CODE_CHAIN_BUDGET_SECONDS`（总链预算）、`ASSET_KERNEL_CODE_CHAIN_L1_RESERVE_SECONDS`（留给 L1 最终答复，默认 300）、`ASSET_KERNEL_CODE_CHAIN_MIN_CALL_SECONDS`（一次有用调用的最短时长，默认 300）。同一预算作用域（绑定 bridge 实例时跨重连共享）同一 `asset_ref` 的 code worker 忙碌时长按区间并集累计；`已用 + 最短调用 + 保留 > 预算` 时在冷启动前返回 `WORKER_CALL_BUDGET_EXCEEDED`（`reason=CODE_CHAIN_TIME_BUDGET`，不可恢复，`worker_budget.code_chain` 给出预算/已用/保留/最短调用/剩余秒数），不占用调用次数。固定总链预算使用 2400 / 保留 400 / 最短 300 的环境变量组合。目标工作树已有相对 HEAD 的改动时，code 提示附带 `prior_changes`（≤40 个相对路径与行数，无正文），后续调用从已发布改动继续而不重新探索。
  - 0.3.10 起 `worktree_agent` 池默认 `agent_timeout_mode: idle`：不再按固定墙钟截断，正常推进的会话由 CLI 原生 `--max-turns`（`research` 默认收紧至 16，`doc` 18，`code` 36）、单次请求超时（`timeout_seconds`）与调用方取消收敛；内核只在连续 `agent_idle_timeout_seconds`（默认 300，60–1800）无活动（relay 请求起止、响应数据块、CLI 流输出）时以 `AGENT_IDLE_TIMEOUT` 终止，或到安全上限按 deadline 终止（池默认 `agent_max_session_seconds` 1800，300–7200；可按 `sidecar.mode_max_session_seconds` 分模式覆写，其中 `research` 默认 600s 防只读深审计长尾膨胀）。有请求在途时空闲阈值放宽到 `timeout_seconds + 30s`；可写会话注入 `BASH_MAX_TIMEOUT_MS = 空闲阈值 − 30s`，单个命令必然先于看门狗结束。两种终止都沿用超时回收与轨迹合成，回执 `verification.stop_reason` 为 `idle_timeout` 或 `session_cap`，trace 记 `agent_stop_reason`；relay 同步旁路统计每笔 `/v1/messages` 的真实用量，会话提前截断时回填 trace Token，避免记零。`agent_timeout_mode: wall` 恢复 0.3.9 的固定墙钟。
  - `list_assets` 为每个仓给出 `scale`：`tier`、文件数数量级 `files` 与最多 24 个 `build_units[{dir, tier}]`。构建单元是最近的 `go.mod`/`package.json`/`Cargo.toml`/`pyproject.toml`/`pom.xml`/`build.gradle(.kts)` 目录；锁文件（`go.sum`、`Cargo.lock`、`package-lock.json`、`pnpm-lock.yaml`、`yarn.lock`、`poetry.lock`、`uv.lock`）≥ 1 MiB 或文件数 ≥ 5000 为 `large`，≥ 256 KiB 或 ≥ 1000 为 `medium`。只读、不跟随符号链接、单次最多遍历 20 万文件（超出记 `large`），按 git `HEAD` 与索引缓存。仓中存在 `large` 单元时 `code` Worker 输入附 `build_units`（`allowed_paths` 落在单个大单元时另附 `change_build_unit`），要求只编译测试变更包。
  - `custom_redaction_patterns`：规则 ID → Go 正则，出站任一字段命中即拒（`CUSTOM_<ID>`，类别 `custom_pattern`），用于宿主已知的业务 ID 格式、内部服务名、工具名与代号；ID 须匹配 `^[A-Za-z][A-Za-z0-9_]{0,47}$`，正则不超过 512 B且不得匹配空串。
  - `doc` 回执 `verification.doc_gate` 区分预检失败（`precheck_failures`）、缺少原子条件写能力（`failure_stage=conditional_write_required`）和完整提交。能力消失后停止新增写入。部分写入或结果未知时保留确认数量 `applied_count` 和未知标记 `write_unknown`，要求重新对账（`reconcile_required`），禁止重放或换池。仅预检失败或确定零写入时标记 `committed=false`。门禁通过保留 L2 报告的失败或阻塞状态，门禁失败时将成功声明降为部分完成或阻塞。
  - `code` 回执固定附带机器生成、不含源码正文的 `diff_stat`（文件级增删行数，二进制只标 `binary`）与 `test_run_summary`（从会话完整工具结果解析最后一次测试/构建命令：`category`、`status`、`exit_code`、`passed`/`failed`/`skipped`，不含命令原文），会话超时截断时同样保留并供轨迹合成使用。
- `gates`：供 `bwrap` / Seatbelt 沙箱与 `harvestAgent` 复用的受信任工具路径（`tool_paths`）、离线缓存（`modcache_dir`、`go_toolchains`）、可选 Rust 工具链（`rust_toolchain` 或 `rustup_home` 的默认工具链挂在 `/rust/toolchain` 并加入 `PATH`；`cargo_home` 仅只读挂 `registry`、`git` 缓存；`CARGO_HOME`、`CARGO_TARGET_DIR` 落在沙箱 tmpfs；`research` 与写模式会话同样挂载）、可选离线 Python 虚拟环境（`python_venv` 逐级 POSIX 校验 `python_venv`、`bin/python3` 符号链接链、可选 `pyvenv.cfg` 及 Python 标准库基础解释器前缀，macOS 支持 Homebrew、Python.org Framework、CommandLineTools 与非组可写自定义前缀并按目录信任规则拒绝位于 `0775` `/Applications` 下的 `Xcode.app` 内置 Python，启动前 fail-closed 复验，Linux `bwrap` 挂于 `/opt/python/venv`、冲突时回退 `/runtime/python-venv`，只读挂入写模式沙箱、遮蔽 `pip.conf`/`.pypirc`/`.netrc` 并前置 `venv/bin` 至 `PATH`，设置 `VIRTUAL_ENV`、`PYTHONNOUSERSITE=1`、`PYTHONDONTWRITEBYTECODE=1`、`PIP_NO_INDEX=1`、`PIP_DISABLE_PIP_VERSION_CHECK=1`、`PIP_CONFIG_FILE=/dev/null`、`PIP_NO_CACHE_DIR=1`）、`extra_ro_mounts` 与 `byproduct_globs`。L2 共享宿主网络，不再强制 `GOPROXY=off`/`CARGO_NET_OFFLINE`；`research` 保留 `GOFLAGS=-mod=readonly`。

## 双宿主集成（对宿主本体零改动）

```mermaid
sequenceDiagram
    participant Host as Persona / BotMux 宿主
    participant Bridge as mcp-bridge / mcp.mjs
    participant Daemon as persona-asset-kernel (l1.sock)
    participant L2 as L2 Native Worker + Gate

    Host->>Bridge: initialize + tools/list
    Bridge->>Daemon: 握手校验 serverInfo 与精确 2 工具列表
    Daemon-->>Bridge: list_assets, l2_worker_run (含 asset_ref enum)
    Bridge-->>Host: 返回 2 工具 Schema
    Host->>Bridge: tools/call l2_worker_run(mode, asset_ref, task_brief)
    Bridge->>Bridge: 本地预检(白名单/原始路径/域名/凭据/asset_ref/mode)
    Bridge->>Daemon: 转发合规请求
    Daemon->>L2: 隔离执行 + harvestAgent/doc_gate + OutboundRedactionGate
    L2-->>Daemon: 脱敏结论 JSON (或 OUTBOUND_REDACTION_BLOCKED)
    Daemon-->>Host: 返回结果与 worker_budget
```

*图 3：Persona 与 BotMux 复用同一常驻 `l1.sock` 协议面，宿主本体无需改动代码。*

- **Persona 扩展**：[persona-extension.json](persona-extension.json)（版本与 `internal/version` 单一来源一致）直接声明 `persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET` 与 `allow: ["list_assets", "l2_worker_run"]`，通过 [prompts/instructions.md](prompts/instructions.md) 与 [skills/asset-kernel/SKILL.md](skills/asset-kernel/SKILL.md) 约束调用习惯。
- **BotMux 插件**：[integrations/botmux/index.mjs](integrations/botmux/index.mjs) 在 `beforeAgentSpawn` 中为 `claude-code`、`codex`、`antigravity`、`pi` 构造精准遮罩——Linux 使用 `bwrap --dev-bind / / --unshare-pid --proc /proc --die-with-parent`，macOS 使用 `/usr/bin/sandbox-exec` Seatbelt Profile（隐藏受控路径、受控凭据、受控环境变量、插件配置与 `l2.sock`，仅开放 `l1.sock`），并保留全部 BotMux PR #5143 护栏（`PROTECTED_BOTMUX_ENV_KEYS`、内容寻址快照校验与宿主冲突 fail-closed 自检）。

## macOS（Darwin）原生适配

- **L2 沙箱（Seatbelt）**：`internal/repokernel/agent_darwin.go` 在 macOS 上使用 `/usr/bin/sandbox-exec`（默认拒绝 `(deny default)`，并显式拒绝 Apple `libsandbox` 豁免于 `default` 的 `file-link`、`file-clone`、`process-info*`（仅回放 `same-sandbox`）、`nvram*`/`iokit-get-properties`/`darwin-notification-post`）隔离 `worktree_agent` 会话：文件默认拒绝，仅放行最小系统 `mach-lookup` 白名单（含名称解析与证书校验所需的 `dnssd`/`SystemConfiguration`/`trustd`，不含 `SecurityServer`）与窄化只读系统路径（含 `/etc/hosts`、`/etc/resolv.conf`，不含宿主 `/Library/Preferences`），禁用 `ipc-posix-shm*`（未启用无头浏览器时）及宿主会话/GUI/Spotlight 工具（`launchctl`/`open`/`osascript`/`pbpaste`/`pbcopy`/`mdfind`，钥匙串访问通过拒绝 `SecurityServer` 与 `Keychains` 目录封堵），拒绝非目标 `controlled_paths` 与宿主凭据目录（含 `file-test-existence`），对 `research` 仓与受控文档保护节只读保护并禁止其祖先目录 `file-write-unlink`（防父目录重命名与硬链接/克隆绕过）；网络对称 Linux 放开（`(allow network*)`），但 Unix Socket 外连默认拒绝，仅重开 `mDNSResponder`、沙箱内 relay socket 与本会话可写目录，同 UID 的 `l1.sock`/`l2.sock` 不可按路径拨入；`callAgent` 直接在宿主绑定单会话 IPv4 回环端口（`127.0.0.1:0`）并校验 128-bit 随机 `sessionToken`（未鉴权探测返回 `401` 且不中止 L2 会话）；`cmd/persona-asset-kernel` 的 `agent-relay` 入口在执行前施加软硬双降的 `RLIMIT_CORE=0`、`RLIMIT_FSIZE=1 GiB`、`RLIMIT_NOFILE=4096`。
- **受控对象固定与产物剥离**：`internal/repokernel/scope_darwin.go` 采用逐级 `O_DIRECTORY|O_NOFOLLOW`、`verifyPinnedParent` 与 `os.SameFile` 文件身份校验防止路径穿越、符号链接跟随与 ABA 替换；`harvestAgent` 同时剥离新增 ELF 与 Mach-O（含 32/64 位 universal fat binary）编译产物。
- **Unix Socket 长度与系统别名**：macOS `sockaddr_un.sun_path` 上限为 `104` B（且 `/tmp`、`/var`、`/etc` 会展开 8 B 为 `/private/*`），`ListenUnix` 在建目录前即按展开后长度拒绝超长路径，`worktree_agent` 的临时目录在 macOS 自动落于短路径 `/private/tmp` 并通过 `CLAUDE_CODE_TMPDIR` 隔离；BotMux L1 Seatbelt 额外封堵 `process-info*`（仅 `same-sandbox`）、`job-creation`、`lsopen`、全部隐藏目录与 `realSocketDir` 的 `file*`/`file-clone`/`file-link`/`file-test-existence`/祖先 `file-write-unlink`/Unix Socket/执行权限及 Spotlight/LaunchServices/AppleEvents Mach 服务，并兼容 `/var|/tmp|/etc -> /private/*` 系统根符号链接与 Homebrew 目录权限，同时仍 fail-closed 拒绝任意用户符号链接。

## 统计口径与复核边界

- 本文档所有工具名、配置键、错误码与测试断言均与当前仓内代码保持单测同步（`TestTransportContractMatchesManifestAndDesign` 与 `TestBotMuxPluginMatchesServerL1Tools`）。
- 隔离前提：BotMux L1 沙箱刻意保留宿主网络与同用户 IPC 以兼容外部 CLI；若环境存在其他可启动非沙箱进程的同用户 Socket，需显式加入 `controlled_credential_paths`。
- 平台差异说明：Linux `bwrap` 沙箱需宿主机支持非特权 user namespace；macOS 使用 `/usr/bin/sandbox-exec` Seatbelt 隔离，受操作系统能力约束仍存在五项已知边界——（1）无独立 PID namespace / `--die-with-parent`，脱离进程组（`setsid`）的孤儿进程不在 `kill(-pgid)` 回收范围内；（2）无 mount namespace，L2 进程可见真实 `cwd`（内核在轨迹采集层自动剥离 `WorkDir` 前缀并通过环境变量传递 `doc-check` 路径，不暴露给 L1）；（3）无定额 tmpfs，临时文件受 `RLIMIT_FSIZE` 约束并在会话结束后由 `forceRemoveAll` 回收；（4）纯 Go 1.23 下 Darwin 对象固定无内核 `/proc/self/fd` 锚定，相较 Linux 存在极窄的同机并发目录替换窗口（后续升级至 Go 1.24 `os.Root` 可进一步消除）；（5）仅在显式配置 `gates.browser_binary` 的写模式会话中会放行 `ipc-posix-shm*` 以支持无头 Chromium 运行。
- L2 网络边界：L2 处于内网合规域，共享宿主网络与回环（Linux `--share-net` 同时可达宿主网络命名空间内的 abstract Unix Socket）；硬边界是挂载/文件可见性、会话环境变量、`modelRelay` 模型白名单与 `OutboundRedactionGate`。任何把“来自 loopback”当作身份认证的宿主服务都需自行鉴权；`modelRelay` 不再拦截托管工具（`web_search`/`web_fetch`/远程 MCP）。
