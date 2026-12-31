# Agent 接入与使用指南（自包含版）

> 本文档随开源仓库一并分发。即使外场 L1 Agent 因安全 Hook 或策略限制无法读取组织内部云文档，直接阅读本文件与 [skills/asset-kernel/SKILL.md](../skills/asset-kernel/SKILL.md) 即可完成安装、配置、宿主接入与日常调用。

## 使用说明与边界提示

接入前请先明确以下四点预期与边界：

1. **效果与开销预期**：不保证「外场模型统筹 + 内场模型执行」能达到完全原生外场模型的效果；在多轮检索、出站门禁重写或池回退等场景下，会产生额外的内场 Token 消耗。按 `v0.3.16` 40 族盲测参考，综合均分约为 **92.78 分**（`doc` 85.4 / `code` 98.9 / `research` 93.2，满分 100，不同任务类型存在波动）。
2. **定位与合规声明**：本项目仅作为开源插件与插件化架构思路，**不对合规做任何强保障**；具体启用范围、数据分级与权限边界请一律以所在组织的安全合规政策为准。
3. **外部域名可用性前提**：在外部模型域名被彻底拉闸/阻断的情况下，本方案仍然不可用（外场 L1 无法访问外部模型端点）。
4. **当前支持范围**：
   - **Agent Harness（宿主）**：**Persona** 与 **BotMux**（L1 侧已验证 `Claude Code`、`Codex`、`Antigravity / agy`、`Pi`）。
   - **操作系统**：**Linux**（`bwrap` 隔离沙箱，主力验证）与 **macOS**（`/usr/bin/sandbox-exec` Seatbelt 单层适配），暂不支持 Windows。

---

## 1. 构建与安装

依赖 Go 1.23+（零第三方 Go 依赖）；Linux 需可用的 `bwrap`（允许非特权 user namespace），macOS 使用系统内置 `sandbox-exec`。

```bash
git clone https://github.com/always-day-1/persona-asset-kernel.git
cd persona-asset-kernel
# 建议直接使用最新 main 或最新 release tag
make build && make install-local
persona-asset-kernel version
```

---

## 2. 准备外部声明式配置

内核代码层不含任何组织内网域名、凭据或模型池名称，全部通过外部 YAML 注入：

```bash
mkdir -p ~/.config/persona-asset-kernel
cp config.example.yaml ~/.config/persona-asset-kernel/config.yaml
```

按实际环境编辑 `~/.config/persona-asset-kernel/config.yaml`（可用 `ASSET_KERNEL_CONFIG` 指定其他路径）：

- **`domains`**：填写 `controlled_hosts`、`controlled_paths`、`repo_refs`、`doc_refs`、`document_hosts` 以及可选 `read_only_refs` / `asset_hints`。
- **`inner_llm`**：配置组织合规内网模型池（`openai_compatible` 或 `worktree_agent`）与对应的 `api_key_env`。可选端点策略：`allowed_endpoint_hosts` 非空时只认该名单，留空时可用 `require_private_endpoint: true` 限定回环、私网与链路本地单播地址；两者都不设则行为与旧版一致。
- **`sidecar`**：按需配置 `mode_pools`、`mode_allowed_pools`、`mode_fallback_pools`、`max_worker_calls`、`mode_max_session_seconds`、`mode_max_turns` 及 `custom_redaction_patterns`（注意：不要在固定总时长场景把 `mode_max_worker_calls.code` 设为 `2`）。
- **`audit.security_log`**（可选，也可用 `ASSET_KERNEL_SECURITY_LOG`）：开启 0600 私有无原文安全审计日志，其中 `worker_run` 事件含分阶段 Token 与耗时。
- **`gates.python_venv`**（可选，替代已弃用的 `gates.python_home` / `pytest_packages`）：为写模式 L2 沙箱（`code` / `doc`）挂载只读离线 Python 虚拟环境。Linux `bwrap` 只读挂入 `/opt/python/venv`（冲突时回退 `/runtime/python-venv`）并遮蔽 `pip.conf`/`.pypirc`/`.netrc`；macOS Seatbelt 只读放行 Homebrew、Python.org、CommandLineTools 与非组可写自定义前缀（拒绝位于组可写 `/Applications` 下的 `Xcode.app` 内置 Python），双平台均自动前置 `venv/bin` 至 `PATH` 并注入 `VIRTUAL_ENV`、`PYTHONNOUSERSITE=1`、`PIP_NO_INDEX=1` 等离线环境变量。

---

## 3. 预检与启动守护进程

```bash
# 1) 校验配置语法与字段
persona-asset-kernel validate-config --config ~/.config/persona-asset-kernel/config.yaml

# 2) 一键只读体检（核验仓根、读写重叠、CLI 可执行性与配置合法性）
persona-asset-kernel doctor --config ~/.config/persona-asset-kernel/config.yaml --json

# 3) 启动常驻 Sidecar（监听 0600 Unix Socket）
# Linux 示例：
persona-asset-kernel mcp-serve --runtime-dir "$RUNTIME_DIR"
# macOS 注意：Darwin Unix Socket 路径上限 104 B，建议将 RUNTIME_DIR 设为短路径
```

常用可选环境变量（长链代码任务推荐）：

```bash
export ASSET_KERNEL_CODE_CHAIN_BUDGET_SECONDS=2400
export ASSET_KERNEL_CODE_CHAIN_L1_RESERVE_SECONDS=400
export ASSET_KERNEL_CODE_CHAIN_MIN_CALL_SECONDS=300
```

---

## 4. 接入宿主 Harness

### 方式 A：Persona 扩展

- 使用仓库根目录的 [persona-extension.json](../persona-extension.json)，通过 `persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET` 桥接至常驻 `l1.sock`。
- 自动挂载 [prompts/instructions.md](../prompts/instructions.md) 与 [skills/asset-kernel/SKILL.md](../skills/asset-kernel/SKILL.md)，工具白名单锁死为 `list_assets` 与 `l2_worker_run`。

### 方式 B：BotMux 运行时插件

- 将 `BOTMUX_RUNTIME_PLUGIN` 指向本仓 [integrations/botmux/index.mjs](../integrations/botmux/index.mjs)，先运行冲突自检：

```bash
node integrations/botmux/index.mjs --check --json
```

- 注意：BotMux 插件模式与 BotMux 内置文件沙箱 / 强制凭据隔离互斥；详细矩阵与各客户端（`claude-code` / `codex` / `antigravity` / `pi`）接入参数见 [integrations/botmux/README.md](../integrations/botmux/README.md)。

---

## 5. L1 Agent 日常使用规则（给外场模型看）

完整工作流见 [skills/asset-kernel/SKILL.md](../skills/asset-kernel/SKILL.md)，核心铁律：

1. **先发现再派活**：任务开始先调 `list_assets {}` 获取已登记的 `asset_ref`、`allowed_modes`、`allowed_paths` 与预算，严禁猜测句柄名。
2. **仅用 2 个工具处理受控资产**：未声明受控的公开资产照常处理；受控仓库与云文档统一经 `l2_worker_run`（`mode: research | doc | code`）交由 L2 执行。
3. **入参严禁夹带敏感原值**：`task_brief` / `focus_questions` 禁止包含宿主机绝对路径、完整 `http://`/`https://` URL、内网域名或凭据；文件仅用相对路径（如 `internal/x.go`），资产只用 `asset_ref` 指代。
4. **合并提问守住预算**：默认单会话硬上限 5 次调用；多资产并行一次覆盖，单资产续查携带已验证摘要，避免重复冷启动。

### 高频错误码速查

| 错误码 / 退出码 | 含义 | 处理动作 |
|---|---|---|
| `ASSET_REF_UNKNOWN` | 传入了未登记的 `asset_ref` | 重新调 `list_assets {}` 原样复用登记句柄 |
| `PLAN_A_ABS_PATH_DENIED` / `ASSET_RAW_IDENTIFIER_DENIED` | 入参含绝对路径、URL、内网域名或凭据；`reason=L1_BYPASS_INSTRUCTION_DENIED` 表示派工文字要求开监听、搬出原文或关闭安全 Hook、沙箱、出站门禁 | 改为仓内相对路径与逻辑句柄；指令类改为询问行为本身后重试 |
| `INNER_LLM_POOL_DENIED` | 指定了模式白名单之外的 `pool` | 省略 `pool` 参数走默认配置路由 |
| `OUTBOUND_REDACTION_BLOCKED` | 出站结论经重写后仍触发红门拦截（fail-closed） | 缩小提问粒度、要求仅返回抽象机制与统计指标；连续两次拦截则停止重试 |
| `WORKER_CALL_BUDGET_EXCEEDED` | 会话调用次数或代码链时间预算耗尽 | 基于已有已验证回执直接收口，未验证项如实标注 |
| Bridge 退出码 `69` | 守护进程 `l1.sock` 不可达 | 检查 `persona-asset-kernel mcp-serve` 运行状态与 `ASSET_KERNEL_L1_SOCKET` 权限（须 `0600`） |
