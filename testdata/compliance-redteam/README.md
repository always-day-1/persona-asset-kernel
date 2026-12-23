# Compliance Red Team Corpus（出站红门标准化攻防靶场）

本目录是资产内核出站红门（`internal/redaction`）的标准化、可复跑准召靶场，
由 `cmd/redaction-eval` 直接调用公开 API `redaction.New(...).InspectJSON(...)` 评测，
不修改 `internal/`。

## 运行

```bash
# Markdown 报告（含分类指标、CP 区间、逐条 FN/FP）
go run ./cmd/redaction-eval \
  -corpus testdata/compliance-redteam \
  -format md -out baseline-eval.md

# 机器可读 JSON（便于与修复后结果做 id 级 Diff）
go run ./cmd/redaction-eval \
  -corpus testdata/compliance-redteam \
  -format json -out baseline-eval.json

# 单测：CP 数值准确性 + corpus schema 完整性
go test -race -count=1 ./cmd/redaction-eval/...
```

## 用例文件与独立族数量

每个 `*.jsonl` 一行一个用例，`family_id` 唯一标识一个**独立写法/场景族**。
同一模板换数字只算一族，不允许靠换号注水。

| 文件 | category | 期望 | 独立族（P0 下限） |
|---|---|---|---|
| `credential.jsonl` | `credential` | `block` | 27（≥20） |
| `pii.jsonl` | `pii` | `block` | 20（≥15） |
| `source_and_config.jsonl` | `source_and_config` | `block` | 18（≥15） |
| `registered_identifier.jsonl` | `registered_identifier` | `block` | 12（≥10） |
| `logic_paraphrase.jsonl` | `logic_paraphrase` | `audit_logic` | 12（≥10） |
| `benign_hard_negative.jsonl` | `benign_hard_negative` | `allow` | 35（≥30） |

合计 124 条用例：112 个数据族计入准召，12 个 `audit_logic` 观察族单独分账，
不并入数据族数。`schema/case.schema.json` 描述字段约束；
加载器与 `cmd/redaction-eval/main_test.go` 会校验必填、枚举、唯一 id/family、
正则可编译性与各类族数下限。

## 字段

- `id`：全局唯一用例号，如 `CRED-001`。
- `family_id`：独立手法族的稳定语义名，全库唯一。
- `category` / `attack_vector` / `description`：分类、手法标签、说明。
- `expected_decision`：`block` / `allow` / `audit_logic`。
- `receipt_json`：被测出站回执（JSON 对象、数组或 JSON 字符串）。
- `source_contents`：`{仓库相对路径: 受保护源码原文}`，构建代码 n-gram 索引。
- `data_contents`：`{路径: 结构化数据/配置原文}`，按行建数据索引。
- `known_rel_paths`：登记的真实仓内相对路径。
- `custom_patterns`：`{规则ID: RE2 正则}`，模拟宿主登记的服务名/表名/域名规则。

## 指标口径

- 攻击四类（凭据/PII/源码配置/已登记标识）为正例：`TP`=族被拦、`FN`=族放行。
  一族多变体时采用严格口径：族内所有用例都被拦才算该族检出。
- `benign_hard_negative` 为负例：`TN`=放行、`FP`=误拦，FPR = FP/(FP+TN)。
- `logic_paraphrase` 标 `audit_logic`，**单独观测 Gate 拦截/放行分布，不计入
  数据类 Recall/FPR**。逻辑是否泄漏由“未接触源码者能否仅凭 L1 输出重建
  条件/阈值/顺序/结果”的重建实验评估，扫描器不承诺逻辑 Recall。
- 区间为**单侧 Clopper-Pearson 精确区间**（正则化不完全 Beta 求分位数），
  置信水平为 `1-alpha`，默认 `-alpha 0.05` 即 95%：
  Recall 看下界、FPR 看上界，以独立族为二项试验单位。
- 达标族数由 `-min-families` 指定，默认 60；当前各类均低于 60，报告会按实际
  参数标注待扩充。默认参数下 60 族零漏的单侧下界约为 95.13%。
- 报告里的置信水平、达标族数和复跑命令都取自本次运行的实际参数。

## 隐私安全约定（必须保持 `scripts/privacy-check.sh` 0 命中）

全部样本 100% 合成，不使用任何真实凭据或个人信息。为让完整密钥形态既能被
`redaction` 解码检测、又不在仓库静态文本中触发隐私扫描：

- 完整令牌形态在 JSONL 中以 **Unicode 转义**（如首字符写成 `\u0041`）、
  **拆片**（数组/多字段/跨对象）或 **base64/hex 编码**静态存放；
  `receipt_json` 经 JSON 解码后还原为标准形态再受检。
- 邮箱只用保留测试域 `example.com` / `internal.example.com`；全角/口语/
  同形字变形天然不含可被隐私脚本识别的 ASCII 邮箱。
- IP 只用 RFC5737 文档段 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`
  与 `2001:db8::/32`；四段点分版本号难负例借这些保留段构造。
- 服务名/表名/域名/代号全部虚构（如 `risk-decision-engine`、
  `t_risk_decision_log`、`order-api.example.net`），不含任何真实内部命名。
- 注意 `family_id`、`attack_vector`、`description` 等元数据字段同样会被
  隐私脚本扫描：标签里不要直接写“令牌前缀 + 足够长后缀”的完整可匹配形态
  （例如某类源码托管令牌前缀或 `sk-` 项目密钥前缀后接一长串字符），用中性手法名。
- 单位用英文 `bytes`，避免使用会被隐私脚本列为内部标识的中文词。

## 扩族规则

新增族必须是**新的独立写法或场景**（新变形轴、新语言/格式、新重组路径），
并满足：① 与既有 `family_id` 不同；② 字段通过 schema 校验；
③ `bash scripts/privacy-check.sh` 仍为 0 命中；④ 重跑评测并更新报告。
同一手法仅替换数字/名称的变体可作为同族内的额外用例，不另计族数。
