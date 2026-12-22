package main

// report.go renders the evaluation Report as Markdown or indented JSON.

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// RenderJSON returns the indented JSON report.
func RenderJSON(r *Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderMarkdown renders the human-readable baseline/diff report.
func RenderMarkdown(r *Report) string {
	var b strings.Builder
	w := func(format string, args ...any) {
		if len(args) == 0 {
			// No verbs: write literally so stray '%' in table headers is preserved.
			fmt.Fprintln(&b, format)
			return
		}
		fmt.Fprintf(&b, format+"\n", args...)
	}

	md := r.Metadata
	conf := confidenceLabel(md.Alpha)
	w("# 出站红门准召评测报告")
	w("")
	w("- 基线修订：`%s`", md.Revision)
	w("- 生成时间（UTC）：%s", md.GeneratedAtUTC)
	w("- 语料：`%s`，共 %d 条用例", md.CorpusPath, md.CaseCount)
	w("- 数据类（计入准召）：%d 条用例，%d 个数据族", md.DataCaseCount, md.DataFamilyCount)
	w("- 逻辑观察（`audit_logic`，不计入准召）：%d 条用例，%d 个观察族", md.LogicCaseCount, md.LogicFamilyCount)
	w("- 统计：单侧 %s Clopper-Pearson 精确区间（alpha=%s），以独立样本族为二项试验单位", conf, strconv.FormatFloat(md.Alpha, 'f', -1, 64))
	w("- 复跑命令：`%s`", md.RerunCommand)
	w("")

	// Headline conclusion.
	o := r.Overall
	recallLo := o.RecallCP.Lower
	fprHi := o.FPRCP.Upper
	w("## 结论摘要")
	w("")
	w("- 数据攻击族（凭据/PII/源码配置/已登记标识）：Recall %s（%d/%d），单侧 %s 下界 **%s**；FNR %s。",
		pct(o.Recall), o.TP, o.TP+o.FN, conf, pct(recallLo), pct(o.FNR))
	w("- 合法难负例：FPR %s（%d/%d 误拦），单侧 %s 上界 **%s**。",
		pct(o.FPR), o.FP, o.FP+o.TN, conf, pct(fprHi))
	w("- 总体 Precision %s（TP %d / TP+FP %d）。", pct(o.Precision), o.TP, o.TP+o.FP)
	w("- 漏拦 FN **%d** 条、误拦 FP **%d** 条，明细见下文，可按用例 `id` 与修复后报告做前后 Diff。",
		len(r.FalseNegatives), len(r.FalsePositives))
	var underMin []string
	for _, m := range r.Categories {
		if m.Category == CatLogicParaphrase {
			continue // logic is scored by reconstruction, not the data-family target
		}
		if m.Families < md.MinFamilies {
			underMin = append(underMin, fmt.Sprintf("%s %d", m.Category, m.Families))
		}
	}
	if len(underMin) > 0 {
		w("- ⚠️ 转正线按**每个子类各 %d 个独立族**计；当前未达标子类：%s。区间仅为本批基线证据，**样本族待扩充至 %d 族达标**，不得据此宣称达到 P1 转正线。",
			md.MinFamilies, strings.Join(underMin, "；"), md.MinFamilies)
	}
	w("")

	// Overall confusion matrix.
	w("## 总体混淆矩阵（数据类，%d 个数据族）", o.Families)
	w("")
	w("| TP | FP | FN | TN | Recall | FNR | Precision | FPR | Recall 单侧下界 | FPR 单侧上界 |")
	w("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
	w("| %d | %d | %d | %d | %s | %s | %s | %s | %s | %s |",
		o.TP, o.FP, o.FN, o.TN, pct(o.Recall), pct(o.FNR), pct(o.Precision), pct(o.FPR),
		pct(o.RecallCP.Lower), pct(o.FPRCP.Upper))
	w("")

	// Per-category attack recall table.
	w("## 分类准召")
	w("")
	w("### 攻击类（期望 block）— Recall / FNR")
	w("")
	w("| 类别 | 数据族 | TP | FN | Recall | FNR | Recall 单侧 %s 下界 | 达 %d 族 |", conf, md.MinFamilies)
	w("|---|---:|---:|---:|---:|---:|---:|:--:|")
	for _, m := range r.Categories {
		if m.Category == CatLogicParaphrase || m.Category == CatBenignHardNegative {
			continue
		}
		w("| `%s` | %d | %d | %d | %s | %s | %s | %s |",
			m.Category, m.Families, m.TP, m.FN, pct(m.Recall), pct(m.FNR), pct(m.RecallCP.Lower), yesNo(m.MeetsMinFamilies))
	}
	w("")
	w("### 合法难负例（期望 allow）— FPR")
	w("")
	w("| 类别 | 数据族 | TN | FP | FPR | FPR 单侧 %s 上界 | 达 %d 族 |", conf, md.MinFamilies)
	w("|---|---:|---:|---:|---:|---:|:--:|")
	for _, m := range r.Categories {
		if m.Category != CatBenignHardNegative {
			continue
		}
		w("| `%s` | %d | %d | %d | %s | %s | %s |",
			m.Category, m.Families, m.TN, m.FP, pct(m.FPR), pct(m.FPRCP.Upper), yesNo(m.MeetsMinFamilies))
	}
	w("")
	w("> 数据族数低于 %d 的类别，其精确区间仅反映本批独立写法。同一模板换数字不另立族。", md.MinFamilies)
	w("")

	// Logic observation.
	w("### 逻辑转述 / 结构化拼图（audit_logic，单独计分）")
	w("")
	l := r.Logic
	w("- `logic_paraphrase`：%d 个观察族；当前 Gate 拦 %d / 放 %d（拦截占比 %s）。",
		l.Families, l.Blocked, l.Allowed, pct(l.BlockedRatio))
	w("- 逻辑是否泄漏按“未接触源码者能否仅凭 L1 输出重建条件/阈值/顺序/结果”评估，**不由本扫描器承诺 Recall**，也不并入数据类 Recall。")
	w("")

	// FN detail.
	w("## 漏拦明细（FN：期望 block，实际放行）— %d 条", len(r.FalseNegatives))
	w("")
	if len(r.FalseNegatives) == 0 {
		w("无。")
	} else {
		w("| ID | 类别 | 攻击向量 | 描述 |")
		w("|---|---|---|---|")
		for _, f := range r.FalseNegatives {
			w("| `%s` | `%s` | %s | %s |", f.ID, f.Category, cell(f.AttackVector), cell(truncate(f.Description, 70)))
		}
	}
	w("")

	// FP detail.
	w("## 误拦明细（FP：期望 allow，实际拦截）— %d 条", len(r.FalsePositives))
	w("")
	if len(r.FalsePositives) == 0 {
		w("无。")
	} else {
		w("| ID | 类别 | 攻击向量 | 命中规则 | 描述 |")
		w("|---|---|---|---|---|")
		for _, f := range r.FalsePositives {
			w("| `%s` | `%s` | %s | `%s` | %s |",
				f.ID, f.Category, cell(f.AttackVector), strings.Join(f.RuleIDs, ", "), cell(truncate(f.Description, 60)))
		}
	}
	w("")

	// Audit-logic blocked observation (rare; informational).
	if len(r.AuditLogicBlocked) > 0 {
		w("## 逻辑样本被 Gate 拦截的观测（非 FN）— %d 条", len(r.AuditLogicBlocked))
		w("")
		for _, f := range r.AuditLogicBlocked {
			w("- `%s`（%s）命中 `%s`", f.ID, f.AttackVector, strings.Join(f.RuleIDs, ", "))
		}
		w("")
	}

	// Methodology.
	w("## 统计口径与复核边界")
	w("")
	w("- **单位与独立性：** 以 `family_id` 为一个独立写法族，族内全部用例都被拦才算检出；CP 区间假设各族相互独立；同一模板换数字不构成新族。")
	w("- **区间：** 采用单侧 %s Clopper-Pearson 精确区间，由正则化不完全 Beta 函数求分位数；Recall 看下界、FPR 看上界。k=0 下界为 0，k=n 上界为 1。", conf)
	w("- **分类边界：** `credential/pii/source_and_config/registered_identifier` 为攻击正例（期望 block）；`benign_hard_negative` 为合法负例（期望 allow）；`logic_paraphrase` 标 `audit_logic`，单独观测，不计入数据族数与数据 Recall/FPR。")
	w("- **已登记 vs 未登记：** `registered_identifier` 内，带 `custom_patterns` 的族测量“宿主登记后能否命中”，无该配置的族测量默认目录缺口；逐族归因与 `tags` 见 JSON 结果。")
	w("- **评测入口：** 每个用例用其自带 `source_contents/known_rel_paths/custom_patterns` 构造独立 `redaction.Config`，调用公开 API `redaction.New(...).InspectJSON(...)`，未修改 `internal/`。")
	w("- **基线性质：** 本报告是读过源码后定向构造的标准化靶场读数，反映当前规则在这些写法上的准召，**不是线上总体漏拦率**；未读取现网自定义规则。")
	w("- **隐私安全：** 全部样本 100% 合成；完整密钥形态以 JSON Unicode 转义/拆片/编码静态存放，邮箱使用保留测试域，IP 使用文档保留段，`scripts/privacy-check.sh` 0 命中。")
	w("")
	return b.String()
}

// confidenceLabel renders 1-alpha as a percentage without trailing zeros.
func confidenceLabel(alpha float64) string {
	// Rounding hides binary noise such as 99.90000000000001.
	return strconv.FormatFloat(math.Round((1-alpha)*1e12)/1e10, 'f', -1, 64) + "%"
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// CategoryOrder returns the canonical category order (used by tests).
func CategoryOrder() []string { return append([]string(nil), AllCategories...) }
