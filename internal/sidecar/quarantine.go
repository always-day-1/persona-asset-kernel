package sidecar

import (
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// quarantineGap is the fixed, content-free gap recorded on a quarantined run.
const quarantineGap = "部分发现因出站门禁无法安全改写已整条剔除，结论不完整；如需补齐，请用更窄的问题重新调用。"

// summaryQuarantinePlaceholder replaces a top-level summary that no rewrite
// could clear; it carries no information from the original.
const summaryQuarantinePlaceholder = "摘要未通过出站门禁，已由宿主替换为占位说明；请以 findings 与 gaps 为准。"

// summaryQuarantineGap is the fixed, content-free gap of a summary quarantine.
const summaryQuarantineGap = "摘要因出站门禁无法安全改写已整段替换为占位说明，结论不完整；请以通过门禁的 findings 为准，如需完整摘要请用更窄的问题重新调用。"

// quarantineRatioAllowed is the exact share bound of a quarantine: at most 30%
// of findings[] dropped, compared in integers (no float rounding can accept
// 1/3 or 2/6), and at least one finding left.
func quarantineRatioAllowed(dropped, total int) bool {
	remaining := total - dropped
	return dropped >= 1 && remaining >= 1 && dropped*10 <= total*3
}

// quarantineResult records one bounded monotonic quarantine attempt.
type quarantineResult struct {
	payload  map[string]any
	ok       bool
	deny     string
	reason   string
	total    int
	blocked  int
	verdict  redaction.Verdict
	attempts int
	// summaryOnly marks a quarantine that replaced the top-level summary
	// with summaryQuarantinePlaceholder instead of dropping findings.
	summaryOnly bool
	// tier is the closed gate_deny_tier of the verdict quarantined on.
	tier string
}

// findingIndexOf returns i when path is a leaf strictly inside findings[i].
func findingIndexOf(path string) (int, bool) {
	rest, ok := strings.CutPrefix(path, "findings[")
	if !ok {
		return 0, false
	}
	end := strings.IndexByte(rest, ']')
	if end <= 0 {
		return 0, false
	}
	idx, err := strconv.Atoi(rest[:end])
	if err != nil || idx < 0 {
		return 0, false
	}
	tail := rest[end+1:]
	// The finding object itself is a container: a hit there is an intra-item
	// cross-field recombination, never a single attributable leaf.
	if tail == "" || (tail[0] != '.' && tail[0] != '[') {
		return 0, false
	}
	return idx, true
}

// quarantineAdmission decides whether verdict may be resolved by dropping
// whole findings[] entries. It returns the blocked indexes or a closed deny
// reason. The red lines (credential category, cross-field or container
// attribution, root/summary) are checked over every violation before the mode
// and before anything is counted or removed, so their outcome never depends on
// where a hit sits; the MCP layer reports all of them as one identical
// QUARANTINE_NOT_ALLOWED envelope. Then: research mode only, no field outside
// findings[], and quarantineRatioAllowed.
func quarantineAdmission(mode string, draft map[string]any, verdict redaction.Verdict) (map[int]bool, int, string) {
	findings, _ := draft["findings"].([]any)
	total := len(findings)
	for _, v := range verdict.Violations {
		if v.Category == "credential" {
			return nil, total, mcp.GateDiagDenyCredential
		}
	}
	for _, v := range verdict.Violations {
		path := strings.TrimPrefix(strings.TrimSpace(v.FieldPath), "$.")
		switch {
		case path == "" || path == "$" || path == "summary" || strings.HasPrefix(path, "summary.") || strings.HasPrefix(path, "summary["):
			return nil, total, mcp.GateDiagDenyRootOrSummary
		case len(v.BoundaryFields) > 0:
			return nil, total, mcp.GateDiagDenyCrossField
		}
		if _, ok := findingIndexOf(path); !ok && (path == "findings" || strings.HasPrefix(path, "findings[")) {
			return nil, total, mcp.GateDiagDenyCrossField
		}
	}
	if mode != "research" {
		return nil, total, mcp.GateDiagDenyMode
	}
	for _, v := range verdict.Violations {
		if _, ok := findingIndexOf(strings.TrimPrefix(strings.TrimSpace(v.FieldPath), "$.")); !ok {
			return nil, total, mcp.GateDiagDenyOutsideFinding
		}
	}
	if total == 0 {
		return nil, 0, mcp.GateDiagDenyNoFindings
	}
	blocked := map[int]bool{}
	for _, v := range verdict.Violations {
		path := strings.TrimPrefix(strings.TrimSpace(v.FieldPath), "$.")
		idx, _ := findingIndexOf(path)
		if idx >= total {
			return nil, total, mcp.GateDiagDenyOutsideFinding
		}
		if _, leaf := getJSONFieldString(draft, path); !leaf {
			return nil, total, mcp.GateDiagDenyCrossField
		}
		blocked[idx] = true
	}
	if len(blocked) == 0 {
		return nil, total, mcp.GateDiagDenyOutsideFinding
	}
	if dropped := len(blocked); !quarantineRatioAllowed(dropped, total) {
		if total-dropped < 1 {
			return blocked, total, mcp.GateDiagDenyNoRemaining
		}
		return blocked, total, mcp.GateDiagDenyRatio
	}
	return blocked, total, ""
}

// quarantineFindings is the restricted monotonic degradation after every
// rewrite and repair failed. It re-inspects the draft in full, removes whole
// eligible findings (never a partial mask), renumbers coverage references,
// forces PARTIAL, records a content-free gap, and then re-runs the complete
// frozen gate plus the forwarded L1 predicate on the result. Any residual
// violation fails closed; there is no second quarantine round. inspect is the
// complete outbound verdict (inspectOutbound over the frozen gate in
// production) and runs on the whole draft before and the whole result after.
func quarantineFindings(inspect func(map[string]any) redaction.Verdict, mode string, draft map[string]any) quarantineResult {
	res := quarantineResult{reason: mcp.GateDiagReasonQuarantineDenied, tier: denyTierNone}
	if inspect == nil || draft == nil {
		res.deny = mcp.GateDiagDenyNoFindings
		return res
	}
	verdict := inspect(draft)
	res.attempts = 1
	res.verdict = verdict
	res.tier = gateDenyTier(verdict)
	if verdict.Passed {
		// Nothing to quarantine; the caller only reaches here on a block, so a
		// clean re-inspection is still treated as not eligible (fail closed).
		res.deny = mcp.GateDiagDenyNone
		return res
	}
	blocked, total, deny := quarantineAdmission(mode, draft, verdict)
	res.total = total
	res.blocked = len(blocked)
	if deny == mcp.GateDiagDenyRootOrSummary && summaryOnlyAdmissible(mode, draft, verdict) {
		return quarantineSummary(inspect, draft, res)
	}
	if deny != "" {
		res.deny = deny
		return res
	}
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		res.deny = mcp.GateDiagDenyCrossField
		return res
	}
	findings, _ := cloned["findings"].([]any)
	kept := make([]any, 0, len(findings)-len(blocked))
	renumber := make(map[int]int, len(findings))
	for i, item := range findings {
		if blocked[i] {
			continue
		}
		kept = append(kept, item)
		renumber[i+1] = len(kept)
	}
	cloned["findings"] = kept
	if coverage, ok := cloned["coverage"].([]any); ok {
		for _, entry := range coverage {
			m, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			ref := coerceEvidenceInt(m["finding"])
			if ref <= 0 {
				continue
			}
			if next, kept := renumber[ref]; kept {
				m["finding"] = next
				continue
			}
			delete(m, "finding")
			m["status"] = "unverified"
		}
	}
	switch strings.ToUpper(strings.TrimSpace(stringValue(cloned["status"]))) {
	case "FAILED", "BLOCKED", "ERROR":
	default:
		cloned["status"] = "PARTIAL"
	}
	appendPayloadGap(cloned, quarantineGap)

	recheck := inspect(cloned)
	res.attempts++
	res.verdict = recheck
	if !recheck.Passed {
		res.deny = mcp.GateDiagDenyNone
		res.reason = mcp.GateDiagReasonRecheckFailed
		return res
	}
	res.payload = cloned
	res.ok = true
	res.deny = mcp.GateDiagDenyNone
	return res
}

// summaryOnlyAdmissible is the narrow summary-only quarantine admission:
// research mode, every violation non-credential, without boundary fields and
// exactly at the top-level string summary, and at least one finding (all of
// which are then clean, since no violation sits in findings[]). Anything else
// keeps the root_or_summary deny.
func summaryOnlyAdmissible(mode string, draft map[string]any, verdict redaction.Verdict) bool {
	if mode != "research" || len(verdict.Violations) == 0 {
		return false
	}
	if _, ok := draft["summary"].(string); !ok {
		return false
	}
	if findings, _ := draft["findings"].([]any); len(findings) == 0 {
		return false
	}
	for _, v := range verdict.Violations {
		if v.Category == "credential" || len(v.BoundaryFields) > 0 ||
			strings.TrimPrefix(strings.TrimSpace(v.FieldPath), "$.") != "summary" {
			return false
		}
	}
	return true
}

// quarantineSummary replaces the summary with the fixed placeholder (no model
// call), forces PARTIAL, records the fixed gap and re-runs the complete
// outbound inspection; any residual violation fails closed.
func quarantineSummary(inspect func(map[string]any) redaction.Verdict, draft map[string]any, res quarantineResult) quarantineResult {
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		res.deny = mcp.GateDiagDenyRootOrSummary
		return res
	}
	cloned["summary"] = summaryQuarantinePlaceholder
	switch strings.ToUpper(strings.TrimSpace(stringValue(cloned["status"]))) {
	case "FAILED", "BLOCKED", "ERROR":
	default:
		cloned["status"] = "PARTIAL"
	}
	appendPayloadGap(cloned, summaryQuarantineGap)
	recheck := inspect(cloned)
	res.attempts++
	res.verdict = recheck
	if !recheck.Passed {
		res.deny = mcp.GateDiagDenyNone
		res.reason = mcp.GateDiagReasonRecheckFailed
		return res
	}
	res.payload = cloned
	res.ok = true
	res.summaryOnly = true
	res.deny = mcp.GateDiagDenyNone
	return res
}

// gateDiagnostic renders the raw diagnostic for a fail-closed verdict. The MCP
// layer rebuilds it through mcp.SanitizeGateDiagnostic before it reaches L1.
func gateDiagnostic(reason, deny string, verdict redaction.Verdict, total, blocked int) map[string]any {
	violations := make([]any, 0, len(verdict.Violations))
	restricted := false
	for _, v := range verdict.Violations {
		if v.Category == "credential" {
			restricted = true
		}
		violations = append(violations, map[string]any{
			"rule":       v.RuleID,
			"category":   v.Category,
			"field_path": v.FieldPath,
		})
	}
	return map[string]any{
		"reason":           reason,
		"quarantine":       deny,
		"violation_count":  len(verdict.Violations),
		"findings_total":   total,
		"findings_blocked": blocked,
		"restricted":       restricted,
		"violations":       violations,
	}
}

// L1GateDiagnostic exposes the content-free fail-closed diagnostic to the
// MCP error envelope. A nil diagnostic yields the plain blocked frame.
func (e *gateBlockedError) L1GateDiagnostic() map[string]any { return e.diag }
