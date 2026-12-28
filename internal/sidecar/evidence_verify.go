package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

// evidenceMaxFileBytes bounds one host line-count read. A larger file is
// reported blocked rather than partially counted.
const evidenceMaxFileBytes = 16 << 20

// evidenceMaxReadBytes bounds the bytes one verification pass may read for
// line counts; anchors beyond the budget are reported blocked.
const evidenceMaxReadBytes = 64 << 20

// evidenceMaxFindings bounds the findings one verification pass inspects;
// later entries are reported unverified.
const evidenceMaxFindings = 256

// evidenceLinesRX accepts line anchors such as 12, 12-30, L12-L30, 12–30, 12~30
// and comma-separated ranges. Anything else is left unverified, never guessed.
var evidenceLinesRX = regexp.MustCompile(`^[Ll]?(\d{1,7})(?:\s*[-–—~]\s*[Ll]?(\d{1,7}))?$`)

// evidencePathLineSuffix splits a trailing :12, :12-30, :12~30 or #L12-L30
// anchor from a path when no separate lines value was given.
var evidencePathLineSuffix = regexp.MustCompile(`^(.+?)(?::|#L)(\d{1,7}(?:\s*[-–—~]\s*L?\d{1,7})?)$`)

// evidenceP0Keys are the finding fields whose value may carry a P0 label.
var evidenceP0Keys = []string{"severity", "priority", "level"}

var p0LabelRX = regexp.MustCompile(`^(?i:p0)$`)

// provenanceIntegrity is the pure-integer host verdict over findings[].
type provenanceIntegrity struct {
	Findings        int `json:"findings"`
	Verified        int `json:"verified"`
	Refuted         int `json:"refuted"`
	Unverified      int `json:"unverified"`
	Blocked         int `json:"blocked"`
	VerifiedRevoked int `json:"verified_revoked"`
	P0Downgraded    int `json:"p0_downgraded"`
}

func (p *provenanceIntegrity) count(status string) {
	switch status {
	case mcp.EvidenceVerified:
		p.Verified++
	case mcp.EvidenceRefuted:
		p.Refuted++
	case mcp.EvidenceBlocked:
		p.Blocked++
	default:
		p.Unverified++
	}
}

// coverageTelemetry is the pure-integer view of the worker's coverage self
// report after host reconciliation.
//
// With a known question count each question is counted once, at the most
// conservative status its entries carry (unverified < partial < answered), so
// answered+partial+unverified never exceeds questions; entries whose q is
// missing or out of range are counted in InvalidQ instead (never folded into
// question 1), and MissingQ counts the questions in 1..questions that no
// entry with a valid q covers, so answered+partial+unverified+MissingQ ==
// questions.
type coverageTelemetry struct {
	Questions        int `json:"questions"`
	Answered         int `json:"answered"`
	Partial          int `json:"partial"`
	Unverified       int `json:"unverified"`
	AnsweredRevoked  int `json:"answered_revoked"`
	AnchoredVerified int `json:"anchored_verified"`
	InvalidQ         int `json:"invalid_q"`
	MissingQ         int `json:"missing_q"`
}

// anchorChecker resolves one finding to a closed host evidence status and,
// for refuted or blocked, a closed reason code (one of evidenceReasonCodes).
type anchorChecker func(finding map[string]any) (status, reason string)

// Closed reason codes for refuted and blocked anchors. They name the failed
// host check only and never carry a path, a line value or finding text.
const (
	reasonMissingInRoot     = "missing_in_root"
	reasonDirWithLines      = "dir_with_lines"
	reasonLineZero          = "line_zero"
	reasonLineInverted      = "line_inverted"
	reasonLineOutOfBounds   = "line_out_of_bounds"
	reasonUnknownSectionID  = "unknown_section_id"
	reasonUnknownBlockID    = "unknown_block_id"
	reasonUnregisteredRef   = "unregistered_source_ref"
	reasonNoRoot            = "no_root"
	reasonEncodedPath       = "encoded_path"
	reasonAbsolutePath      = "absolute_path"
	reasonParentTraversal   = "parent_traversal"
	reasonUnresolvable      = "unresolvable"
	reasonOutsideRoot       = "outside_root"
	reasonStatFailed        = "stat_failed"
	reasonNotRegular        = "not_regular"
	reasonFileTooLarge      = "file_too_large"
	reasonReadBudget        = "read_budget"
	reasonReadFailed        = "read_failed"
	reasonDocSnapshotAbsent = "doc_snapshot_missing"
	reasonInvalidStatus     = "invalid_status"
	reasonOther             = "other"
)

var evidenceReasonCodes = map[string]bool{
	reasonMissingInRoot: true, reasonDirWithLines: true, reasonLineZero: true,
	reasonLineInverted: true, reasonLineOutOfBounds: true, reasonUnknownSectionID: true,
	reasonUnknownBlockID: true, reasonUnregisteredRef: true, reasonNoRoot: true,
	reasonEncodedPath: true, reasonAbsolutePath: true, reasonParentTraversal: true,
	reasonUnresolvable: true, reasonOutsideRoot: true, reasonStatFailed: true,
	reasonNotRegular: true, reasonFileTooLarge: true, reasonReadBudget: true,
	reasonReadFailed: true, reasonDocSnapshotAbsent: true, reasonInvalidStatus: true,
}

// evidenceReport is what one verification pass produced. The reason maps are
// pure-integer histograms keyed by closed reason codes: refuted means the host
// positively disproved the anchor, blocked means the host could not or would
// not check it (it is never evidence of fabrication).
type evidenceReport struct {
	integrity      provenanceIntegrity
	coverage       coverageTelemetry
	statuses       []string
	refutedReasons map[string]int
	blockedReasons map[string]int
	// cleanUnverified counts findings asserting a clean result (sound, no
	// defect, no truncation) without a host-verified anchor; cleanRevoked
	// counts answered coverage entries downgraded for citing one.
	cleanUnverified int
	cleanRevoked    int
}

func countEvidenceReason(hist map[string]int, reason string) {
	if !evidenceReasonCodes[reason] {
		reason = reasonOther
	}
	hist[reason]++
}

// verifyFindingsMode applies the host verdict to every finding monotonically: it
// revokes a self-reported verified=true that the host could not confirm and
// downgrades a P0 label on any finding the host did not verify. It never adds
// text to a finding (an extra string between claims would perturb the gate's
// cross-object reconstruction join), never upgrades anything and never copies
// file content. Per-finding verdicts are returned index-aligned instead. The
// research-only clean-claim check runs after anchor statuses are known and
// before coverage is reconciled so a downgraded answer is counted once.
func verifyFindingsMode(payload map[string]any, check anchorChecker, questions int, cleanClaims bool) evidenceReport {
	rep := evidenceReport{refutedReasons: map[string]int{}, blockedReasons: map[string]int{}}
	findings, _ := payload["findings"].([]any)
	rep.statuses = make([]string, len(findings))
	for i, item := range findings {
		status, reason := mcp.EvidenceUnverified, ""
		finding, isObject := item.(map[string]any)
		if isObject && i < evidenceMaxFindings && check != nil {
			status, reason = check(finding)
		}
		if !mcp.ValidEvidenceStatus(status) {
			status, reason = mcp.EvidenceBlocked, reasonInvalidStatus
		}
		switch status {
		case mcp.EvidenceRefuted:
			countEvidenceReason(rep.refutedReasons, reason)
		case mcp.EvidenceBlocked:
			countEvidenceReason(rep.blockedReasons, reason)
		}
		rep.statuses[i] = status
		rep.integrity.Findings++
		rep.integrity.count(status)
		if !isObject || status == mcp.EvidenceVerified {
			continue
		}
		revoked := false
		if val, hasVerified := finding["verified"]; hasVerified {
			if claimed, isBool := val.(bool); (isBool && claimed) || (!isBool && claimsPositiveVerification(val)) {
				finding["verified"] = false
				revoked = true
			}
		}
		if stripUnverifiedClaimMarkers(finding) {
			revoked = true
		}
		if revoked {
			rep.integrity.VerifiedRevoked++
		}
		for _, key := range evidenceP0Keys {
			label, _ := finding[key].(string)
			if trimmed := strings.TrimSpace(label); p0LabelRX.MatchString(trimmed) {
				// Keep the caller's letter case: P0 -> P1, p0 -> p1.
				finding[key] = trimmed[:1] + "1"
				rep.integrity.P0Downgraded++
			}
		}
	}
	if cleanClaims {
		rep.cleanUnverified, rep.cleanRevoked = verifyCleanClaims(payload, rep.statuses)
	}
	rep.coverage = reconcileCoverage(payload, rep.statuses, questions)
	return rep
}

// cleanClaimRX matches a generic clean-result predicate; cleanNegationRX
// matches a negation immediately before it ("不健全", "not sound").
var (
	cleanClaimRX    = regexp.MustCompile(`健全|无缺陷|没有缺陷|无截断|未截断|已闭环|无问题|没有问题|无风险|(?i:\b(?:sound|safe|no (?:truncation|issues?|defects?|problems?)|not truncated|defect-free|issue-free)\b)`)
	cleanNegationRX = regexp.MustCompile(`(?:不|非|未|并非|(?i:\bnot|\bnever|\bno longer|\bun))\s*$`)
)

// hasCleanClaim reports whether any top-level string field of a finding
// asserts a clean result that is not itself negated.
func hasCleanClaim(finding map[string]any) bool {
	for _, v := range finding {
		text, ok := v.(string)
		if !ok {
			continue
		}
		for _, loc := range cleanClaimRX.FindAllStringIndex(text, -1) {
			if !cleanNegationRX.MatchString(text[:loc[0]]) {
				return true
			}
		}
	}
	return false
}

// verifyCleanClaims counts research findings that assert a clean result
// without a host-verified anchor, and downgrades every "answered" coverage
// entry citing one to "unverified": an unanchored "no defect" proves nothing.
func verifyCleanClaims(payload map[string]any, statuses []string) (unverified, revoked int) {
	findings, _ := payload["findings"].([]any)
	clean := map[int]bool{}
	for i, item := range findings {
		finding, ok := item.(map[string]any)
		if !ok || i >= len(statuses) || statuses[i] == mcp.EvidenceVerified || !hasCleanClaim(finding) {
			continue
		}
		clean[i+1] = true
		unverified++
	}
	if unverified == 0 {
		return 0, 0
	}
	coverage, _ := payload["coverage"].([]any)
	for _, entry := range coverage {
		m, ok := entry.(map[string]any)
		if !ok || !strings.EqualFold(strings.TrimSpace(stringValue(m["status"])), "answered") {
			continue
		}
		if clean[coerceEvidenceInt(m["finding"])] {
			m["status"] = "unverified"
			revoked++
		}
	}
	return unverified, revoked
}

// cleanClaimsGap is the fixed, content-free gap recorded when findings assert
// a clean result without host-verified evidence.
const cleanClaimsGap = "结论口径缺口：部分 finding 声称健全/无缺陷/无截断等干净结论，但宿主未能核实其锚点（宿主回执 clean_claims_unverified 计数大于 0），相关覆盖条目已降为 unverified；终稿不得将其作为已证实结论。"

var findingAnchorSafeKeys = map[string]bool{
	"path": true, "lines": true, "symbol": true,
	"sectionid": true, "blockid": true, "sourceref": true,
	"claim": true, "summary": true, "detail": true, "details": true,
	"evidence": true, "reason": true, "impact": true,
	"severity": true, "priority": true, "level": true,
	"category": true, "title": true, "description": true,
	"snippet": true, "recommendation": true, "fix": true,
	"file": true, "line": true, "id": true, "q": true, "question": true,
}

var (
	selfReportedVerifiedValRX = regexp.MustCompile(`(?i)\b(?:verified|confirmed|clean|passed|pass|valid|validated|proven|proved|attested|sound|safe|ok|true|yes|checked|host[_ -]?verified|host[_ -]?checked|anchor[_ -]?verified)\b|已验证|已核实|已确认|已证实|已通过|验证通过|核实通过|健全|无缺陷|无问题`)
	verifiedNegationRX        = regexp.MustCompile(`(?:不|非|未|并非|(?i:\bnot|\bnever|\bno longer|\bun))[\s_-]*$`)
)

var exactSelfReportedVerificationKeys = map[string]bool{
	"verified": true, "hostverified": true, "anchorverified": true, "isverified": true,
	"evidenceverified": true, "claimverified": true, "proofverified": true, "selfverified": true,
	"confirmed": true, "hostconfirmed": true, "anchorconfirmed": true, "isconfirmed": true,
	"proven": true, "hostproven": true, "anchorproven": true, "isproven": true,
	"attested": true, "hostattested": true, "anchorattested": true, "isattested": true,
	"validated": true, "hostvalidated": true, "anchorvalidated": true, "isvalidated": true,
	"checkpass": true, "checkpassed": true, "auditpass": true, "auditpassed": true,
	"hostok": true, "hostpass": true, "hostpassed": true, "hostconfirm": true,
	"hostvalid": true, "hostattest": true, "hostprove": true,
	"verifiedby": true, "confirmedby": true, "validatedby": true, "attestedby": true, "provenby": true,
	"hostverifiedby": true, "anchorverifiedby": true,
}

func isExemptBusinessOrNegatedKey(name string) bool {
	if findingAnchorSafeKeys[name] {
		return true
	}
	for _, prefix := range []string{
		"unverified", "nonverified", "notverified", "unconfirmed", "invalid",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	for _, suffix := range []string{
		"count", "cost", "ms", "time", "duration", "rate", "ratio",
		"size", "len", "bytes", "tokens", "num", "total",
		"id", "url", "path", "name", "code",
	} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func isSelfReportedVerificationKey(name string) bool {
	if isExemptBusinessOrNegatedKey(name) {
		return false
	}
	return exactSelfReportedVerificationKeys[name]
}

func isSelfReportedStatusKey(name string) bool {
	if isExemptBusinessOrNegatedKey(name) {
		return false
	}
	switch name {
	case "status", "state", "verdict", "result", "check", "proof",
		"verification", "verify", "validation", "confirmation", "attestation":
		return true
	}
	for _, suffix := range []string{"status", "verdict", "result", "state", "check"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func stringClaimsPositiveVerification(t string) bool {
	for _, loc := range selfReportedVerifiedValRX.FindAllStringIndex(t, -1) {
		if !verifiedNegationRX.MatchString(t[:loc[0]]) {
			return true
		}
	}
	return false
}

// claimsPositiveVerification reports whether v asserts positive verification.
// Numeric values (int/int64/float64/json.Number) are NEVER treated as positive
// verification assertions; maps/slices are walked iteratively and return true
// only when they contain a positive verification assertion.
func claimsPositiveVerification(v any) bool {
	stack := []any{v}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch t := cur.(type) {
		case bool:
			if t {
				return true
			}
		case string:
			if stringClaimsPositiveVerification(t) {
				return true
			}
		case map[string]any:
			for _, child := range t {
				stack = append(stack, child)
			}
		case []any:
			for _, child := range t {
				stack = append(stack, child)
			}
		}
	}
	return false
}

func sliceContainsContainer(items []any) bool {
	for _, item := range items {
		switch item.(type) {
		case map[string]any, []any:
			return true
		}
	}
	return false
}

type stripStackFrame struct {
	depth        int
	isMap        bool
	m            map[string]any
	s            []any
	wasNonEmpty  bool
	entered      bool
	stripped     bool
	positive     bool
	parentFrame  int
	parentKey    string
	parentIdx    int
	dropChildIdx map[int]bool
}

// stripUnverifiedClaimMarkers iteratively removes model-supplied verification
// verdict markers from an unverified/refuted/blocked finding across arbitrary
// JSON nesting depth (no depth cutoff, no recursion stack overflow), preserving
// top-level canonical "verified": false plus legitimate anchor, business and
// descriptive fields, and pruning parent containers that become empty solely
// because markers were stripped.
func stripUnverifiedClaimMarkers(finding map[string]any) bool {
	if finding == nil {
		return false
	}
	stack := []*stripStackFrame{{
		depth:       0,
		isMap:       true,
		m:           finding,
		wasNonEmpty: len(finding) > 0,
		parentFrame: -1,
	}}
	for len(stack) > 0 {
		curIdx := len(stack) - 1
		f := stack[curIdx]
		if !f.entered {
			f.entered = true
			if f.isMap {
				for key, val := range f.m {
					if f.depth == 0 && key == "verified" {
						if b, ok := val.(bool); ok && !b {
							continue
						}
					}
					name := hostKeyName(key)
					if isSelfReportedVerificationKey(name) {
						if claimsPositiveVerification(val) {
							f.positive = true
						}
						delete(f.m, key)
						f.stripped = true
						continue
					}
					if isSelfReportedStatusKey(name) {
						switch typed := val.(type) {
						case map[string]any:
							// Descend so legitimate sibling business fields survive
							// while nested positive assertions are stripped.
						case []any:
							if !sliceContainsContainer(typed) && claimsPositiveVerification(typed) {
								delete(f.m, key)
								f.stripped = true
								f.positive = true
								continue
							}
						default:
							if claimsPositiveVerification(val) {
								delete(f.m, key)
								f.stripped = true
								f.positive = true
								continue
							}
						}
					}
					switch nested := val.(type) {
					case map[string]any:
						stack = append(stack, &stripStackFrame{
							depth:       f.depth + 1,
							isMap:       true,
							m:           nested,
							wasNonEmpty: len(nested) > 0,
							parentFrame: curIdx,
							parentKey:   key,
						})
					case []any:
						if len(nested) > 0 {
							stack = append(stack, &stripStackFrame{
								depth:       f.depth + 1,
								isMap:       false,
								s:           nested,
								wasNonEmpty: true,
								parentFrame: curIdx,
								parentKey:   key,
							})
						}
					}
				}
			} else {
				for i, item := range f.s {
					switch nested := item.(type) {
					case map[string]any:
						stack = append(stack, &stripStackFrame{
							depth:       f.depth + 1,
							isMap:       true,
							m:           nested,
							wasNonEmpty: len(nested) > 0,
							parentFrame: curIdx,
							parentIdx:   i,
						})
					case []any:
						if len(nested) > 0 {
							stack = append(stack, &stripStackFrame{
								depth:       f.depth + 1,
								isMap:       false,
								s:           nested,
								wasNonEmpty: true,
								parentFrame: curIdx,
								parentIdx:   i,
							})
						}
					}
				}
			}
			continue
		}

		// Post-order: all descendants of f have completed.
		stack = stack[:curIdx]
		if !f.isMap && len(f.dropChildIdx) > 0 {
			next := make([]any, 0, len(f.s)-len(f.dropChildIdx))
			for i, item := range f.s {
				if !f.dropChildIdx[i] {
					next = append(next, item)
				}
			}
			f.s = next
		}
		if f.parentFrame < 0 {
			return f.positive
		}
		pf := stack[f.parentFrame]
		if f.positive {
			pf.positive = true
		}
		if !f.stripped {
			continue
		}
		pf.stripped = true
		if f.isMap {
			emptied := f.wasNonEmpty && len(f.m) == 0
			if pf.isMap {
				if emptied {
					delete(pf.m, f.parentKey)
				}
			} else if emptied {
				if pf.dropChildIdx == nil {
					pf.dropChildIdx = map[int]bool{}
				}
				pf.dropChildIdx[f.parentIdx] = true
			}
		} else {
			emptied := f.wasNonEmpty && len(f.s) == 0
			if pf.isMap {
				if emptied {
					delete(pf.m, f.parentKey)
				} else {
					pf.m[f.parentKey] = f.s
				}
			} else {
				if emptied {
					if pf.dropChildIdx == nil {
						pf.dropChildIdx = map[int]bool{}
					}
					pf.dropChildIdx[f.parentIdx] = true
				} else {
					pf.s[f.parentIdx] = f.s
				}
			}
		}
	}
	return false
}

// reconcileCoverage downgrades an "answered" self-report whose cited finding
// the host refuted or blocked, and counts the result. Unanchored answers keep
// their status: coverage stays a routing hint, never machine proof. With a
// known question count the entries are merged per question index q (see
// coverageTelemetry); without one every entry is counted as before.
func reconcileCoverage(payload map[string]any, statuses []string, questions int) coverageTelemetry {
	tel := coverageTelemetry{Questions: questions}
	coverage, _ := payload["coverage"].([]any)
	// Per question: the most conservative rank seen, and whether every
	// answered entry at that rank cites a host-verified finding.
	rank := map[int]int{}
	anchored := map[int]bool{}
	for _, entry := range coverage {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(stringValue(m["status"])))
		ref := coerceEvidenceInt(m["finding"])
		hostStatus := ""
		if ref >= 1 && ref <= len(statuses) {
			hostStatus = statuses[ref-1]
		}
		if status == "answered" && (hostStatus == mcp.EvidenceRefuted || hostStatus == mcp.EvidenceBlocked) {
			m["status"] = "unverified"
			status = "unverified"
			tel.AnsweredRevoked++
		}
		r := coverageRank(status)
		if questions <= 0 {
			tel.addCoverage(r, hostStatus == mcp.EvidenceVerified)
			continue
		}
		q := coerceEvidenceInt(m["q"])
		if q <= 0 {
			q = coerceEvidenceInt(m["question"])
		}
		if q < 1 || q > questions {
			tel.InvalidQ++
			continue
		}
		verified := hostStatus == mcp.EvidenceVerified
		switch prev, seen := rank[q]; {
		case !seen || r < prev:
			rank[q], anchored[q] = r, verified
		case r == prev:
			anchored[q] = anchored[q] && verified
		}
	}
	for q, r := range rank {
		tel.addCoverage(r, anchored[q])
	}
	if questions > 0 {
		tel.MissingQ = questions - len(rank)
	}
	return tel
}

// coverageMissingGap is the fixed, content-free gap recorded when a worker
// reported OK while some focus questions carry no valid coverage entry.
const coverageMissingGap = "覆盖缺口：部分 focus_questions 没有合法的逐题 coverage 条目（宿主回执 missing_q 计数大于 0），宿主已将自报 OK 降为 PARTIAL；终稿须对缺失题号逐项补查或标为缺口。"

// reconcileCoverageStatus downgrades a self-reported OK to PARTIAL when the
// host counted questions without a valid coverage entry. It never touches
// coverage entries themselves: a real gap is never rewritten as answered.
func reconcileCoverageStatus(payload map[string]any, tel coverageTelemetry) {
	if tel.Questions <= 0 || tel.MissingQ <= 0 {
		return
	}
	reported, _ := payload["status"].(string)
	if !strings.EqualFold(strings.TrimSpace(reported), "OK") {
		return
	}
	payload["status"] = "PARTIAL"
	appendPayloadGap(payload, coverageMissingGap)
}

// Coverage ranks, most conservative first.
const (
	coverageRankUnverified = iota
	coverageRankPartial
	coverageRankAnswered
)

func coverageRank(status string) int {
	switch status {
	case "answered":
		return coverageRankAnswered
	case "partial":
		return coverageRankPartial
	}
	return coverageRankUnverified
}

func (tel *coverageTelemetry) addCoverage(rank int, anchoredVerified bool) {
	switch rank {
	case coverageRankAnswered:
		tel.Answered++
		if anchoredVerified {
			tel.AnchoredVerified++
		}
	case coverageRankPartial:
		tel.Partial++
	default:
		tel.Unverified++
	}
}

// codeAnchorChecker verifies repo-relative path anchors and line ranges
// against root on the host. Symlinks are resolved and must stay inside root.
func codeAnchorChecker(root string) anchorChecker {
	realRoot := ""
	if strings.TrimSpace(root) != "" {
		if r, err := filepath.EvalSymlinks(root); err == nil {
			realRoot = r
		}
	}
	lineCounts := map[string]int{}
	budget := int64(evidenceMaxReadBytes)
	return func(finding map[string]any) (string, string) {
		rawPath, _ := finding["path"].(string)
		return checkCodeAnchor(realRoot, rawPath, finding["lines"], lineCounts, &budget)
	}
}

// checkCodeAnchor returns the closed status of one path anchor and, for
// refuted or blocked, the closed reason code of the check that decided it.
func checkCodeAnchor(realRoot, rawPath string, lines any, lineCounts map[string]int, budget *int64) (string, string) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return mcp.EvidenceUnverified, ""
	}
	lineSpec := lineSpecString(lines)
	if _, isString := lines.(string); lineSpec == "" && lines != nil && !isString {
		// A line anchor was given but is not a plain range (huge or fractional
		// number, bool, object, empty list): never fall back to a path-only
		// check that would verify it.
		return mcp.EvidenceUnverified, ""
	}
	if lineSpec == "" {
		if m := evidencePathLineSuffix.FindStringSubmatch(p); m != nil {
			p, lineSpec = m[1], m[2]
		}
	}
	if strings.HasPrefix(p, "<") {
		// <temp_path>/<cache_path> placeholders name no checkable file.
		return mcp.EvidenceUnverified, ""
	}
	if realRoot == "" {
		return mcp.EvidenceBlocked, reasonNoRoot
	}
	if evidencePathEncoded(p) {
		return mcp.EvidenceBlocked, reasonEncodedPath
	}
	slashed := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "~") || windowsAbsPathRX(slashed) {
		return mcp.EvidenceBlocked, reasonAbsolutePath
	}
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return mcp.EvidenceBlocked, reasonParentTraversal
		}
	}
	full := filepath.Join(realRoot, filepath.FromSlash(slashed))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && evidenceMissingInside(realRoot, full) {
			return mcp.EvidenceRefuted, reasonMissingInRoot
		}
		return mcp.EvidenceBlocked, reasonUnresolvable
	}
	if !evidenceWithin(realRoot, resolved) {
		return mcp.EvidenceBlocked, reasonOutsideRoot
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return mcp.EvidenceBlocked, reasonStatFailed
	}
	if lineSpec == "" {
		return mcp.EvidenceVerified, ""
	}
	ranges, ok := parseLineRanges(lineSpec)
	if !ok {
		return mcp.EvidenceUnverified, ""
	}
	if info.IsDir() {
		return mcp.EvidenceRefuted, reasonDirWithLines
	}
	if !info.Mode().IsRegular() {
		return mcp.EvidenceBlocked, reasonNotRegular
	}
	if info.Size() > evidenceMaxFileBytes {
		return mcp.EvidenceBlocked, reasonFileTooLarge
	}
	total, cached := lineCounts[resolved]
	if !cached {
		if budget != nil {
			if *budget < info.Size() {
				return mcp.EvidenceBlocked, reasonReadBudget
			}
			*budget -= info.Size()
		}
		total, err = countFileLines(resolved)
		if err != nil {
			return mcp.EvidenceBlocked, reasonReadFailed
		}
		lineCounts[resolved] = total
	}
	for _, r := range ranges {
		switch {
		case r[0] < 1:
			return mcp.EvidenceRefuted, reasonLineZero
		case r[1] < r[0]:
			return mcp.EvidenceRefuted, reasonLineInverted
		case r[1] > total:
			return mcp.EvidenceRefuted, reasonLineOutOfBounds
		}
	}
	return mcp.EvidenceVerified, ""
}

// evidencePathEncoded reports a path the host refuses to interpret: any
// percent escape (%2e%2e, %2f, double encoding), a control byte, or a Unicode
// look-alike of a path separator or dot. Such a path is never decoded and
// never verified, even when a file with that literal name exists.
func evidencePathEncoded(p string) bool {
	if strings.ContainsRune(p, '%') {
		return true
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return true
		}
		switch r {
		case '\u2044', '\u2215', '\u29f8', '\u29f9', '\uff0f', '\uff3c', // fraction, division, big solidi, fullwidth solidi
			'\u2024', '\u2025', '\ufe52', '\uff0e': // one/two dot leaders, small and fullwidth full stops
			return true
		}
	}
	return false
}

// evidenceWithin reports whether resolved (a symlink-free path) lies inside
// realRoot, by filepath.Rel rather than a string prefix.
func evidenceWithin(realRoot, resolved string) bool {
	rel, err := filepath.Rel(realRoot, resolved)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// evidenceMissingInside reports whether a missing anchor is missing inside
// realRoot: its deepest existing ancestor must resolve inside the root. A
// dangling symlink or a directory link that leaves the root is not "missing
// here", so the host answers blocked instead of refuted and cannot be used to
// probe which files exist outside the tree.
func evidenceMissingInside(realRoot, full string) bool {
	for p := full; ; {
		if _, err := os.Lstat(p); err == nil {
			resolved, err := filepath.EvalSymlinks(p)
			return err == nil && evidenceWithin(realRoot, resolved)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		p = parent
	}
}

func lineSpecString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		// Range-check before converting: int(1e20) is implementation-defined.
		if t == math.Trunc(t) && math.Abs(t) < 1e9 {
			return strconv.Itoa(int(t))
		}
	case int:
		return strconv.Itoa(t)
	case json.Number:
		return t.String()
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s := lineSpecString(item); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}

func parseLineRanges(spec string) ([][2]int, bool) {
	var out [][2]int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		m := evidenceLinesRX.FindStringSubmatch(part)
		if m == nil {
			return nil, false
		}
		start, _ := strconv.Atoi(m[1])
		end := start
		if m[2] != "" {
			end, _ = strconv.Atoi(m[2])
		}
		out = append(out, [2]int{start, end})
	}
	return out, len(out) > 0
}

func countFileLines(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	lines, last, read := 0, byte('\n'), 0
	for {
		n, err := f.Read(buf)
		if n > 0 {
			if bytes.IndexByte(buf[:n], 0) >= 0 {
				// A NUL byte means binary content: line anchors are meaningless.
				return 0, errors.New("evidence file is binary")
			}
			read += n
			lines += bytes.Count(buf[:n], []byte{'\n'})
			last = buf[n-1]
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
		if read > evidenceMaxFileBytes {
			return 0, errors.New("evidence file too large")
		}
	}
	if read > 0 && last != '\n' {
		lines++
	}
	return lines, nil
}

// assetHandleShapeRX mirrors the registered handle grammar: a source_ref of
// this shape claims to be an asset handle and must be a registered one.
var assetHandleShapeRX = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// Closed classes of a doc finding's source_ref.
const (
	sourceRefAbsent = iota // missing or blank: not provided
	sourceRefHandle        // claims an asset handle: checked against the registry
	sourceRefExtra         // a local or historical mark: never an anchor
)

// classifySourceRef decides whether a source_ref claims an asset handle: it
// has the handle grammar, or its first segment is a registered handle (a
// registered namespace with an unregistered suffix). Anything else (a path,
// a revision or block mark) is an extra reference that is neither verified
// nor taken as evidence of fabrication.
func classifySourceRef(ref string, registered map[string]bool) int {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return sourceRefAbsent
	}
	if name, _, nested := strings.Cut(ref, "/"); registered[name] || (!nested && assetHandleShapeRX.MatchString(ref)) {
		return sourceRefHandle
	}
	return sourceRefExtra
}

// docAnchorChecker verifies section_id anchors against the sections of the
// exact snapshot revision the run read, and source_ref handles against the
// registered asset refs. block_id is accepted as a synonym of section_id and
// matched exactly against the same snapshot sections; every anchor key the
// finding carries must hold. A blank source_ref counts as absent and a
// non-handle source_ref (see classifySourceRef) is no anchor: the finding's
// status then rests on its section anchor alone, and with none it stays
// unverified. A path alone is no doc anchor and stays unverified. It never
// reads document content into the receipt.
func docAnchorChecker(snap *dockernel.WorkspaceSnapshot, registered map[string]bool) anchorChecker {
	sections := map[string]bool{}
	if snap != nil {
		for _, sec := range snap.Sections {
			sections[sec.SectionID] = true
		}
	}
	return func(finding map[string]any) (string, string) {
		sid, hasSID := finding["section_id"].(string)
		bid, hasBID := finding["block_id"].(string)
		ref, _ := finding["source_ref"].(string)
		hasRef := classifySourceRef(ref, registered) == sourceRefHandle
		if !hasSID && !hasBID && !hasRef {
			return mcp.EvidenceUnverified, ""
		}
		if snap == nil {
			return mcp.EvidenceBlocked, reasonDocSnapshotAbsent
		}
		if hasSID && !sections[strings.TrimSpace(sid)] {
			return mcp.EvidenceRefuted, reasonUnknownSectionID
		}
		if hasBID && !sections[strings.TrimSpace(bid)] {
			return mcp.EvidenceRefuted, reasonUnknownBlockID
		}
		if hasRef && !registered[strings.TrimSpace(ref)] {
			return mcp.EvidenceRefuted, reasonUnregisteredRef
		}
		return mcp.EvidenceVerified, ""
	}
}

// docEvidence is the pure-integer doc-domain receipt bound to one revision.
type docEvidence struct {
	// RevisionBound is true when the section universe and the cards were taken
	// from the same snapshot revision as the preview verdict.
	RevisionBound      bool `json:"revision_bound"`
	ChangedSections    int  `json:"changed_sections"`
	SectionsCited      int  `json:"sections_cited"`
	SectionsVerified   int  `json:"sections_verified"`
	SectionsRefuted    int  `json:"sections_refuted"`
	SourceRefsCited    int  `json:"source_refs_cited"`
	SourceRefsVerified int  `json:"source_refs_verified"`
	SourceRefsRefuted  int  `json:"source_refs_refuted"`
	// UnverifiedExtraRefs counts non-blank source_ref values that do not
	// claim an asset handle; they are neither cited nor verified.
	UnverifiedExtraRefs int                                `json:"unverified_extra_refs"`
	Cards               dockernel.VisualCardClassification `json:"cards"`
}

// buildDocEvidence classifies the visual markup of the changed sections and
// counts every section_id/source_ref the payload cites, at any depth, against
// the snapshot revision and the registered handles.
func buildDocEvidence(payload map[string]any, snap *dockernel.WorkspaceSnapshot, preview *dockernel.WorkspaceCommitResult, updates map[string]string, registered map[string]bool) docEvidence {
	var ev docEvidence
	sections := map[string]bool{}
	if snap != nil {
		for _, sec := range snap.Sections {
			sections[sec.SectionID] = true
		}
	}
	if preview != nil {
		ev.RevisionBound = snap != nil && preview.Revision != "" && preview.Revision == snap.Revision
		ev.ChangedSections = len(preview.ChangedSections)
		// Cards are counted only for the revision the preview verdict was
		// taken at; a mismatched revision never carries a card count.
		for _, sid := range preview.ChangedSections {
			if body, ok := updates[sid]; ok && ev.RevisionBound {
				ev.Cards = ev.Cards.Add(dockernel.ClassifyVisualCards(body))
			}
		}
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 16 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			_, hasSID := t["section_id"].(string)
			for k, child := range t {
				if s, ok := child.(string); ok {
					if k == "block_id" && !hasSID {
						// block_id counts as the section anchor only where
						// no section_id is given, so one anchor counts once.
						k = "section_id"
					}
					switch k {
					case "section_id":
						ev.SectionsCited++
						if sections[strings.TrimSpace(s)] {
							ev.SectionsVerified++
						} else {
							ev.SectionsRefuted++
						}
					case "source_ref":
						switch classifySourceRef(s, registered) {
						case sourceRefHandle:
							ev.SourceRefsCited++
							if registered[strings.TrimSpace(s)] {
								ev.SourceRefsVerified++
							} else {
								ev.SourceRefsRefuted++
							}
						case sourceRefExtra:
							ev.UnverifiedExtraRefs++
						}
					}
					continue
				}
				if k == "verification" {
					continue
				}
				walk(child, depth+1)
			}
		case []any:
			for _, child := range t {
				walk(child, depth+1)
			}
		}
	}
	walk(payload, 0)
	return ev
}

// testEvidence is the closed test-domain receipt. DBUnverified follows the
// authoritative run: it is true when that run reported its database-backed
// path was not exercised, and it stays true for an earlier skipped run unless
// the authoritative run is a fresh, passing per-test run with zero skips. It is
// dbUnknown when that run could not have shown a skip (no per-test counts, or
// passing output captured). DBSkippedRuns counts every run reporting a skip.
type testEvidence struct {
	Runs            int  `json:"runs"`
	DBUnverified    any  `json:"db_unverified"`
	DBSkippedRuns   int  `json:"db_unverified_runs"`
	StaleRuns       int  `json:"stale_runs"`
	AuthoritativeDB bool `json:"authoritative_db_unverified"`
}

func buildTestEvidence(runs []llm.TestRunSummary) testEvidence {
	ev := testEvidence{Runs: len(runs)}
	for _, run := range runs {
		if run.DBUnverified {
			ev.DBSkippedRuns++
		}
		if run.Stale {
			ev.StaleRuns++
		}
	}
	auth := selectAuthoritativeTestRun(runs)
	ev.AuthoritativeDB = auth.DBUnverified
	visible := auth.CountUnit == "tests" && !auth.OutputHidden
	clearsHistory := visible && auth.Status == "passed" && !auth.Stale && auth.Passed > 0 && auth.Skipped == 0
	ev.DBUnverified = ev.AuthoritativeDB || (ev.DBSkippedRuns > 0 && !clearsHistory)
	if ev.DBUnverified == false && !visible {
		ev.DBUnverified = dbUnknown
	}
	return ev
}

// dbUnverifiedGap is the fixed, content-free gap for a run whose tests did
// not exercise a configured database.
const dbUnverifiedGap = "测试输出或 Worker 自报显示数据库路径未实际执行（未配置数据库、跳过或提前返回），相关数据库行为与并发未验证，通过计数不代表真实数据库验证。"

// dbUnknown is the db_unverified value of a run that could not show a skip.
const dbUnknown, dbUnknownGap = "unknown", "测试命令未能证明通过用例的输出全部可见，无法判断数据库路径是否被跳过，数据库验证状态未知；请直接运行（不经 make、npm test 或脚本）一个能显示通过用例输出和跳过原因的命令（如 go test -v、cargo test --tests -- --show-output、pytest -rA --show-capture=all），不要过滤、重定向或静默输出。"

// selfReportedDBSkip reports whether the raw worker draft declares that database
// paths were not exercised. Only that declaration counts: a claim that they were
// is never evidence.
func selfReportedDBSkip(raw map[string]any) bool {
	for key, claim := range raw {
		nested, _ := claim.(map[string]any)
		if name := hostKeyName(key); name == "verification" && selfReportedDBSkip(nested) ||
			name == "dbunverified" && strings.EqualFold(strings.TrimSpace(fmt.Sprint(claim)), "true") {
			return true
		}
	}
	return false
}

// evidenceInputs carries the host facts one run can verify against.
type evidenceInputs struct {
	mode       string
	codeRoot   string
	questions  int
	docSnap    *dockernel.WorkspaceSnapshot
	docPreview *dockernel.WorkspaceCommitResult
	docUpdates map[string]string
	registered map[string]bool
	testRuns   []llm.TestRunSummary
	hasTests   bool
	// dbSkipClaimed: the worker itself reported db_unverified=true.
	dbSkipClaimed bool
}

// applyEvidenceVerify runs the single host verification primitive for the
// run's domain. It mutates payload findings/coverage monotonically and, when
// meta is non-nil, records the closed receipts under meta["evidence_verify"].
func applyEvidenceVerify(payload, meta map[string]any, in evidenceInputs) {
	if payload == nil {
		return
	}
	var check anchorChecker
	switch in.mode {
	case "research", "code":
		check = codeAnchorChecker(in.codeRoot)
	case "doc":
		check = docAnchorChecker(in.docSnap, in.registered)
	}
	rep := verifyFindingsMode(payload, check, in.questions, in.mode == "research")
	reconcileCoverageStatus(payload, rep.coverage)
	if rep.cleanUnverified > 0 {
		appendPayloadGap(payload, cleanClaimsGap)
	}
	if meta == nil {
		return
	}
	// A later pass (post-gate reconcile) only finds downgrades a rewrite
	// re-promoted; keep the run's cumulative revocation counts.
	if prior, ok := meta["evidence_verify"].(map[string]any); ok {
		if pi, ok := prior["provenance_integrity"].(provenanceIntegrity); ok {
			rep.integrity.VerifiedRevoked += pi.VerifiedRevoked
			rep.integrity.P0Downgraded += pi.P0Downgraded
		}
		if ct, ok := prior["coverage_telemetry"].(coverageTelemetry); ok {
			rep.coverage.AnsweredRevoked += ct.AnsweredRevoked
		}
		if n, ok := prior["clean_claims_coverage_revoked"].(int); ok {
			rep.cleanRevoked += n
		}
	}
	receipt := map[string]any{
		"statuses":              mcp.EvidenceStatuses,
		"finding_status":        rep.statuses,
		"provenance_integrity":  rep.integrity,
		"coverage_telemetry":    rep.coverage,
		"refuted_reason_counts": rep.refutedReasons,
		"blocked_reason_counts": rep.blockedReasons,
	}
	if in.mode == "research" {
		receipt["clean_claims_unverified"] = rep.cleanUnverified
		receipt["clean_claims_coverage_revoked"] = rep.cleanRevoked
	}
	if in.mode == "doc" {
		receipt["doc"] = buildDocEvidence(payload, in.docSnap, in.docPreview, in.docUpdates, in.registered)
	}
	if in.mode == "code" && (in.hasTests || in.dbSkipClaimed) {
		tests := buildTestEvidence(in.testRuns)
		if in.dbSkipClaimed {
			tests.DBUnverified = true
		}
		receipt["tests"] = tests
		meta["db_unverified"] = tests.DBUnverified
		if tests.DBUnverified == true {
			downgradeOfflineTestRun(meta)
			appendPayloadGap(payload, dbUnverifiedGap)
			// A worker self-report cannot claim the database was exercised.
			if _, claimed := payload["db_unverified"]; claimed {
				payload["db_unverified"] = true
			}
		} else if ready, set := meta["verification_ready"]; set && ready == nil {
			appendPayloadGap(payload, dbUnknownGap)
		}
	}
	meta["evidence_verify"] = receipt
}

// Offline-only test receipt labels: a passing run whose database paths were
// skipped reads passed_offline_only, never passed.
const (
	testStatusPassedOfflineOnly  = "passed_offline_only"
	testScopeOfflineDBUnverified = "sandbox_offline_db_unverified"
)

// downgradeOfflineTestRun relabels the authoritative test_run_summary receipt
// when host verification found its database paths unexercised. Counts are
// untouched; only a passed status is narrowed.
func downgradeOfflineTestRun(meta map[string]any) {
	switch run := meta["test_run_summary"].(type) {
	case llm.TestRunSummary:
		if run.Status == "passed" {
			run.Status = testStatusPassedOfflineOnly
		}
		run.VerificationScope = testScopeOfflineDBUnverified
		meta["test_run_summary"] = run
	case map[string]any:
		if run["status"] == "passed" {
			run["status"] = testStatusPassedOfflineOnly
		}
		run["verification_scope"] = testScopeOfflineDBUnverified
	}
}

// registeredAssetRefs returns the registered repo/doc handle set.
func registeredAssetRefs(repoRefs, docRefs map[string]string) map[string]bool {
	out := make(map[string]bool, len(repoRefs)+len(docRefs))
	for ref := range repoRefs {
		out[ref] = true
	}
	for ref := range docRefs {
		out[ref] = true
	}
	return out
}

func coerceEvidenceInt(v any) int {
	switch n := v.(type) {
	case float64:
		if n == float64(int(n)) {
			return int(n)
		}
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return int(i)
		}
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return i
		}
	}
	return 0
}
