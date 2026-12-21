package mcp

import (
	"encoding/json"
	"strconv"
	"strings"
)

// focusCoverageItem is one deterministic question-coverage entry emitted to
// L1. Q is the 1-based index into the request focus_questions list; Finding
// is the 1-based index into the response findings array when the worker cited
// one.
type focusCoverageItem struct {
	Q       int    `json:"q"`
	Status  string `json:"status"`
	Finding int    `json:"finding,omitempty"`
}

var validCoverageStatus = map[string]bool{
	"answered":   true,
	"partial":    true,
	"unverified": true,
}

// normalizeFocusCoverage validates the worker's optional self-reported
// coverage against the request question count and the findings range, then
// emits a complete per-question index plus the deterministic uncovered_q list
// (every question whose status is not "answered").
//
// This is a routing hint only: the server never treats the worker's status as
// proof that a question was actually answered. Questions omitted from a
// non-empty coverage report are completed as "unverified" so the index is
// always total. When the worker emits no coverage array at all, the response
// is left untouched to stay backward compatible.
func normalizeFocusCoverage(out map[string]any, questions []string) {
	n := len(questions)
	if n == 0 || out == nil {
		return
	}
	raw, ok := out["coverage"].([]any)
	if !ok {
		return
	}
	findingsCount := 0
	if findings, ok := out["findings"].([]any); ok {
		findingsCount = len(findings)
	}

	byQ := make(map[int]focusCoverageItem, n)
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		q := coerceCoverageInt(m["q"])
		if q <= 0 {
			q = coerceCoverageInt(m["question"])
		}
		if q < 1 || q > n {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(asCoverageString(m["status"])))
		if !validCoverageStatus[status] {
			continue
		}
		item := focusCoverageItem{Q: q, Status: status}
		if finding := coerceCoverageInt(m["finding"]); finding > 0 && (findingsCount == 0 || finding <= findingsCount) {
			item.Finding = finding
		}
		// The first well-formed report for a question wins; duplicates are not
		// merged because the wire contract has one entry per question.
		if _, exists := byQ[q]; !exists {
			byQ[q] = item
		}
	}

	coverage := make([]focusCoverageItem, 0, n)
	uncovered := make([]int, 0, n)
	for q := 1; q <= n; q++ {
		item, ok := byQ[q]
		if !ok {
			item = focusCoverageItem{Q: q, Status: "unverified"}
		}
		coverage = append(coverage, item)
		if item.Status != "answered" {
			uncovered = append(uncovered, q)
		}
	}
	out["coverage"] = coverage
	out["uncovered_q"] = uncovered
}

func asCoverageString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func coerceCoverageInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case float32:
		return int(n)
	case int:
		return n
	case int8:
		return int(n)
	case int16:
		return int(n)
	case int32:
		return int(n)
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	default:
		return 0
	}
}

// Host evidence vocabulary. It is the only closed status set the host-side
// mechanical verifier (sidecar evidence_verify) may emit: verified means the
// host itself checked the anchor at the current revision, refuted means the
// anchor provably does not hold (missing file, out-of-range lines, unknown
// section), unverified means no checkable anchor was given, and blocked means
// the host refused or could not perform the check. Evaluation-only labels such
// as "disputed" are deliberately absent.
const (
	EvidenceVerified   = "verified"
	EvidenceRefuted    = "refuted"
	EvidenceUnverified = "unverified"
	EvidenceBlocked    = "blocked"
)

// EvidenceStatuses lists the closed host evidence vocabulary in stable order.
var EvidenceStatuses = []string{EvidenceVerified, EvidenceRefuted, EvidenceUnverified, EvidenceBlocked}

// ValidEvidenceStatus reports whether status belongs to the closed host
// evidence vocabulary.
func ValidEvidenceStatus(status string) bool {
	switch status {
	case EvidenceVerified, EvidenceRefuted, EvidenceUnverified, EvidenceBlocked:
		return true
	default:
		return false
	}
}
