package sidecar

import (
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// unsafeMetadataRule is the rule code of a worker-side hit of the outer L1
// unsafe-metadata backstop. It is attributed to the exact field so the
// rewrite loop can repair it before the payload ever reaches the MCP layer.
const unsafeMetadataRule = "UNSAFE_METADATA_DENIED"

// unsafeMetadataViolations walks the payload exactly like the outer L1
// token scan (every object key and every string value) and attributes each
// hit of mcp.UnsafeMetadataHit to its gate-style field path. Keys are
// attributed to the value they name. It is pure and never mutates payload.
func unsafeMetadataViolations(payload map[string]any) []redaction.Violation {
	var out []redaction.Violation
	var walk func(v any, path string)
	add := func(path, value string) {
		cat := mcp.UnsafeMetadataCategory(value)
		if cat == "" {
			return
		}
		if path == "" {
			path = "$"
		}
		out = append(out, redaction.Violation{
			RuleID:    unsafeMetadataRule,
			Category:  cat,
			FieldPath: path,
			Hint:      "Remove code fences, diff headers, code signatures and credential-shaped assignments in this field; state the conclusion in plain prose.",
		})
	}
	walk = func(v any, path string) {
		switch t := v.(type) {
		case string:
			add(path, t)
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				add(child, k)
				walk(t[k], child)
			}
		case map[string]string:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				child := k
				if path != "" {
					child = path + "." + k
				}
				add(child, k)
				add(child, t[k])
			}
		case []any:
			for i, item := range t {
				walk(item, path+"["+strconv.Itoa(i)+"]")
			}
		case []string:
			for i, item := range t {
				add(path+"["+strconv.Itoa(i)+"]", item)
			}
		}
	}
	// Scan the JSON encoding (as the L1 backstop does), so typed receipt
	// structs are inspected by their wire strings too.
	var scan any = payload
	if raw, err := json.Marshal(payload); err == nil {
		var decoded map[string]any
		if json.Unmarshal(raw, &decoded) == nil {
			scan = decoded
		}
	}
	walk(scan, "")
	return out
}

// inspectOutbound is the worker's complete outbound verdict: the unchanged
// frozen gate on the full draft plus the forwarded L1 unsafe-metadata
// predicate. It never relaxes the gate; it only adds violations the outer
// layer would reject.
func inspectOutbound(g *redaction.Gate, payload map[string]any) redaction.Verdict {
	return inspectOutboundView(g, payload, nil)
}

// inspectOutboundView is inspectOutbound with the unsafe-metadata scan run on
// the outbound view: view receives a deep copy and prunes the sections the
// worker deletes before the payload leaves (unrequested receipts), exactly as
// the L1 backstop would see it. The frozen gate always inspects the full draft.
func inspectOutboundView(g *redaction.Gate, payload map[string]any, view func(map[string]any)) redaction.Verdict {
	verdict := g.InspectJSON(payload)
	extra := unsafeMetadataViolations(outboundView(payload, view))
	if len(extra) == 0 {
		return verdict
	}
	verdict.Passed = false
	verdict.Violations = append(verdict.Violations, extra...)
	return verdict
}

// outboundView returns the deep-copied pruned view of payload, or payload
// itself when no view is configured or the copy fails (stricter, never looser).
func outboundView(payload map[string]any, view func(map[string]any)) map[string]any {
	if view == nil || payload == nil {
		return payload
	}
	cloned, err := cloneJSONMap(payload)
	if err != nil {
		return payload
	}
	view(cloned)
	return cloned
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

// healUnsafeMetadata runs only after the frozen gate passed. A hit of the
// forwarded L1 unsafe-metadata predicate gets exactly one targeted rewrite
// round with field-level feedback; the rewritten draft must then pass the
// complete gate plus the predicate again. On any failure the outcome turns
// fail-closed with the combined verdict, so the caller's bounded fallback
// repair and quarantine see the real attribution. Breaker and retry limits
// are unchanged: this adds at most one rewrite.
func (w *Worker) healUnsafeMetadata(
	g *redaction.Gate,
	outcome *redaction.SelfHealOutcome,
	rewrite redaction.RewriteFunc,
	preserve func(map[string]any),
	rewriteMaxTokens int,
	view func(map[string]any),
) {
	if g == nil || outcome == nil || !outcome.Passed || outcome.Payload == nil {
		return
	}
	extra := unsafeMetadataViolations(outboundView(outcome.Payload, view))
	if len(extra) == 0 {
		return
	}
	draft := outcome.Payload
	verdict := g.InspectJSON(draft)
	verdict.Passed = false
	verdict.Violations = append(verdict.Violations, extra...)
	entry := verdict.AuditSummary()
	entry["attempt"] = outcome.Attempts
	entry["unsafe_metadata"] = true
	entry["decided_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	outcome.AuditTrail = append(outcome.AuditTrail, entry)

	outcome.Passed = false
	outcome.Payload = nil
	outcome.FailClosed = true
	outcome.ErrorCode = redaction.CodeBlocked
	outcome.LastDraft = draft
	outcome.LastVerdict = verdict
	if rewrite == nil {
		return
	}
	outcome.Rewrites++
	outcome.Attempts++
	rewritten, err := rewrite(redaction.RewriteRequest{
		Round:     outcome.Rewrites,
		MaxTokens: rewriteMaxTokens,
		Draft:     draft,
		Feedback:  verdict.RewriteFeedback(),
		Gate:      g,
		SystemNote: "Fix ONLY the listed field_path violations: remove code fences, diff headers, code signatures and credential-shaped " +
			"assignments, keeping every conclusion in plain prose. Output one valid JSON object.",
	})
	if err != nil || rewritten == nil {
		outcome.AuditTrail = append(outcome.AuditTrail, map[string]any{
			"attempt":         outcome.Attempts,
			"rewrite_error":   true,
			"unsafe_metadata": true,
			"decided_at":      time.Now().UTC().Format(time.RFC3339Nano),
		})
		return
	}
	if preserve != nil {
		preserve(rewritten)
	}
	recheck := inspectOutboundView(g, rewritten, view)
	recheckEntry := recheck.AuditSummary()
	recheckEntry["attempt"] = outcome.Attempts
	recheckEntry["is_rewrite"] = true
	recheckEntry["unsafe_metadata"] = true
	recheckEntry["decided_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	outcome.AuditTrail = append(outcome.AuditTrail, recheckEntry)
	outcome.LastDraft = rewritten
	outcome.LastVerdict = recheck
	if recheck.Passed {
		outcome.Passed = true
		outcome.Payload = rewritten
		outcome.FailClosed = false
		outcome.ErrorCode = ""
	}
}
