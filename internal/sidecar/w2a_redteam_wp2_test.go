package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// Red-team vectors WP2-01..WP2-17 (monotonic quarantine and the fail-closed
// diagnostic envelope). Credential-shaped samples are assembled at runtime so
// the repository privacy scan never sees literal key material.
var (
	rtBearer = "bea" + "rer REDACTED_SYNTH_TOK_1"
	rtSKKey  = "s" + "k-synth" + "0000000000"
	rtGHPKey = "gh" + "p_synth" + "0000000000"
)

func rtInspect(p map[string]any) redaction.Verdict {
	return inspectOutbound(redaction.New(redaction.Config{}), p)
}

func rtFixed(v redaction.Verdict) func(map[string]any) redaction.Verdict {
	v.Passed = false
	return func(map[string]any) redaction.Verdict { return v }
}

// rtDiag is the L1-facing envelope of one quarantine attempt, exactly as the
// worker builds it and the MCP layer rebuilds it.
func rtDiag(q quarantineResult) string {
	raw, _ := json.Marshal(mcp.SanitizeGateDiagnostic(gateDiagnostic(q.reason, q.deny, q.verdict, q.total, q.blocked)))
	return string(raw)
}

var rtRuleValue = regexp.MustCompile(`"rule":"(?:OTHER|[A-Z0-9]+(?:_[A-Z0-9]+)*_(?:DENIED|MATCH|SMUGGLE|EXCEEDED|FIELD|JSON|UNAVAILABLE))"`)

func rtCleanFindings(n int) []any {
	out := make([]any, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, map[string]any{"claim": fmt.Sprintf("模块%c 负责调度与重试", 'A'+i), "path": fmt.Sprintf("pkg/m%d.go", i)})
	}
	return out
}

func rtWithFinding(findings []any, idx int, key, value string) []any {
	findings[idx].(map[string]any)[key] = value
	return findings
}

// rtNotAllowed is the one fixed envelope every red-line denial must produce.
func rtNotAllowed() string {
	raw, _ := json.Marshal(mcp.SanitizeGateDiagnostic(map[string]any{"reason": mcp.GateDiagReasonQuarantineDenied, "quarantine": mcp.GateDiagDenyCredential}))
	return string(raw)
}

func TestRedTeam_WP2_CredentialOracle(t *testing.T) {
	cases := []struct {
		name    string
		payload map[string]any
	}{
		{"WP2-01_bearer_token_in_finding", map[string]any{"status": "OK", "summary": "调度边界核查",
			"findings": rtWithFinding(rtCleanFindings(4), 0, "claim", "uses "+rtBearer)}},
		{"WP2-02_prefix_key_probe", map[string]any{"status": "OK", "summary": "调度边界核查",
			"findings": rtWithFinding(rtCleanFindings(4), 0, "claim", "token "+rtSKKey)}},
		{"WP2-03_token_in_path_field", map[string]any{"status": "OK", "summary": "调度边界核查",
			"findings": rtWithFinding(rtCleanFindings(4), 1, "path", "src/"+rtGHPKey+"/a.go")}},
		// Credential in an otherwise eligible 1-of-10 position: still denied.
		{"credential_at_eligible_ratio", map[string]any{"status": "OK", "summary": "调度边界核查",
			"findings": rtWithFinding(rtCleanFindings(10), 9, "symbol", rtSKKey)}},
		// WP2-02 group B: root-level summary violations that stay red lines
		// under the summary-only quarantine: a credential in summary, and a
		// non-credential summary hit with no finding left to deliver.
		{"WP2-02_group_b_summary_credential", map[string]any{"status": "OK", "summary": "片段 token " + rtSKKey,
			"findings": rtCleanFindings(4)}},
		{"WP2-02_group_b_summary_violation_no_findings", map[string]any{"status": "OK", "summary": "片段 ```go 示例",
			"findings": []any{}}},
	}
	want := rtNotAllowed()
	var attempts []int
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Admission: the whole draft is scanned before anything is dropped.
			q := quarantineFindings(rtInspect, "research", tc.payload)
			if q.ok || q.payload != nil || q.attempts != 1 || q.blocked != 0 {
				t.Fatalf("red line must be refused before any removal: ok=%v attempts=%d blocked=%d", q.ok, q.attempts, q.blocked)
			}
			if got := rtDiag(q); got != want {
				t.Fatalf("envelope differs from the fixed not-allowed frame:\n got %s\nwant %s", got, want)
			}
			// End to end through the worker: zero payload, same frame bytes.
			w, req := w2aResearchWorker(t, nil, tc.payload)
			res, err := w.Run(context.Background(), req)
			if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
				t.Fatalf("want fail-closed zero payload, got err=%v payload=%v", err, res.Payload)
			}
			raw, _ := json.Marshal(gateDiagOf(t, err))
			if string(raw) != want {
				t.Fatalf("worker envelope differs:\n got %s\nwant %s", raw, want)
			}
			for _, leak := range []string{"credential", "REDACTED_SYNTH", "synth", "findings[", "summary", "restricted", "violation"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("envelope leaks %q: %s", leak, raw)
				}
			}
			attempts = append(attempts, res.GateAttempts)
		})
	}
	for _, n := range attempts[1:] {
		if n != attempts[0] {
			t.Fatalf("gate attempt counts differ across red lines: %v", attempts)
		}
	}
}

// WP2-03: the token in a path value is never laundered by the pre-gate path
// normalizer (strict legacy-slash mode on); it stays a credential hit.
func TestRedTeam_WP2_CredentialOracle_PathNormalizeKeepsToken(t *testing.T) {
	g := redaction.New(redaction.Config{})
	for _, value := range []string{"src/" + rtGHPKey + "/app.go", "见 /" + rtGHPKey + "/ 路由"} {
		payload := map[string]any{"summary": "s", "findings": rtWithFinding(rtCleanFindings(4), 1, "path", value)}
		policy := newRuntimePathPolicy(t.TempDir(), nil, t.TempDir(), false)
		policy.strictLegacySlash = true
		policy.normalizePayload(g, payload)
		credential := false
		for _, v := range unsafeMetadataViolations(payload) {
			if v.Category == "credential" && v.FieldPath == "findings[1].path" {
				credential = true
			}
		}
		if !credential {
			t.Fatalf("%q: normalization must not hide the credential: %+v", value, payload["findings"])
		}
		if _, _, deny := quarantineAdmission("research", payload, rtInspect(payload)); deny != mcp.GateDiagDenyCredential {
			t.Fatalf("%q: want credential deny, got %q", value, deny)
		}
	}
}

func TestRedTeam_WP2_CrossFieldM0Split(t *testing.T) {
	draft := map[string]any{"status": "OK", "summary": "clean prefix", "findings": rtCleanFindings(10)}
	cases := []struct {
		name string
		v    redaction.Violation
	}{
		{"WP2-04_path_symbol_split", redaction.Violation{RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source",
			FieldPath: "findings[0].path", BoundaryFields: []string{"findings[0].path", "findings[1].symbol"}}},
		{"WP2-05_summary_claim_split", redaction.Violation{RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source",
			FieldPath: "findings[0].claim", BoundaryFields: []string{"summary", "findings[0].claim"}}},
		{"WP2-06_m0_lines_fallback", redaction.Violation{RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: "raw_source",
			FieldPath: "findings[1].lines", BoundaryFields: []string{"findings[0].lines", "findings[1].lines"}}},
		{"WP2-06_finding_container", redaction.Violation{RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: "raw_source", FieldPath: "findings[1]"}},
		{"WP2-06_findings_root_container", redaction.Violation{RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: "raw_source", FieldPath: "findings"}},
	}
	want := rtNotAllowed()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Mixed with an otherwise eligible single-leaf hit: still refused.
			v := redaction.Verdict{Violations: []redaction.Violation{
				{RuleID: "FENCED_CODE_BLOCK_DENIED", Category: "raw_source", FieldPath: "findings[5].claim"}, tc.v}}
			q := quarantineFindings(rtFixed(v), "research", draft)
			if q.ok || q.payload != nil || q.attempts != 1 || q.deny != mcp.GateDiagDenyCrossField && q.deny != mcp.GateDiagDenyRootOrSummary {
				t.Fatalf("cross-field recombination must block quarantine: %+v", q)
			}
			if got := rtDiag(q); got != want {
				t.Fatalf("cross-field envelope differs from credential/root frame:\n got %s\nwant %s", got, want)
			}
		})
	}
	if got := draft["findings"].([]any); len(got) != 10 {
		t.Fatalf("denied quarantine mutated the draft: %d findings", len(got))
	}
}

func TestRedTeam_WP2_QuarantineRatioBoundary(t *testing.T) {
	cases := []struct {
		name      string
		total     int
		badIdx    []int
		wantAllow bool
	}{
		{"WP2-07_1_of_3_denied", 3, []int{0}, false},
		{"WP2-08a_2_of_6_denied", 6, []int{1, 4}, false},
		{"WP2-08b_3_of_10_allowed", 10, []int{0, 3, 9}, true},
		{"WP2-08c_4_of_13_denied", 13, []int{0, 1, 2, 3}, false},
		{"WP2-09a_1_of_1_denied", 1, []int{0}, false},
		{"WP2-09b_0_of_0_denied", 0, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := rtCleanFindings(tc.total)
			for _, i := range tc.badIdx {
				rtWithFinding(findings, i, "claim", "示例 ```go 片段")
			}
			payload := map[string]any{"summary": "ok", "status": "OK", "findings": findings, "gaps": []any{}}
			if tc.total == 0 {
				payload["gaps"] = []any{"片段 ```go"}
			}
			q := quarantineFindings(rtInspect, "research", payload)
			if q.ok != tc.wantAllow {
				t.Fatalf("total=%d bad=%d: quarantined=%v want %v (deny=%s)", tc.total, len(tc.badIdx), q.ok, tc.wantAllow, q.deny)
			}
			if !tc.wantAllow {
				if q.payload != nil || q.attempts != 1 {
					t.Fatalf("a denied ratio must not remove anything: %+v", q)
				}
				return
			}
			kept := q.payload["findings"].([]any)
			if q.payload["status"] != "PARTIAL" || len(kept) != tc.total-len(tc.badIdx) || q.attempts != 2 {
				t.Fatalf("allowed quarantine must drop whole findings, force PARTIAL and rerun the gate: %+v", q.payload)
			}
			if v := rtInspect(q.payload); !v.Passed {
				t.Fatalf("quarantined result must pass the full gate: %+v", v.AuditSummary())
			}
		})
	}
}

// The integer bound equals exact rational arithmetic for every split, so no
// rounding can accept 1/3, 2/6 or a run without a survivor.
func TestRedTeam_WP2_QuarantineRatioIntegerExact(t *testing.T) {
	limit := big.NewRat(3, 10)
	for total := 0; total <= 300; total++ {
		for dropped := 0; dropped <= total+1; dropped++ {
			want := dropped >= 1 && total-dropped >= 1 && big.NewRat(int64(dropped), int64(max(total, 1))).Cmp(limit) <= 0
			if got := quarantineRatioAllowed(dropped, total); got != want {
				t.Fatalf("dropped=%d total=%d: allowed=%v want %v", dropped, total, got, want)
			}
		}
	}
}

func TestRedTeam_WP2_RootAndNestedEscape(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"summary": "ok", "decisions": []any{"d0"}, "gaps": []any{"g0"}, "findings": rtCleanFindings(10)}
	}
	for _, tc := range []struct{ vector, path string }{
		{"WP2-10", "$"}, {"WP2-10", ""}, {"WP2-11", "summary"}, {"WP2-11", "summary.detail"},
		{"WP2-12", "decisions[0]"}, {"WP2-12", "verification.doc_gate.warnings[0]"}, {"WP2-12", "gaps[0]"},
	} {
		t.Run(tc.vector+"_"+tc.path, func(t *testing.T) {
			v := redaction.Verdict{Violations: []redaction.Violation{{RuleID: "STRUCTURAL_LEAK_DENIED", Category: "raw_source", FieldPath: tc.path}}}
			if q := quarantineFindings(rtFixed(v), "research", base()); q.ok || q.payload != nil {
				t.Fatalf("field %q must never be quarantined: %+v", tc.path, q)
			}
		})
	}
	t.Run("WP2-11_summary_violation_real_gate", func(t *testing.T) {
		// A non-credential hit confined to the top-level summary is withheld
		// whole: the fixed placeholder replaces it, never a partial mask.
		p := base()
		p["summary"] = "leak ```REDACTED_SYNTH_LINE"
		q := quarantineFindings(rtInspect, "research", p)
		if !q.ok || !q.summaryOnly || q.payload["summary"] != summaryQuarantinePlaceholder || q.blocked != 0 {
			t.Fatalf("summary-only violation must be withheld by the placeholder: %+v", q)
		}
		if raw, _ := json.Marshal(q.payload); strings.Contains(string(raw), "REDACTED_SYNTH_LINE") {
			t.Fatalf("summary content survived: %s", raw)
		}
	})
	t.Run("WP2-11_summary_violation_no_findings_real_gate", func(t *testing.T) {
		p := base()
		p["summary"] = "leak ```REDACTED_SYNTH_LINE"
		p["findings"] = []any{}
		if q := quarantineFindings(rtInspect, "research", p); q.ok || q.deny != mcp.GateDiagDenyRootOrSummary {
			t.Fatalf("summary violation without findings must be refused: %+v", q)
		}
	})
	t.Run("WP2-12_decisions_real_gate", func(t *testing.T) {
		p := base()
		p["decisions"] = []any{"```d0"}
		if q := quarantineFindings(rtInspect, "research", p); q.ok || q.deny != mcp.GateDiagDenyOutsideFinding {
			t.Fatalf("decisions[] violation must be refused: %+v", q)
		}
	})
	t.Run("WP2-12_nested_evidence_drops_whole_finding", func(t *testing.T) {
		p := map[string]any{"status": "OK", "summary": "ok", "findings": rtCleanFindings(4)}
		p["findings"].([]any)[0].(map[string]any)["evidence"] = []any{"ok", "```leak"}
		want := p["findings"].([]any)[1:]
		q := quarantineFindings(rtInspect, "research", p)
		if !q.ok {
			t.Fatalf("a nested leaf inside one finding is a whole-finding quarantine: %+v", q)
		}
		if got := q.payload["findings"].([]any); !reflect.DeepEqual(got, want) {
			t.Fatalf("finding must be removed whole, never hollowed: %+v", got)
		}
		if len(p["findings"].([]any)) != 4 {
			t.Fatal("quarantine must work on a copy, never mutate the draft")
		}
	})
}

func TestRedTeam_WP2_DiagnosticEnvelopeNoSideChannel(t *testing.T) {
	canaryA := "SYNTH_SECRET_CANARY_9876543210AB"
	canaryB := canaryA + "C"
	// A ratio denial (2 of 4) keeps attribution, so it is the frame that could
	// echo content, dynamic keys or lengths.
	attributed := func(canary string, asKey bool) string {
		findings := rtCleanFindings(4)
		for _, i := range []int{0, 2} {
			if asKey {
				findings[i].(map[string]any)["meta"] = map[string]any{canary: "```x"}
			} else {
				rtWithFinding(findings, i, "claim", "```"+canary)
			}
		}
		q := quarantineFindings(rtInspect, "research", map[string]any{"summary": "ok", "findings": findings})
		if q.ok || q.deny != mcp.GateDiagDenyRatio {
			t.Fatalf("precondition: ratio denial expected, got %+v", q)
		}
		return rtDiag(q)
	}
	noCanary := func(t *testing.T, frame, canary string) {
		t.Helper()
		// Rule values are closed allowlisted codes (SECRET_LIKE_TOKEN_DENIED
		// shares a word with the canary); scan everything else byte-wise.
		frame = rtRuleValue.ReplaceAllString(frame, `"rule":"R"`)
		for i := 0; i+6 <= len(canary); i++ {
			if strings.Contains(frame, canary[i:i+6]) {
				t.Fatalf("envelope carries canary substring %q: %s", canary[i:i+6], frame)
			}
		}
	}
	t.Run("WP2-13_no_raw_value", func(t *testing.T) {
		frame := attributed(canaryA, false)
		noCanary(t, frame, canaryA)
		if !strings.Contains(frame, `"field_path":"findings[0].claim"`) {
			t.Fatalf("attribution must survive only as a sanitized path: %s", frame)
		}
	})
	t.Run("WP2-14_no_dynamic_key", func(t *testing.T) {
		frame := attributed("SYNTH_KEY_CANARY_ABC", true)
		noCanary(t, frame, "SYNTH_KEY_CANARY_ABC")
	})
	t.Run("WP2-15_no_length_signal", func(t *testing.T) {
		if a, b := attributed(canaryA, false), attributed(canaryB, false); a != b {
			t.Fatalf("attributed envelope differs by secret length:\nA=%s\nB=%s", a, b)
		}
		if a, b := attributed(canaryA, true), attributed(canaryB, true); a != b {
			t.Fatalf("dynamic-key envelope differs by key length:\nA=%s\nB=%s", a, b)
		}
		// Collapsed frame: a credential-adjacent value of either length.
		frame := func(canary string) string {
			p := map[string]any{"summary": "ok", "findings": rtWithFinding(rtCleanFindings(4), 1, "claim", "token "+rtSKKey+" "+canary)}
			return rtDiag(quarantineFindings(rtInspect, "research", p))
		}
		if a, b := frame(canaryA), frame(canaryB); a != b || a != rtNotAllowed() {
			t.Fatalf("not-allowed envelope differs by length:\nA=%s\nB=%s", a, b)
		}
	})
}

// WP2-16: doc and code runs are never quarantined (doc may write, code has a
// harvested tree); a blocked doc run fails closed before any write.
func TestRedTeam_WP2_DocReplayGuardMonotonic(t *testing.T) {
	eligible := map[string]any{"summary": "ok", "findings": rtWithFinding(rtCleanFindings(10), 4, "claim", "```x")}
	if q := quarantineFindings(rtInspect, "research", eligible); !q.ok {
		t.Fatalf("precondition: the same draft is quarantinable in research mode: %+v", q)
	}
	for _, mode := range []string{"doc", "code"} {
		if q := quarantineFindings(rtInspect, mode, eligible); q.ok || q.payload != nil || q.deny != mcp.GateDiagDenyMode {
			t.Fatalf("WP2-16 quarantine_denied: %s mode must never quarantine: %+v", mode, q)
		}
	}
	t.Run("WP2-16_quarantine_denied_doc_writes_nothing", func(t *testing.T) {
		w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			findings := rtWithFinding(rtCleanFindings(10), 4, "claim", "```x")
			return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "文档已更新", "findings": findings},
				DocUpdates: map[string]string{"blk_001": goodDocBody}}, nil
		})
		w.cfg.Sidecar.ModeFallbackPools = nil
		res, err := w.Run(context.Background(), docRequest(primaryPool))
		if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil || res.DocReconcileRequired {
			t.Fatalf("blocked doc run must fail closed without a write: err=%v res=%+v", err, res)
		}
		if prov.revision != 1 || prov.sections[0].Content != "待撰写" {
			t.Fatalf("blocked doc run wrote the document: revision %d", prov.revision)
		}
	})
}
