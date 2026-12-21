package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// diagBlockedError mimics the sidecar gate block: a stable code plus a raw,
// unsanitized diagnostic that the MCP layer must rebuild from its closed schema.
type diagBlockedError struct{ diag map[string]any }

func (e *diagBlockedError) Error() string                    { return redaction.CodeBlocked }
func (e *diagBlockedError) L1GateDiagnostic() map[string]any { return e.diag }

const w2aCanary = "W2ACANARYQ7X"

func rawDiag(category, rule, path string) map[string]any {
	return map[string]any{
		"reason":           GateDiagReasonQuarantineDenied,
		"quarantine":       GateDiagDenyRatio,
		"violation_count":  1,
		"findings_total":   4,
		"findings_blocked": 2,
		"restricted":       false,
		"violations":       []any{map[string]any{"rule": rule, "category": category, "field_path": path}},
	}
}

// The terminal frame carries a closed, content-free diagnostic and still
// passes the outer L1 backstop (callTool fails on a -32003 replacement).
func TestW2AGateDiagnosticReachesL1ContentFree(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &diagBlockedError{diag: rawDiag("raw_source", "FENCED_CODE_BLOCK_DENIED", "findings[2].claim_"+w2aCanary)}
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if !reply.isError {
		t.Fatalf("expected isError: %s", reply.raw)
	}
	if strings.Contains(reply.raw, w2aCanary) {
		t.Fatalf("model-chosen key leaked through the diagnostic: %s", reply.raw)
	}
	var body struct {
		Content    []struct{ Text string } `json:"content"`
		Structured struct {
			Code string         `json:"code"`
			Diag map[string]any `json:"gate_diagnostic"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Content) != 1 || body.Content[0].Text != redaction.CodeBlocked {
		t.Fatalf("bare stable code required, got %+v", body.Content)
	}
	d := body.Structured.Diag
	if d["schema"] != GateDiagnosticSchema || d["reason"] != GateDiagReasonQuarantineDenied || d["quarantine"] != GateDiagDenyRatio {
		t.Fatalf("closed diagnostic fields wrong: %+v", d)
	}
	list, _ := d["violations"].([]any)
	if len(list) != 1 {
		t.Fatalf("want one attributed violation, got %+v", d)
	}
	item := list[0].(map[string]any)
	if item["rule"] != "FENCED_CODE_BLOCK_DENIED" || item["category"] != "raw_source" || item["field_path"] != "findings[2].*" {
		t.Fatalf("violation not reduced to closed tokens: %+v", item)
	}
}

// A credential violation suppresses all attribution: two blocks whose only
// difference is which finding holds the credential yield identical frames, so
// the envelope cannot be used as a credential-location probe.
func TestW2AGateDiagnosticCredentialIsNotAnOracle(t *testing.T) {
	a := SanitizeGateDiagnostic(rawDiag("credential", "CRED_PRIVATE_KEY", "findings[1].claim"))
	b := SanitizeGateDiagnostic(rawDiag("credential", "CREDENTIAL_ASSIGN_DENIED", "findings[3].symbol"))
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatalf("credential diagnostics differ by location:\n%s\n%s", ja, jb)
	}
	if _, has := a["violations"]; has || a["quarantine"] != GateDiagNotAllowed || len(a) != 4 {
		t.Fatalf("credential diagnostic must be the fixed attribution-free envelope: %s", ja)
	}
	// Identical to a non-credential red-line denial: the frame cannot confirm
	// that a credential exists at all.
	root := rawDiag("raw_source", "FENCED_CODE_BLOCK_DENIED", "summary")
	root["quarantine"] = GateDiagDenyRootOrSummary
	if jr, _ := json.Marshal(SanitizeGateDiagnostic(root)); string(jr) != string(ja) {
		t.Fatalf("credential and root/summary denials differ:\n%s\n%s", ja, jr)
	}
	for _, leak := range []string{"findings[1]", "findings[3]", "CRED_", "CREDENTIAL_"} {
		if strings.Contains(string(ja), leak) {
			t.Fatalf("credential diagnostic leaks %q: %s", leak, ja)
		}
	}
}

// Unknown reasons, deny codes, categories and host-registered custom rule IDs
// never pass verbatim; integers are bounded; unknown keys are dropped.
func TestW2AGateDiagnosticClosedSchema(t *testing.T) {
	in := map[string]any{
		"reason":          "free text " + w2aCanary,
		"quarantine":      "maybe",
		"violation_count": 3,
		"findings_total":  -1,
		"excerpt":         w2aCanary,
		"violations": []any{
			map[string]any{"rule": "CUSTOM_" + w2aCanary, "category": "codename", "field_path": "summary"},
			map[string]any{"rule": "HOST_ABS_PATH_DENIED", "category": "plan_a_boundary", "field_path": "gaps[0]"},
		},
	}
	out := SanitizeGateDiagnostic(in)
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), w2aCanary) {
		t.Fatalf("closed schema leaked input text: %s", raw)
	}
	if out["reason"] != GateDiagReasonRewriteExhausted || out["quarantine"] != GateDiagDenyNone {
		t.Fatalf("unknown enums must collapse to defaults: %s", raw)
	}
	if _, ok := out["findings_total"]; ok {
		t.Fatalf("negative integer must be dropped: %s", raw)
	}
	allowed := map[string]bool{"schema": true, "outcome": true, "reason": true, "quarantine": true,
		"violation_count": true, "findings_total": true, "findings_blocked": true, "restricted": true,
		"recoverable": true, "violations": true, "violations_truncated": true}
	for k := range out {
		if !allowed[k] {
			t.Fatalf("unexpected key %q in %s", k, raw)
		}
	}
	list := out["violations"].([]map[string]any)
	if list[1]["rule"] != "OTHER" || list[1]["category"] != "other" {
		t.Fatalf("custom rule/category must collapse: %s", raw)
	}
}

// The exported predicate is the single source for both layers.
func TestW2AUnsafeMetadataExportMatchesBackstop(t *testing.T) {
	// Credential-shaped samples are assembled at runtime so the repository
	// privacy scan never sees literal key material.
	pw, bearer, pk := "pass"+"word", "Bear"+"er", "PRIV"+"ATE"
	cases := map[string]string{
		"plain prose about the retry loop":   "",
		"```go":                              "raw_source",
		"diff --git a/x b/x":                 "raw_source",
		"class Widget { holds state":         "raw_source",
		pw + " = hunter2hunter2":             "credential",
		"Authorization: " + bearer + " zq9x": "credential",
		"-----BEGIN RSA " + pk + " KEY-----": "credential",
	}
	srv := NewServer(newSidecarTestConfig(), nil, nil, nil)
	for value, want := range cases {
		if got := UnsafeMetadataCategory(value); got != want {
			t.Errorf("%q: category %q, want %q", value, got, want)
		}
		payload, _ := json.Marshal(map[string]any{"summary": value})
		hit, blocked := srv.inspectL1Payload(payload, nil)
		if (want != "") != UnsafeMetadataHit(value) {
			t.Errorf("%q: predicate disagrees with expectation", value)
		}
		if want != "" && (!blocked || hit.Rule == "") {
			t.Errorf("%q: outer backstop must still block", value)
		}
	}
}
