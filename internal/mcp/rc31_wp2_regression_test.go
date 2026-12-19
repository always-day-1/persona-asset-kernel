package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const (
	wp2OperationID = "56922917169954028652b100d7d85a94"
	wp2SHA256      = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestWP2KnownRelPathsAlignOuterHostPathPrecheck(t *testing.T) {
	// The first path segment ends in '+', so the context-free host-path
	// precheck sees a new absolute candidate at the next slash. The structural
	// classifier masks the exact registered relative path and passes it.
	const rel = "c++/bar/baz.go"
	set := redaction.New(redaction.Config{KnownRelPaths: []string{rel}}).RelPathSet()
	srv := NewServer(newSidecarTestConfig(), nil, nil, nil)
	payload := []byte(`{"status":"OK","summary":"检查 ` + rel + ` 的调用链"}`)

	if !srv.leaksToL1(payload) {
		t.Fatal("without the request-scoped path set the precheck should block")
	}
	if srv.leaksToL1(payload, set) {
		t.Fatal("known repository-relative path must pass the outer backstop")
	}
	if !srv.leaksToL1([]byte(`{"summary":"/home/u/private/`+rel+`"}`), set) {
		t.Fatal("known-path exemption must not cover a host prefix")
	}

	// A sensitive in-repo filename keeps the stricter new-segment boundary:
	// prefix/<known-path> is not the registered exact relative path.
	const sensitive = "mcp/internal/runtimepath/local_secrets.go"
	sensitiveSet := redaction.New(redaction.Config{KnownRelPaths: []string{sensitive}}).RelPathSet()
	if !srv.leaksToL1([]byte(`{"summary":"prefix/`+sensitive+`"}`), sensitiveSet) {
		t.Fatal("new segment before a known sensitive path must remain blocked")
	}
}

func TestWP2OperationIDExemptionIsExactPathOnly(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, nil)
	op := wp2OperationID
	allowed := map[string]string{
		"doc_gate":             `{"verification":{"doc_gate":{"committed":true,"operation_id":"` + op + `"}}}`,
		"doc_gate_with_suffix": `{"verification":{"doc_gate":{"operation_id":"` + op + `-1"}}}`,
		"cancel_root":          `{"code":"REQUEST_CANCELLED","error_code":"REQUEST_CANCELLED","operation_id":"` + op + `"}`,
		"error_details":        `{"code":"DOC_PATCH_FAILED","error_code":"DOC_PATCH_FAILED","details":{"operation_id":"` + op + `"}}`,
		"details_only":         `{"details":{"operation_id":"` + op + `"}}`,
		"full_rpc_result":      `{"result":{"structuredContent":{"code":"REQUEST_CANCELLED","operation_id":"` + op + `"}}}`,
	}
	for name, payload := range allowed {
		t.Run("allow_"+name, func(t *testing.T) {
			if srv.leaksToL1([]byte(payload)) {
				t.Fatalf("exact kernel operation path should pass: %s", payload)
			}
		})
	}

	blocked := map[string]string{
		"findings":          `{"findings":[{"operation_id":"` + op + `"}]}`,
		"findings_in_error": `{"code":"REQUEST_CANCELLED","findings":[{"operation_id":"` + op + `"}]}`,
		"nested_doc_gate":   `{"findings":{"verification":{"doc_gate":{"operation_id":"` + op + `"}}}}`,
		"findings_details":  `{"findings":{"details":{"operation_id":"` + op + `"}}}`,
		"bare_root":         `{"operation_id":"` + op + `"}`,
		"success_root":      `{"status":"OK","operation_id":"` + op + `"}`,
		"invalid_at_gate":   `{"verification":{"doc_gate":{"operation_id":"` + strings.Repeat("a", 64) + `"}}}`,
	}
	for name, payload := range blocked {
		t.Run("block_"+name, func(t *testing.T) {
			if !srv.leaksToL1([]byte(payload)) {
				t.Fatalf("non-exempt or invalid operation_id must remain gated: %s", payload)
			}
		})
	}

	original := []byte(allowed["doc_gate"])
	if srv.leaksToL1(original) {
		t.Fatal("expected allowed payload")
	}
	if !strings.Contains(string(original), op) {
		t.Fatal("scan-only neutralization mutated the original response bytes")
	}
}

func TestWP2StderrSHA256ExemptionIsStrictAndScoped(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, nil)
	valid := wp2SHA256
	allowed := map[string]string{
		"cancel_root":   `{"code":"REQUEST_CANCELLED","error_code":"REQUEST_CANCELLED","stderr_sha256":"` + valid + `"}`,
		"error_details": `{"code":"DOC_PATCH_FAILED","details":{"stderr_sha256":"` + valid + `"}}`,
		"details_only":  `{"details":{"stderr_sha256":"` + valid + `"}}`,
		"empty_hash":    `{"code":"REQUEST_CANCELLED","stderr_sha256":""}`,
	}
	for name, payload := range allowed {
		t.Run("allow_"+name, func(t *testing.T) {
			if srv.leaksToL1([]byte(payload)) {
				t.Fatalf("valid terminal stderr_sha256 should pass: %s", payload)
			}
		})
	}

	blocked := map[string]string{
		"findings":        `{"findings":[{"stderr_sha256":"` + valid + `"}]}`,
		"doc_gate":        `{"verification":{"doc_gate":{"stderr_sha256":"` + valid + `"}}}`,
		"success_root":    `{"status":"OK","stderr_sha256":"` + valid + `"}`,
		"uppercase":       `{"code":"REQUEST_CANCELLED","stderr_sha256":"` + strings.Repeat("A", 64) + `"}`,
		"short":           `{"code":"REQUEST_CANCELLED","stderr_sha256":"` + strings.Repeat("a", 63) + `"}`,
		"non_hex":         `{"code":"REQUEST_CANCELLED","stderr_sha256":"` + strings.Repeat("g", 64) + `"}`,
		"malicious_url":   `{"code":"REQUEST_CANCELLED","stderr_sha256":"https://internal.example.invalid/canary"}`,
		"nested_in_error": `{"code":"REQUEST_CANCELLED","findings":{"stderr_sha256":"` + valid + `"}}`,
	}
	for name, payload := range blocked {
		t.Run("block_"+name, func(t *testing.T) {
			if !srv.leaksToL1([]byte(payload)) {
				t.Fatalf("non-exempt/invalid stderr_sha256 must remain gated: %s", payload)
			}
		})
	}
}

func TestWP2CancelWithProviderStderrKeepsLifecycleAndNoMarker(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &dockernel.DocCommitError{
			Code:            dockernel.CodeRequestCancelled,
			Phase:           "doc_commit",
			Action:          "doc_patch",
			Reason:          "cancelled",
			WriteStarted:    true,
			Uncertain:       true,
			Partial:         true,
			ChangedSections: []string{"s1"},
			Revision:        "2",
			OperationID:     wp2OperationID,
			StderrSHA256:    wp2SHA256,
			Cause:           context.Canceled,
		}
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "取消写入",
	})
	if !reply.isError || strings.Contains(reply.raw, CodeControlPlaneLeakBlocked) {
		t.Fatalf("provider stderr hash swallowed the cancel frame: %s", reply.raw)
	}
	var body struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	sc := body.Structured
	for key, want := range map[string]any{
		"code":          CodeRequestCancelled,
		"phase":         "doc_commit",
		"action":        "doc_patch",
		"write_started": true,
		"uncertain":     true,
		"partial":       true,
		"revision":      "2",
		"operation_id":  wp2OperationID,
		"stderr_sha256": wp2SHA256,
	} {
		if sc[key] != want {
			t.Fatalf("%s=%v want %v in %+v", key, sc[key], want, sc)
		}
	}
	if sc["started"] != true || sc["budget_reserved"] != true {
		t.Fatalf("started/budget_reserved missing: %+v", sc)
	}
	changed, _ := sc["changed_sections"].([]any)
	if len(changed) != 1 || changed[0] != "s1" {
		t.Fatalf("changed_sections=%v, want [s1]", sc["changed_sections"])
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || budget["scope"] != BudgetScopeDaemonProcess || budget["reservation_seq"] != float64(1) {
		t.Fatalf("worker_budget/reservation_seq missing: %+v", sc["worker_budget"])
	}

	// A provider marker placed in the hash field is not a hash. The closed
	// error sanitizer drops it, and it never appears in the terminal response.
	const marker = "PROVIDER_STDERR_CANARY_7F3A9C"
	worker.fn = func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &dockernel.DocCommitError{
			Code: dockernel.CodeRequestCancelled, Phase: "doc_commit", Action: "doc_patch",
			WriteStarted: true, Uncertain: true, OperationID: wp2OperationID,
			StderrSHA256: marker, Cause: context.Canceled,
		}
	}
	reply = callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "取消写入",
	})
	if strings.Contains(reply.raw, marker) {
		t.Fatalf("provider stderr marker leaked into response: %s", reply.raw)
	}
	if strings.Contains(reply.raw, CodeControlPlaneLeakBlocked) {
		t.Fatalf("invalid optional hash should be dropped, not kill the lifecycle frame: %s", reply.raw)
	}
}

func TestWP2FinalLeakAuditRecordsSanitizedRuleAndFieldPath(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{
			"status":   "OK",
			"findings": []any{map[string]any{"operation_id": wp2OperationID}},
		}}, nil
	}}
	srv, logPath := newEventServer(t, worker)
	srv.sidecarGate = nil // exercise the outer backstop directly
	resp := callFresh(srv)
	if resp.Error == nil || resp.Error.Message != CodeControlPlaneLeakBlocked {
		t.Fatalf("expected outer control-plane block, got %+v", resp)
	}

	var final map[string]any
	for _, event := range wp6ReadEvents(t, logPath) {
		if event["event"] == "security_decision" && event["decision"] == auditlog.DecisionFinalLeakBlocked {
			final = event
		}
	}
	if final == nil {
		t.Fatal("missing final_leak_blocked security event")
	}
	if final["reason"] != "raw_identifier" || final["rule"] != "RAW_LONG_IDENTIFIER_DENIED" {
		t.Fatalf("missing sanitized reason/rule: %+v", final)
	}
	if final["field_path"] != "findings[0].operation_id" {
		t.Fatalf("field_path=%v, want findings[0].operation_id: %+v", final["field_path"], final)
	}
	rawLog := readEventLog(t, logPath)
	if strings.Contains(rawLog, wp2OperationID) {
		t.Fatalf("audit log contains raw operation_id value: %s", rawLog)
	}
}
