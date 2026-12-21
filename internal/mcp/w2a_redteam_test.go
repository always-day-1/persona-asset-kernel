package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// rtTerminalText runs one l2_worker_run through the full L1 tool-call path
// (handler, error envelope and the finalizeToolResponse backstop) and returns
// the terminal code plus the raw frame.
func rtTerminalText(t *testing.T, srv *Server, mode, ref string) (string, string) {
	t.Helper()
	params, _ := json.Marshal(map[string]any{"name": "l2_worker_run", "arguments": map[string]any{"mode": mode, "asset_ref": ref, "task_brief": "inspect"}})
	resp := srv.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"), params)
	raw, _ := json.Marshal(resp)
	if resp.Error != nil {
		return resp.Error.Message, string(raw)
	}
	res := resp.Result.(map[string]any)
	if isErr, _ := res["isError"].(bool); !isErr {
		return "", string(raw)
	}
	return res["content"].([]map[string]any)[0]["text"].(string), string(raw)
}

// WP2-01..03 at the L1 frame: whichever field holds a credential, and whether
// the red line was a credential, a cross-field recombination or a root
// violation, the complete terminal frame is byte-identical.
func TestRedTeam_WP2_CredentialOracle_TerminalFrame(t *testing.T) {
	raws := []map[string]any{
		{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyCredential, "violation_count": 3, "findings_total": 4, "restricted": true,
			"violations": []any{map[string]any{"rule": "UNSAFE_METADATA_DENIED", "category": "credential", "field_path": "findings[0].claim"}}},
		{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyCredential, "violation_count": 1, "findings_total": 10, "restricted": true,
			"violations": []any{map[string]any{"rule": "SECRET_LIKE_TOKEN_DENIED", "category": "credential", "field_path": "findings[1].path"}}},
		{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyCrossField, "violation_count": 2, "findings_total": 4,
			"violations": []any{map[string]any{"rule": "RAW_SOURCE_TOKEN_SMUGGLE", "category": "raw_source", "field_path": "findings[0].path"}}},
		{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyRootOrSummary, "violation_count": 1, "findings_total": 4,
			"violations": []any{map[string]any{"rule": "FENCED_CODE_BLOCK_DENIED", "category": "raw_source", "field_path": "summary"}}},
		// A credential surfacing only at the post-quarantine recheck.
		{"reason": GateDiagReasonRecheckFailed, "quarantine": GateDiagDenyNone, "violation_count": 1, "findings_total": 4, "findings_blocked": 1,
			"violations": []any{map[string]any{"rule": "UNSAFE_METADATA_DENIED", "category": "credential", "field_path": "gaps[0]"}}},
	}
	var frames []string
	for _, diag := range raws {
		srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
			return SidecarWorkerResult{GateAttempts: 3}, &diagBlockedError{diag: diag}
		}})
		code, raw := rtTerminalText(t, srv, "research", "repo_main")
		if code != redaction.CodeBlocked {
			t.Fatalf("want %s, got %s: %s", redaction.CodeBlocked, code, raw)
		}
		for _, leak := range []string{"credential", "findings[", "summary", "UNSAFE_METADATA", "SECRET_LIKE", "restricted", "recoverable", "violation_count"} {
			if strings.Contains(raw, leak) {
				t.Fatalf("terminal frame leaks %q: %s", leak, raw)
			}
		}
		frames = append(frames, raw)
	}
	for i := range frames[1:] {
		if frames[i+1] != frames[0] {
			t.Fatalf("red-line frames differ:\n%s\n%s", frames[0], frames[i+1])
		}
	}
	if !strings.Contains(frames[0], GateDiagNotAllowed) {
		t.Fatalf("frame must carry the fixed not-allowed outcome: %s", frames[0])
	}
}

// WP2-16/WP2-17: once a doc commit may have written (DocReconcileRequired),
// every non-success exit answers DO_NOT_REPLAY: the in-handler final gate and
// the outer L1 backstop alike. Before a possible write the plain codes stay.
func TestRedTeam_WP2_DocReplayGuardMonotonic(t *testing.T) {
	const doNotReplay = "DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY"
	for _, tc := range []struct {
		stage, mode, summary string
		reconcile            bool
		want                 string
	}{
		// Frozen sidecar gate hit on the final receipt.
		{"WP2-17_mcp_final_gate", "doc", "见 /home/u/private/notes.md", true, doNotReplay},
		// Frozen gate passes, the outer L1 unsafe-metadata backstop rejects.
		{"WP2-17_mcp_final_backstop", "doc", "状态由 class Widget { 承载", true, doNotReplay},
		{"WP2-16_worker_blocked", "doc", "", true, redaction.CodeBlocked},
		// Controls: no possible write, no replay lock.
		{"no_write_final_backstop", "doc", "状态由 class Widget { 承载", false, CodeControlPlaneLeakBlocked},
		{"research_final_backstop", "research", "状态由 class Widget { 承载", true, CodeControlPlaneLeakBlocked},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				if tc.summary == "" {
					return SidecarWorkerResult{}, &diagBlockedError{diag: map[string]any{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyMode}}
				}
				return SidecarWorkerResult{
					Payload:              map[string]any{"status": "PARTIAL", "summary": tc.summary, "gaps": []any{"Reconcile before any further write."}},
					DocReconcileRequired: tc.reconcile,
				}, nil
			}}
			srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
			srv.SetSidecarGate(redaction.New(redaction.Config{}))
			ref := "target_doc"
			if tc.mode == "research" {
				ref = "repo_main"
			}
			code, raw := rtTerminalText(t, srv, tc.mode, ref)
			if code != tc.want {
				t.Fatalf("stage=%s: terminal code %q want %q (%s)", tc.stage, code, tc.want, raw)
			}
			if strings.Contains(raw, "Widget") || strings.Contains(raw, "private") {
				t.Fatalf("blocked content reached L1: %s", raw)
			}
		})
	}
}
