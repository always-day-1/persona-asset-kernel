package receipt

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactValidReceipt(t *testing.T) {
	in := ControlPlaneReceipt{
		SchemaVersion: SchemaVersionV1,
		TaskID:        "task-001",
		Domain:        "repo",
		Status:        StatusOK,
		GateSummary:   "PASS(2/2)",
		ErrorCodes:    []string{},
		Metrics: Metrics{
			DurationMs:     120,
			Turns:          1,
			DiffFilesCount: 2,
		},
		ArtifactURLs:   []string{"https://git.internal.example.com/team/app/pulls/42"},
		NextActionType: NextActionReviewDraftPR,
	}
	out, violations := RedactForControlPlane(in)
	if len(violations) != 0 {
		t.Fatalf("expected zero violations, got %v", violations)
	}
	if out.Status != StatusOK {
		t.Fatalf("expected OK, got %s", out.Status)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("ValidateControlPlaneJSON failed: %v", err)
	}
}

func TestRedactBlocksCodeDiffBodyAndSecrets(t *testing.T) {
	cases := []struct {
		name    string
		summary string
	}{
		{"code_fence", "PASS ```go\nfunc secret() {}\n```"},
		{"diff_hunk", "@@ -10,4 +10,5 @@ func calc()"},
		{"multiline_doc_body", "Section 1 updated:\nConfidential roadmap paragraph"},
		{"code_declaration", "func handleOrder(ctx context.Context) error"},
		{"oversized_free_text", strings.Repeat("a", MaxGateSummaryChars+20)},
		{"secret_token", "failed with " + "Bear" + "er " + "eyJhbGciOiJIUzI1NiJ9" + ".payload.sig"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := ControlPlaneReceipt{
				TaskID:         "task-leak",
				Domain:         "repo",
				Status:         StatusOK,
				GateSummary:    tc.summary,
				NextActionType: NextActionNone,
			}
			out, violations := RedactForControlPlane(in)
			if len(violations) == 0 {
				t.Fatalf("expected leak violation for %s", tc.name)
			}
			if out.Status == StatusOK {
				t.Fatalf("status must not remain OK when leak blocked")
			}
			if out.GateSummary != "REDACTED_BY_CONTROL_PLANE_GATE" {
				t.Fatalf("expected redacted gate_summary, got %q", out.GateSummary)
			}
			foundCode := false
			for _, c := range out.ErrorCodes {
				if c == CodeControlPlaneLeakBlocked {
					foundCode = true
				}
			}
			if !foundCode {
				t.Fatalf("expected %s in error_codes, got %v", CodeControlPlaneLeakBlocked, out.ErrorCodes)
			}
		})
	}
}

func TestValidateControlPlaneJSONRejectsUnknownFields(t *testing.T) {
	raw := []byte(`{
		"schema_version": "ControlPlaneReceipt.v1",
		"task_id": "t-1",
		"domain": "doc",
		"status": "OK",
		"gate_summary": "PASS(1/1)",
		"error_codes": [],
		"metrics": {"duration_ms": 10, "turns": 1, "diff_files_count": 1},
		"artifact_urls": [],
		"next_action_type": "NONE",
		"raw_body": "smuggled document text"
	}`)
	if err := ValidateControlPlaneJSON(raw); err == nil {
		t.Fatalf("expected ValidateControlPlaneJSON to reject unknown field raw_body")
	}
}
