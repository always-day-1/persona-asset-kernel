package dockernel

import (
	"strings"
	"testing"
)

func TestProviderAndPatchCodesAllowOnlyKnownEnums(t *testing.T) {
	if got := knownProviderCode("PROVIDER_CANARY_7F3A"); got != "" {
		t.Fatalf("unknown provider code must be dropped, got %q", got)
	}
	if got := knownProviderCode("/home/u/private/provider"); got != "" {
		t.Fatalf("path-like provider code must be dropped, got %q", got)
	}
	if got := knownProviderCode("DOC_BASE_CHANGED"); got != "DOC_BASE_CHANGED" {
		t.Fatalf("known provider code dropped: %q", got)
	}

	for _, code := range []string{"PROVIDER_CANARY_7F3A", "/home/u/private/notes.md", "BAD CODE"} {
		if got := patchFailureCode(nil, PatchResult{Applied: false, ErrorCode: code}); got != CodePatchFailed {
			t.Fatalf("patch code %q => %q want %s", code, got, CodePatchFailed)
		}
	}
	if got := patchFailureCode(nil, PatchResult{ErrorCode: "DOC_BASE_CHANGED: stale revision"}); got != CodeBaseChanged {
		t.Fatalf("known patch code not preserved: %q", got)
	}
}

func TestDocCommitErrorL1DetailsDropMalformedValues(t *testing.T) {
	e := &DocCommitError{
		Code:             "PROVIDER_CANARY_7F3A",
		CurrentRevision:  "rev/../../etc/passwd",
		Revision:         "https://internal.example/doc",
		ConflictSections: []string{"bad section id", "ok_sec"},
		ChangedSections:  []string{"../escape"},
		OperationID:      "op-2",
		Partial:          true,
		Uncertain:        true,
		Phase:            "worker_run",
		Action:           "doc_patch",
		Reason:           "cancelled",
		WriteStarted:     true,
		ProviderCode:     "PROVIDER_CANARY_7F3A",
		ExitCode:         999,
		StderrSHA256:     "NOT_A_HASH",
	}
	d := e.L1ErrorDetails()
	if d["code"] != CodePatchFailed || d["error_code"] != CodePatchFailed {
		t.Fatalf("unknown outer code must fall back to %s: %+v", CodePatchFailed, d)
	}
	for _, key := range []string{"provider_code", "revision", "current_revision", "operation_id", "changed_sections", "exit_code", "stderr_sha256"} {
		if _, exists := d[key]; exists {
			t.Fatalf("malformed field %q survived: %+v", key, d)
		}
	}
	conflicts, _ := d["conflict_sections"].([]string)
	if len(conflicts) != 1 || conflicts[0] != "ok_sec" {
		t.Fatalf("invalid conflict ids must be dropped while valid one stays: %+v", d["conflict_sections"])
	}
	if d["phase"] != "worker_run" || d["action"] != "doc_patch" || d["write_started"] != true {
		t.Fatalf("valid lifecycle facts dropped: %+v", d)
	}

	op := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	good := &DocCommitError{
		Code: CodeRequestCancelled, CurrentRevision: "2", Revision: "2",
		ChangedSections: []string{"blk_001"}, OperationID: op + "-3",
		ProviderCode: "DOC_BASE_CHANGED", ExitCode: 7, StderrSHA256: hash,
	}
	out := good.L1ErrorDetails()
	if out["operation_id"] != op+"-3" || out["revision"] != "2" || out["provider_code"] != "DOC_BASE_CHANGED" ||
		out["exit_code"] != 7 || out["stderr_sha256"] != hash {
		t.Fatalf("valid fields were not preserved: %+v", out)
	}
}
