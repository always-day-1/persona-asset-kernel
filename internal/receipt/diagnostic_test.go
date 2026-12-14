package receipt

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGateDiagnosticIsStructuredOnly(t *testing.T) {
	want := &GateDiagnostic{Category: "COMPILE", Gate: "go_test", RuleCode: "GO_UNDEFINED", Path: "pkg/main.go", Line: 21, LocationClass: "SOURCE", Symbol: "Parser"}
	input := ControlPlaneReceipt{TaskID: "verify", Domain: "repo", Status: StatusGateFailed, GateSummary: "FAIL", NextActionType: NextActionFixGate, Diagnostic: want}
	out, violations := RedactForControlPlane(input)
	if out.Diagnostic == nil || *out.Diagnostic != *want || len(violations) != 0 {
		t.Fatal(out, violations)
	}
	raw, err := json.Marshal(out)
	if err != nil || ValidateControlPlaneJSON(raw) != nil {
		t.Fatal("structured diagnostic rejected")
	}
	for _, bad := range []GateDiagnostic{
		{Category: "COMPILE", Gate: "go_test", RuleCode: "pkg/main.go:21:8: cannot use func(int) error"},
		{Category: "free text", Gate: "go_test", RuleCode: "GO_UNDEFINED"},
		{Category: "COMPILE", Gate: "go test ./...", RuleCode: "GO_UNDEFINED"},
		{Category: "COMPILE", Gate: "go_test", RuleCode: "GO_UNDEFINED", Path: "/srv/workspace/repo/main.go"},
		{Category: "COMPILE", Gate: "go_test", RuleCode: "GO_UNDEFINED", Path: "../escape.go"},
		{Category: "COMPILE", Gate: "go_test", RuleCode: "GO_UNDEFINED", Path: "a.go", Symbol: "x := secret"},
		{Category: "COMPILE", Gate: "go_test", RuleCode: "GO_UNDEFINED", Line: 3},
		{Category: "TEST", Gate: "go_test", RuleCode: "GO_TEST_FAILED", FailedTests: -1},
	} {
		input.Diagnostic = &bad
		clean, violations := RedactForControlPlane(input)
		if clean.Diagnostic != nil || len(violations) == 0 || clean.Status == StatusOK {
			t.Fatalf("diagnostic %+v crossed", bad)
		}
		untrusted, _ := json.Marshal(input)
		if ValidateControlPlaneJSON(untrusted) == nil {
			t.Fatalf("unvalidated diagnostic %+v accepted", bad)
		}
	}
	legacy := strings.Replace(string(raw), `"diagnostic":`, `"diagnostic_excerpt":"pkg/main.go:21: undefined","diagnostic":`, 1)
	if ValidateControlPlaneJSON([]byte(legacy)) == nil {
		t.Fatal("the retired multiline diagnostic_excerpt field is accepted")
	}
}
