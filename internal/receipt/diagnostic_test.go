package receipt

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDiagnosticExcerptKeepsRealErrors(t *testing.T) {
	want := "pkg/main.go:21:8: cannot use func(int) error\nclass not found: Parser\ndef lookup failed:\nmissing reference"
	input := ControlPlaneReceipt{TaskID: "verify", Domain: "repo", Status: StatusGateFailed, GateSummary: "FAIL", NextActionType: NextActionFixGate, DiagnosticExcerpt: want}
	out, violations := RedactForControlPlane(input)
	if out.DiagnosticExcerpt != want || len(violations) != 0 {
		t.Fatal(out, violations)
	}
	raw, err := json.Marshal(out)
	if err != nil || ValidateControlPlaneJSON(raw) != nil {
		t.Fatal("clean diagnostic rejected")
	}
	for _, item := range []string{
		"authorization: Bearer " + "exampleXYZ",
		"Cookie: id=exampleXYZ",
		"access_token=" + "exampleXYZ",
		"https://user:exampleXYZ" + "@source.example.org/test",
		`"password":` + `"exampleXYZ"`,
		"-----BEGIN PRIVATE " + "KEY-----\nexampleXYZ\n-----END PRIVATE " + "KEY-----",
		"ssh-ed25519 " + "exampleXYZ",
	} {
		input.DiagnosticExcerpt = want + "\n" + item
		clean, _ := RedactForControlPlane(input)
		if !strings.HasPrefix(clean.DiagnosticExcerpt, want) || strings.Contains(clean.DiagnosticExcerpt, "exampleXYZ") {
			t.Fatal("unsafe diagnostic")
		}
		untrusted, _ := json.Marshal(input)
		if ValidateControlPlaneJSON(untrusted) == nil {
			t.Fatal("unredacted diagnostic accepted")
		}
	}
	long := CleanDiagnostic("X" + strings.Repeat("界", 1000))
	if !utf8.ValidString(long) || len(long) > MaxDiagnosticBytes || len(long) < MaxDiagnosticBytes-3 {
		t.Fatal(len(long))
	}
	for _, body := range []string{"diff --git a/b b/b", "```go\nbody", "func sample() { return }", "def hidden():\n    return 1", "<document_body>raw"} {
		if CleanDiagnostic(body) != "" {
			t.Fatal("implementation or body in diagnostic")
		}
	}
}
