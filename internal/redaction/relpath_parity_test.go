package redaction

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func relPathParityVerdicts(t *testing.T, text string, rels []string) (Verdict, Verdict) {
	t.Helper()
	g := New(Config{KnownRelPaths: rels})
	payload, _ := json.Marshal(map[string]any{"summary": text})
	gateVerdict := g.InspectJSON(map[string]any{"summary": text})
	structVerdict := InspectStructuralJSONWithRelPaths(payload, g.RelPathSet())
	return gateVerdict, structVerdict
}

func TestRelPathSetAlignsGateAndStructuralBackstop(t *testing.T) {
	cases := []struct {
		name string
		text string
		rel  string
	}{
		{
			name: "sensitive_filename",
			text: "检查 mcp/internal/runtimepath/local_secrets.go 的调用链",
			rel:  "mcp/internal/runtimepath/local_secrets.go",
		},
		{
			name: "no_extension_after_intent_word",
			text: "检查 plugins/orchestration/bin/observer-hook 的行为",
			rel:  "plugins/orchestration/bin/observer-hook",
		},
		{
			name: "directory_prefix",
			text: "检查 plugins/orchestration/bin 目录",
			rel:  "plugins/orchestration/bin/observer-hook",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gateV, structV := relPathParityVerdicts(t, tc.text, []string{tc.rel})
			if !gateV.Passed {
				t.Fatalf("gate rejected known relative path: %+v", gateV.Violations)
			}
			if !structV.Passed {
				t.Fatalf("structural backstop rejected known relative path: %+v", structV.Violations)
			}
		})
	}
}

func TestRelPathSetNeverExemptsHostPathsOrBoundaryExpansions(t *testing.T) {
	rel := "mcp/internal/runtimepath/local_secrets.go"
	cases := []struct {
		name string
		text string
	}{
		{"home_prefix", "/home/u/private/mcp/internal/runtimepath/local_secrets.go"},
		{"tmp_prefix", "/tmp/work/mcp/internal/runtimepath/local_secrets.go"},
		{"data_prefix", "/data00/work/mcp/internal/runtimepath/local_secrets.go"},
		{"dotdot", "../../etc/passwd"},
		{"leading_slash_on_known", "/mcp/internal/runtimepath/local_secrets.go"},
		{"new_segment", "prefix/mcp/internal/runtimepath/local_secrets.go"},
		{"encoded_home", `\u002fhome\u002fu\u002fprivate\u002fnotes.md`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gateV, structV := relPathParityVerdicts(t, tc.text, []string{rel})
			if gateV.Passed {
				t.Fatalf("gate unexpectedly passed %q", tc.text)
			}
			if structV.Passed {
				t.Fatalf("structural backstop unexpectedly passed %q", tc.text)
			}
		})
	}
}

func TestKnownPathIsExactOnlyForCompleteRelativePath(t *testing.T) {
	g := New(Config{KnownRelPaths: []string{"mcp/internal/runtimepath/local_secrets.go"}})
	for _, text := range []string{
		"/mcp/internal/runtimepath/local_secrets.go",
		"prefix/mcp/internal/runtimepath/local_secrets.go",
		"mcp/internal/runtimepath/local_secrets.go/extra",
		"mcp/internal/runtimepath/local_secrets.go.bak",
	} {
		if g.knownRelPaths.isExact(text) {
			t.Fatalf("boundary expansion must not be registered as the exact known path: %q", text)
		}
	}
}

func TestWithRelPathSetDoesNotMutateSharedGate(t *testing.T) {
	base := New(Config{})
	set := New(Config{KnownRelPaths: []string{"internal/runtimepath/local_secrets.go"}}).RelPathSet()
	if set == nil {
		t.Fatal("expected non-empty rel path set")
	}
	joined := base.WithRelPathSet(set)
	if joined == base {
		t.Fatal("empty receiver should still return a request-private shallow copy")
	}
	if base.RelPathSet() != nil {
		t.Fatal("shared base gate was mutated by WithRelPathSet")
	}
	if joined.RelPathSet() == nil {
		t.Fatal("joined gate lost request paths")
	}
	again := base.WithRelPathSet(set)
	if again.RelPathSet() == nil || base.RelPathSet() != nil {
		t.Fatal("repeated WithRelPathSet must remain isolated")
	}
}

func TestSanitizeFieldPathWhitelistAndTruncation(t *testing.T) {
	cases := map[string]string{
		"findings[0].claim":                      "findings[0].claim",
		"verification.source_index.cache_status": "verification.source_index.cache_status",
		"summary":                                "summary",
		"$":                                      "$",
		"$.findings[0].path":                     "$.findings[0].path",
		"CANARY_SECRET_X991":                     "*",
		"findings[0].CANARY_SECRET_X991":         "findings[0].*",
		"verification.CANARY_SECRET_X991":        "verification.*",
	}
	for raw, want := range cases {
		if got := SanitizeFieldPath(raw); got != want {
			t.Fatalf("SanitizeFieldPath(%q)=%q want %q", raw, got, want)
		}
	}
	long := strings.Repeat("CANARY_SECRET_X991.", 40) + "value"
	if got := SanitizeFieldPath(long); strings.Contains(got, "CANARY") || len(got) > 128 {
		t.Fatalf("long malicious path not bounded/sanitized: %q", got)
	}

	v := Verdict{Passed: false}
	for i := 0; i < 12; i++ {
		v.Violations = append(v.Violations, Violation{
			RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary",
			FieldPath: "findings[" + strconv.Itoa(i) + "].claim",
		})
	}
	summary := v.AuditSummary()
	paths, _ := summary["field_paths"].([]string)
	if len(paths) != 8 || summary["field_paths_truncated"] != true {
		t.Fatalf("field path cap/truncation wrong: %+v", summary)
	}
	for _, p := range paths {
		if strings.Contains(p, "CANARY") || !strings.Contains(p, "claim") {
			t.Fatalf("unexpected sanitized path: %q", p)
		}
	}

	unknown := Verdict{Violations: []Violation{{
		RuleID: "HOST_ABS_PATH_DENIED", FieldPath: "CANARY_SECRET_X991",
	}}}
	if got := unknown.AuditSummary()["field_paths"].([]string); len(got) != 1 || got[0] != "*" {
		t.Fatalf("unknown key must collapse to *: %+v", got)
	}

	// Rewrite feedback is the L2 repair channel and must keep the exact path;
	// only audit summaries are sanitized.
	feedback := unknown.RewriteFeedback()
	if len(feedback) != 1 || feedback[0].FieldPath != "CANARY_SECRET_X991" {
		t.Fatalf("rewrite feedback path must remain exact: %+v", feedback)
	}
}
