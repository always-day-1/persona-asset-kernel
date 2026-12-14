package redaction

import (
	"slices"
	"strings"
	"testing"
)

func TestRelativePathsWithBracketSegmentsPass(t *testing.T) {
	g := New(Config{})
	for _, s := range []string{
		"app/(auth)/login/page.tsx renders LoginForm",
		"app/[id]/edit/page.tsx and app/(shop)/[slug]/cart/page.tsx",
		"src/routes/{lang}/docs/index.md",
		"internal/config/config.go:ResolveSidecarPool L310-L335",
		"见 internal/sidecar/worker.go 的 runOnce 与 Kernel.harvestAgent",
		"（internal/repokernel/agent.go）、./scripts/privacy-check.sh",
	} {
		if v := g.InspectJSON(map[string]any{"claim": s}); !v.Passed {
			t.Errorf("relative path refused %q: %+v", s, v.Violations)
		}
	}
	for _, s := range []string{
		"/(x)/custom/dir/file",
		"note (draft)/custom/dir/file",
		"see [ref]/custom/dir/file",
		"app/(a b)/custom/dir",
		"/srv/app/(auth)/login/page.tsx",
	} {
		if !HasHostAbsolutePath(s) {
			t.Errorf("absolute path accepted %q", s)
		}
	}
}

func TestViolationsCountOccurrencesWithoutEchoingText(t *testing.T) {
	g := New(Config{})
	v := g.InspectJSON(map[string]any{
		"summary": "paths /srv/a/x.go, /srv/b/y.go and 查看/data00/c/z, mail a@example.com or b@example.com",
	})
	got := map[string]int{}
	for _, item := range v.RewriteFeedback() {
		got[item.RuleID] = item.Occurrences
		if strings.Contains(item.Hint, "/srv/a") || strings.Contains(item.Hint, "example.com") {
			t.Fatalf("hint echoed offending text: %+v", item)
		}
	}
	if got["HOST_ABS_PATH_DENIED"] != 3 || got["EMAIL_ADDRESS_DENIED"] != 2 {
		t.Fatalf("unexpected occurrences %+v", got)
	}
}

func TestBriefByCategoryGroupsRulesAndFields(t *testing.T) {
	brief := BriefByCategory([]RewriteFeedbackItem{
		{FieldPath: "summary", RuleID: "HOST_ABS_PATH_DENIED", Category: "plan_a_boundary"},
		{FieldPath: "findings[2].claim", RuleID: "URL_SCHEME_DENIED", Category: "plan_a_boundary"},
		{FieldPath: "findings[2].claim", RuleID: "INLINE_CODE_EXCERPT_DENIED", Category: "raw_source"},
		{FieldPath: "$", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source"},
		{FieldPath: "x", RuleID: "NEW_RULE", Category: "future"},
	})
	if len(brief) != 3 || brief[0].Category != "future" || brief[1].Category != "plan_a_boundary" || brief[2].Category != "raw_source" {
		t.Fatalf("unexpected order %+v", brief)
	}
	pb := brief[1]
	if !slices.Equal(pb.Rules, []string{"HOST_ABS_PATH_DENIED", "URL_SCHEME_DENIED"}) ||
		!slices.Equal(pb.FieldPaths, []string{"summary", "findings[2].claim"}) ||
		!slices.Equal(pb.FieldNames, []string{"summary", "claim"}) || !strings.Contains(pb.Guidance, "repository-relative") {
		t.Fatalf("plan_a_boundary brief %+v", pb)
	}
	if brief[0].Guidance == "" || !slices.Equal(brief[2].FieldNames, []string{"claim", "$"}) {
		t.Fatalf("fallback or raw_source brief %+v", brief)
	}
}

func TestHasLeadingSlashPathMatchesWireRule(t *testing.T) {
	for s, want := range map[string]bool{
		"定位 /api/flow-definitions 与 /v1/messages 接口": true,
		"edit /internal/mcp/sidecar.go":              true,
		"策略/capture/fail":                            true,
		"~/project/x":                                true,
		"edit internal/mcp/sidecar.go":               false,
		"检查购物车/地址的读写":                                false,
		"review pkg/main.go and 1/2":                 false,
		"api route and health route":                 false,
	} {
		if got := HasLeadingSlashPath(s); got != want {
			t.Errorf("HasLeadingSlashPath(%q) = %v, want %v", s, got, want)
		}
	}
}
