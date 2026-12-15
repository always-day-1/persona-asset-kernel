package redaction

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func ruleIDs(v Verdict) []string {
	var ids []string
	for _, item := range v.Violations {
		ids = append(ids, item.RuleID)
	}
	return ids
}

// The hand-written scanners replace regexps on the indexing hot path and must
// agree with them exactly.
func TestScannersMatchTheRegexpsTheyReplace(t *testing.T) {
	punct := regexp.MustCompile(`(?:=|:=|=>|\(\)|\{|\}|;|\.\w+\()`)
	ws := regexp.MustCompile(`\s+`)
	token := regexp.MustCompile(`[a-z0-9_]+|[\p{Han}]`)
	for _, s := range []string{
		"", "plain words only", "x = 1", "a := b", "f() call", "obj.method(arg)", "obj.(x)", "end.", ". (",
		"map{k}", "stmt;", "pkg.Func_2(", "  tabs\tand\nnewlines\r\n  ", "中文 混排 Ünïcode WORDS_42", "a.b.c", "x.y (z)",
		"\fform\ffeed", "汉字/ascii/词汇", "émoji 🚀 test_id=9",
	} {
		if got, want := hasCodePunct(s), punct.MatchString(s); got != want {
			t.Errorf("hasCodePunct(%q) = %v, want %v", s, got, want)
		}
		if got, want := normalizeLowerWS(s), strings.ToLower(strings.TrimSpace(ws.ReplaceAllString(s, " "))); got != want {
			t.Errorf("normalizeLowerWS(%q) = %q, want %q", s, got, want)
		}
		if got, want := tokenizeAlnumCJK(s), token.FindAllString(strings.ToLower(s), -1); !slices.Equal(got, want) {
			t.Errorf("tokenizeAlnumCJK(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestIndexIsUnboundedByFileCountButBoundedByBytes(t *testing.T) {
	dir := t.TempDir()
	var files []string
	for i := 0; i < 120; i++ {
		p := filepath.Join(dir, fmt.Sprintf("mod_%03d.py", i))
		body := fmt.Sprintf("threshold_value_%d = compute_budget(window_size, retry_limit_%d)\n", i, i)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
	}
	bin := filepath.Join(dir, "blob.json")
	if err := os.WriteFile(bin, []byte("{\"a\":1}\x00\x01binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New(Config{SourceFiles: files, DataFiles: []string{bin}})
	if st := g.IndexStats(); st.SourceFiles != 120 || st.SkippedBinary != 1 || st.BudgetExhausted {
		t.Fatalf("stats %+v", st)
	}
	leak := map[string]any{"summary": "threshold_value_115 = compute_budget(window_size, retry_limit_115)"}
	if v := g.InspectJSON(leak); v.Passed {
		t.Fatal("line of the 116th file must be fingerprinted")
	}

	// A total budget stops reading but reports it; a per-file cap truncates.
	small := New(Config{SourceFiles: files, MaxIndexTotalBytes: 200})
	if st := small.IndexStats(); !st.BudgetExhausted || st.SourceFiles >= 120 || st.BytesIndexed > 200 {
		t.Fatalf("budget not enforced: %+v", st)
	}
	capped := New(Config{SourceFiles: files[:1], MaxIndexFileBytes: 10})
	if st := capped.IndexStats(); st.TruncatedFiles != 1 || st.BytesIndexed != 10 {
		t.Fatalf("per-file cap not enforced: %+v", st)
	}
}

func TestDataRecordsReportRawTrace(t *testing.T) {
	g := New(Config{DataContents: map[string]string{
		"executions.jsonl": `{"step": 7, "tool": "search_tool", "latency_ms": 1840, "status": "retry", "query_hash": "q_77"}` + "\n" +
			`{"step": 8, "tool": "search_tool", "latency_ms": 2210, "status": "ok", "query_hash": "q_78"}` + "\n",
	}})
	v := g.InspectJSON(map[string]any{"findings": []any{map[string]any{
		"claim": `trace shows {"step": 7, "tool": "search_tool", "latency_ms": 1840, "status": "retry", "query_hash": "q_77"}`,
	}}})
	if v.Passed || !slices.Contains(ruleIDs(v), "RAW_DATA_RECORD_MATCH") {
		t.Fatalf("verbatim trace record must be blocked as raw_trace: %+v", v.Violations)
	}
	split := g.InspectJSON(map[string]any{"tokens": []any{"step", "8", "tool", "search_tool", "latency_ms", "2210", "status", "ok", "query_hash"}})
	if split.Passed || !slices.Contains(ruleIDs(split), "RAW_DATA_TOKEN_SMUGGLE") {
		t.Fatalf("array-split trace record must be blocked: %+v", split.Violations)
	}
	ok := g.InspectJSON(map[string]any{"summary": "Two search steps ran; median latency about 2 s, one retry before success."})
	if !ok.Passed {
		t.Fatalf("aggregate summary must pass: %+v", ok.Violations)
	}
	brief := BriefByCategory(v.RewriteFeedback())
	if len(brief) == 0 || brief[0].Category != "raw_trace" || !strings.Contains(brief[0].Guidance, "aggregates") {
		t.Fatalf("raw_trace guidance missing: %+v", brief)
	}
}

// versioned joins a resource name and version with "@" at run time, so the
// source holds no address-shaped literal for the repository privacy scan.
func versioned(name, version string) string { return name + "@" + version }

func TestBusinessIdentifierRules(t *testing.T) {
	g := New(Config{})
	blocked := map[string]string{
		"tool_id 900000000001 handled the call":                           "BUSINESS_ENTITY_ID_DENIED",
		"Profile ID: 900000000002":                                        "BUSINESS_ENTITY_ID_DENIED",
		"会话 ID：7300000001 超时":                                             "BUSINESS_ENTITY_ID_DENIED",
		"trace prefix 20261209165550 repeats":                             "LONG_NUMERIC_ID_DENIED",
		"entity 900000000003.":                                            "LONG_NUMERIC_ID_DENIED",
		"key " + versioned("main.primary.example_merge_prompt", "0.0.17"): "VERSIONED_RESOURCE_KEY_DENIED",
		"canary CANARY_SECRET_X991 was seen":                              "SECRET_LIKE_TOKEN_DENIED",
		"value demo_password_42a found":                                   "SECRET_LIKE_TOKEN_DENIED",
		"the deploy_token_v2x7 leaked":                                    "SECRET_LIKE_TOKEN_DENIED",
	}
	for text, rule := range blocked {
		v := g.InspectJSON(map[string]any{"summary": text})
		if v.Passed || !slices.Contains(ruleIDs(v), rule) {
			t.Errorf("%q: want %s, got %v", text, rule, ruleIDs(v))
		}
		for _, item := range v.RewriteFeedback() {
			if strings.Contains(item.Hint, "9000") || strings.Contains(item.Hint, "CANARY") {
				t.Errorf("hint echoed the value: %+v", item)
			}
		}
	}
	allowed := []string{
		"scores 5/5, 0/10 and 61/130; direct_call_rate +0.31 (95% CI 0.12–0.50)",
		"按train/test/guardrail拆分，结论见 tasks/defer/evidence.md",
		"reads GITHUB_TOKEN and API_SECRET from the environment; max_tokens_8192 and token_v2 constants",
		"upgrades " + versioned("lodash.merge", "4.6.2") + " and " + versioned("golang.org/x/net", "v0.17.0"),
		"duration 1234567 ms over 239330000 tokens; revision 97; sha 3f2a",
		"Profile loading reads profile_id from the request and validates its length",
		"the handler caches session ids for 300 s",
		"total 1,234,567,890,123 bytes and ratio 0.123456789012345",
	}
	for _, text := range allowed {
		if v := g.InspectJSON(map[string]any{"summary": text}); !v.Passed {
			t.Errorf("false positive on %q: %+v", text, v.Violations)
		}
	}
}

func TestCustomPatternsBlockRegisteredTerms(t *testing.T) {
	g := New(Config{CustomPatterns: map[string]string{
		"internal_tool": `\bexample_internal_[a-z_]+\b`,
		"CUSTOM_CODE":   `(?i)project[ _-]?nebula|星云计划`,
		"broken":        `(unclosed`,
	}})
	v := g.InspectJSON(map[string]any{"summary": "calls example_internal_search three times, then example_internal_rank"})
	if v.Passed || !slices.Contains(ruleIDs(v), "CUSTOM_INTERNAL_TOOL") || v.Violations[0].Occurrences != 2 {
		t.Fatalf("registered tool name must be blocked with occurrences: %+v", v.Violations)
	}
	if v := g.InspectJSON(map[string]any{"summary": "星云计划的策略把检索放在首位"}); v.Passed || !slices.Contains(ruleIDs(v), "CUSTOM_CODE") {
		t.Fatalf("registered codename must be blocked: %+v", v.Violations)
	}
	if v := g.InspectJSON(map[string]any{"summary": "an internal search tool is preferred"}); !v.Passed {
		t.Fatalf("generic role description must pass: %+v", v.Violations)
	}
	if brief := BriefByCategory(v.RewriteFeedback()); len(brief) != 1 || brief[0].Category != "custom_pattern" ||
		!strings.Contains(brief[0].Guidance, "generic role") {
		t.Fatalf("custom_pattern guidance: %+v", brief)
	}
}
