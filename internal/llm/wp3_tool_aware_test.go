package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func wp3ResultBody(t *testing.T, toolName, id, text string) []byte {
	t.Helper()
	doc := map[string]any{
		"model": "m",
		"messages": []any{
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": id, "name": toolName, "input": map[string]any{}},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": id, "content": text},
			}},
		},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func wp3OnlyResultText(t *testing.T, body []byte) string {
	t.Helper()
	var doc struct {
		Messages []struct {
			Content []struct {
				Type    string `json:"type"`
				Content any    `json:"content"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("invalid output json: %v", err)
	}
	for _, msg := range doc.Messages {
		for _, block := range msg.Content {
			if block.Type != "tool_result" {
				continue
			}
			switch content := block.Content.(type) {
			case string:
				return content
			case []any:
				for _, raw := range content {
					if tb, ok := raw.(map[string]any); ok && tb["type"] == "text" {
						if text, _ := tb["text"].(string); text != "" {
							return text
						}
					}
				}
			}
		}
	}
	t.Fatal("tool_result text not found")
	return ""
}

func TestWP3GrepKeepsEveryLocationAndOmittedRange(t *testing.T) {
	var b strings.Builder
	b.WriteString("search header\n")
	wantLocations := make([]string, 0, 12)
	for i := 1; i <= 12; i++ {
		path := fmt.Sprintf("pkg/搜索/service_%02d.go", i)
		loc := fmt.Sprintf("%s:%d", path, 100+i)
		wantLocations = append(wantLocations, loc)
		fmt.Fprintf(&b, "%s:%d: %s\n", path, 100+i, strings.Repeat("很长的匹配上下文用于压缩", 8))
		for j := 0; j < 6; j++ {
			fmt.Fprintf(&b, "%s-%d- ordinary context line %d with noise\n", path, 100+i+j+1, j)
		}
	}
	b.WriteString("found 12 matches\n")
	body := wp3ResultBody(t, "Grep", "g1", b.String())
	out, rep := ApplyToolResultBudget(body, 1600)
	if rep.Truncated != 1 {
		t.Fatalf("expected one truncated text block: %+v", rep)
	}
	stats := rep.ByTool["Grep"]
	if stats.Calls != 1 || stats.Truncated != 1 || stats.OriginalChars <= stats.KeptChars {
		t.Fatalf("unexpected by_tool stats: %+v", stats)
	}
	got := wp3OnlyResultText(t, out)
	if n := utf8.RuneCountInString(got); n > 1600 {
		t.Fatalf("grep output %d runes > cap", n)
	}
	if !utf8.ValidString(got) {
		t.Fatal("grep output must be valid UTF-8")
	}
	for _, loc := range wantLocations {
		if !strings.Contains(got, loc) {
			t.Fatalf("location %q lost\noutput:\n%s", loc, got)
		}
	}
	if !strings.Contains(got, "omitted lines") {
		t.Fatalf("omitted output range must be explicit:\n%s", got)
	}
	if !strings.Contains(got, ToolResultBudgetSentinel) {
		t.Fatal("budget marker missing")
	}
}

func TestWP3GrepZeroHitPreservedVerbatim(t *testing.T) {
	text := "No matches found for the requested pattern.\n" + strings.Repeat("wrapper warning detail that must not hide a negative result\n", 80)
	body := wp3ResultBody(t, "grep", "g0", text)
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.Truncated != 0 || rep.Preserved != 1 {
		t.Fatalf("zero-hit result must be preserved: %+v", rep)
	}
	if !bytes.Equal(out, body) {
		t.Fatal("preserved zero-hit body must be byte-identical")
	}
	if stats := rep.ByTool["grep"]; stats.OriginalChars != stats.KeptChars {
		t.Fatalf("preserved result changed accounting: %+v", stats)
	}
}

func TestWP3GrepAggregateWhenAllPrefixesDoNotFit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&b, "dir/file_%03d.go:%d: %s\n", i%80, i+1, strings.Repeat("match context ", 8))
	}
	body := wp3ResultBody(t, "search", "g2", b.String())
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.Truncated != 1 {
		t.Fatalf("expected truncation: %+v", rep)
	}
	got := wp3OnlyResultText(t, out)
	if n := utf8.RuneCountInString(got); n > 1024 {
		t.Fatalf("aggregate output %d runes > cap", n)
	}
	if !strings.Contains(got, "more matches in this file") && !strings.Contains(got, "more files omitted") {
		t.Fatalf("expected per-file aggregation/overflow summary:\n%s", got)
	}
	if !strings.Contains(got, "dir/file_000.go:1") {
		t.Fatalf("first file location must survive:\n%s", got)
	}
	if !regexp.MustCompile(`omitted lines 1-\d+`).MatchString(got) {
		t.Fatalf("aggregate omission range missing:\n%s", got)
	}
}

func TestWP3GrepCollapsesExactDuplicateLines(t *testing.T) {
	line := "pkg/same.go:42: identical match context that is repeated many times\n"
	text := strings.Repeat(line, 120)
	body := wp3ResultBody(t, "Grep", "gd", text)
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.Truncated != 1 {
		t.Fatalf("expected truncation: %+v", rep)
	}
	got := wp3OnlyResultText(t, out)
	if n := strings.Count(got, "pkg/same.go:42:"); n != 1 {
		t.Fatalf("duplicate location retained %d times, want 1:\n%s", n, got)
	}
	if !strings.Contains(got, "119 duplicate match lines collapsed") {
		t.Fatalf("duplicate summary missing:\n%s", got)
	}
}

func TestWP3CompressionRatioBounds(t *testing.T) {
	var read, grep, list strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&read, " %d→ordinary source line %d with a moderate amount of implementation text\n", i+1, i)
		fmt.Fprintf(&grep, "pkg/file_%03d.go:%d: match context with repeated noise %s\n", i%40, i+1, strings.Repeat("x", 40))
		fmt.Fprintf(&list, "-rw-r--r-- 1 tong staff 1234 Dec 17 20:00 pkg/dir/file_%03d.go\n", i)
	}
	cases := []struct {
		tool string
		text string
	}{
		{"Read", read.String()},
		{"Grep", grep.String()},
		{"Glob", list.String()},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			out, outcome := budgetToolText(tc.text, tc.tool, 2048)
			if !outcome.truncated || outcome.orig < 20000 {
				t.Fatalf("fixture too small or not truncated: %+v", outcome)
			}
			ratio := float64(outcome.kept) / float64(outcome.orig)
			t.Logf("%s: original=%d kept=%d ratio=%.3f", tc.tool, outcome.orig, outcome.kept, ratio)
			if ratio > 0.20 {
				t.Fatalf("%s compression ratio %.3f exceeds 0.20", tc.tool, ratio)
			}
			if utf8.RuneCountInString(out) > 2048 {
				t.Fatalf("%s output exceeds cap", tc.tool)
			}
		})
	}
}

func TestWP3ReadRetainsControlFlowAndSourceRange(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= 420; i++ {
		switch i {
		case 120:
			b.WriteString(" 120→func TestPaymentRefund(t *testing.T) {\n")
		case 160:
			b.WriteString(" 160→\tif err != nil {\n")
		case 210:
			b.WriteString(" 210→--- FAIL: TestPaymentRefund (0.42s)\n")
		case 250:
			b.WriteString(" 250→\treturn nil, fmt.Errorf(\"fallback path: %w\", err)\n")
		case 390:
			b.WriteString(" 390→panic: unexpected nil response\n")
		default:
			fmt.Fprintf(&b, " %d→routine implementation log line %d with ordinary content\n", i, i)
		}
	}
	body := wp3ResultBody(t, "read_file", "r1", b.String())
	out, rep := ApplyToolResultBudget(body, 1600)
	if rep.Truncated != 1 || rep.Anchors == 0 {
		t.Fatalf("expected truncation and anchors: %+v", rep)
	}
	if stats := rep.ByTool["read_file"]; stats.Calls != 1 || stats.Anchors == 0 {
		t.Fatalf("read stats missing: %+v", stats)
	}
	got := wp3OnlyResultText(t, out)
	for _, want := range []string{
		"func TestPaymentRefund",
		"if err != nil",
		"--- FAIL: TestPaymentRefund",
		"fallback path",
		"panic: unexpected nil response",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("read evidence %q lost:\n%s", want, got)
		}
	}
	rangeRe := regexp.MustCompile(`omitted lines (\d+)-(\d+) in source numbering`)
	if !rangeRe.MatchString(got) {
		t.Fatalf("source omitted range missing:\n%s", got)
	}
	offsetRe := regexp.MustCompile(`Read offset=(\d+) limit=(\d+)`)
	if !offsetRe.MatchString(got) {
		t.Fatalf("narrow re-read instruction missing:\n%s", got)
	}
	if n := utf8.RuneCountInString(got); n > 1600 {
		t.Fatalf("read output %d runes > cap", n)
	}
}

func TestWP3ListKeepsCompletePathsAndReportsDuplicates(t *testing.T) {
	var b strings.Builder
	const prefix = "-rw-r--r-- 1 tong staff 1234 Dec 17 20:00 "
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "%spkg/dir/file_%03d.go\n", prefix, i)
	}
	for i := 0; i < 12; i++ {
		b.WriteString(prefix + "pkg/dir/file_000.go\n")
	}
	body := wp3ResultBody(t, "list_dir", "l1", b.String())
	out, rep := ApplyToolResultBudget(body, 1400)
	if rep.Truncated != 1 {
		t.Fatalf("expected truncation: %+v", rep)
	}
	got := wp3OnlyResultText(t, out)
	for _, want := range []string{"pkg/dir/file_000.go", "pkg/dir/file_199.go", "duplicate paths collapsed", "omitted lines"} {
		if !strings.Contains(got, want) {
			t.Fatalf("list evidence %q missing:\n%s", want, got)
		}
	}
	if strings.Contains(got, "-rw-r--r--") {
		t.Fatalf("single-line LS metadata was not compacted:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.Contains(line, "pkg/dir/file_") && strings.Contains(line, "…") {
			t.Fatalf("retained path must not be middle/line truncated: %q", line)
		}
	}
	if n := utf8.RuneCountInString(got); n > 1400 {
		t.Fatalf("list output %d runes > cap", n)
	}
}

func wp3AppendBody(t *testing.T, n int) []byte {
	t.Helper()
	msgs := make([]any, 0, n*2)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("u%d", i)
		tool := "Read"
		if i%3 == 1 {
			tool = "Grep"
		}
		msgs = append(msgs, map[string]any{"role": "assistant", "content": []any{
			map[string]any{"type": "tool_use", "id": id, "name": tool, "input": map[string]any{}},
		}})
		text := fmt.Sprintf("result %d\n%s\n", i, strings.Repeat(fmt.Sprintf("ordinary noisy line %d ", i), 300))
		result := map[string]any{"type": "tool_result", "tool_use_id": id, "content": text}
		if i == 0 {
			result["cache_control"] = map[string]any{"type": "ephemeral"}
			result["unknown_field"] = "keep"
		}
		msgs = append(msgs, map[string]any{"role": "user", "content": []any{result}})
	}
	doc := map[string]any{
		"model":    "m",
		"system":   "stable system",
		"tools":    []any{map[string]any{"name": "Read"}, map[string]any{"name": "Grep"}},
		"messages": msgs,
		"marker":   "stable-test-field",
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func wp3RawMessages(t *testing.T, body []byte) []json.RawMessage {
	t.Helper()
	var doc struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	return doc.Messages
}

func TestWP3MultiTurnOldMessagesRemainByteStable(t *testing.T) {
	var previous []json.RawMessage
	var previousFP bodyFingerprint
	for turn := 1; turn <= 4; turn++ {
		body := wp3AppendBody(t, turn)
		out, rep := ApplyToolResultBudget(body, 1024)
		if rep.Truncated == 0 {
			t.Fatalf("turn %d should budget at least one result: %+v", turn, rep)
		}
		current := wp3RawMessages(t, out)
		if len(current) != turn*2 {
			t.Fatalf("turn %d messages=%d want %d", turn, len(current), turn*2)
		}
		if len(previous) > 0 {
			for i := range previous {
				if !bytes.Equal(previous[i], current[i]) {
					t.Fatalf("turn %d rewrote old message %d\nprev=%s\ncurr=%s", turn, i, previous[i], current[i])
				}
			}
			fp := fingerprintRequestBody(out)
			diff := diffPrefixFingerprint(previousFP, fp, true)
			if diff.CacheBreak {
				t.Fatalf("append-only turn %d flagged cache break: %+v", turn, diff)
			}
			if diff.CommonPrefix != len(previous) || diff.FirstChanged != len(previous) {
				t.Fatalf("turn %d prefix diff wrong: %+v", turn, diff)
			}
			previousFP = fp
		} else {
			previousFP = fingerprintRequestBody(out)
		}
		previous = current
	}
	first := previous[1]
	if !bytes.Contains(first, []byte(`"cache_control"`)) || !bytes.Contains(first, []byte(`"unknown_field":"keep"`)) {
		t.Fatalf("tool_result sibling fields not preserved: %s", first)
	}
}

func TestWP3PrefixFingerprintDetectsOldMessageAndToolMutation(t *testing.T) {
	body := wp3AppendBody(t, 2)
	prev := fingerprintRequestBody(body)

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	msgs := doc["messages"].([]any)
	user := msgs[1].(map[string]any)
	blocks := user["content"].([]any)
	blocks[0].(map[string]any)["content"] = strings.Repeat("rewritten old history ", 200)
	mutated, _ := json.Marshal(doc)
	curr := fingerprintRequestBody(mutated)
	diff := diffPrefixFingerprint(prev, curr, true)
	if !diff.CacheBreak || diff.FirstChanged != 1 || diff.CommonPrefix != 1 {
		t.Fatalf("old-message rewrite not detected: %+v", diff)
	}

	// Restore messages and change only the tool schema: this is also a prefix
	// break even though the message list is append-only.
	doc2 := map[string]any{}
	_ = json.Unmarshal(body, &doc2)
	doc2["tools"] = []any{map[string]any{"name": "DifferentTool"}}
	toolsBody, _ := json.Marshal(doc2)
	toolsDiff := diffPrefixFingerprint(prev, fingerprintRequestBody(toolsBody), true)
	if !toolsDiff.CacheBreak || !toolsDiff.ToolsChanged || toolsDiff.FirstChanged != -1 {
		t.Fatalf("tools mutation not detected: %+v", toolsDiff)
	}
}

func TestWP3BoundaryInputsDoNotPanic(t *testing.T) {
	cases := []struct {
		name string
		tool string
		text string
		cap  int
	}{
		{"empty", "Read", "", 1024},
		{"single huge line grep", "Grep", "a.go:1:" + strings.Repeat("x", 5000), 1024},
		{"single huge line list", "Glob", strings.Repeat("d/", 3000) + "file.go\n", 1024},
		{"tiny direct cap", "Read", strings.Repeat("line of text\n", 500), 64},
		{"invalid utf8", "Grep", "a.go:1:" + string(bytes.Repeat([]byte{0xff, 0xfe}, 2000)), 1024},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "tiny direct cap" {
				out, outcome := budgetToolText(tc.text, tc.tool, tc.cap)
				if !outcome.truncated || outcome.kept > tc.cap || utf8.RuneCountInString(out) > tc.cap {
					t.Fatalf("tiny cap violated: truncated=%v kept=%d", outcome.truncated, outcome.kept)
				}
				return
			}
			body := wp3ResultBody(t, tc.tool, "b", tc.text)
			out, _ := ApplyToolResultBudget(body, tc.cap)
			var parsed map[string]any
			if err := json.Unmarshal(out, &parsed); err != nil {
				t.Fatalf("output is not valid JSON after invalid UTF-8 input: %v", err)
			}
		})
	}
}
