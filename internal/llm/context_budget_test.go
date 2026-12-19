package llm

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func budgetBody(t *testing.T, content any, maxChars int) ([]byte, ToolResultBudgetReport) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"model": "m",
		"messages": []any{
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "u1", "content": content},
			}},
		},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return ApplyToolResultBudget(body, maxChars)
}

func TestApplyToolResultBudgetDisabledReturnsExactBytes(t *testing.T) {
	body := []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","content":"x"}]}]}`)
	out, rep := ApplyToolResultBudget(body, 0)
	if !bytes.Equal(out, body) {
		t.Fatal("maxChars=0 must return exact input bytes")
	}
	if rep.Enabled || rep.Truncated != 0 || rep.ToolResults != 0 {
		t.Fatalf("disabled report must be zero-value: %+v", rep)
	}
}

func TestBudgetEnabledButNoTruncationStillReports(t *testing.T) {
	body := []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"u","content":"short result"}]}]}`)
	out, rep := ApplyToolResultBudget(body, 1024)
	if !bytes.Equal(out, body) {
		t.Fatal("short body must keep original bytes for prefix cache")
	}
	if !rep.Enabled || rep.MaxChars != 1024 {
		t.Fatalf("report must be enabled with max_chars: %+v", rep)
	}
	if rep.ToolResults != 1 || rep.Truncated != 0 {
		t.Fatalf("expected 1 inspected, 0 truncated: %+v", rep)
	}
	if rep.OriginalChars != len("short result") || rep.KeptChars != len("short result") {
		t.Fatalf("char counts mismatch: %+v", rep)
	}
}

func TestBudgetBoundary1024(t *testing.T) {
	exact := strings.Repeat("a", 1024)
	out, rep := budgetBody(t, exact, MinToolResultMaxChars)
	if rep.Truncated != 0 {
		t.Fatalf("exactly 1024 runes must not truncate, rep=%+v", rep)
	}
	if !bytes.Contains(out, []byte(exact)) {
		t.Fatal("exact-boundary text must survive verbatim")
	}

	over := strings.Repeat("b", 1025)
	out2, rep2 := budgetBody(t, over, MinToolResultMaxChars)
	if rep2.Truncated != 1 {
		t.Fatalf("1025 runes must truncate: %+v", rep2)
	}
	var doc struct {
		Messages []struct {
			Content []struct {
				Type    string `json:"type"`
				Content string `json:"content"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out2, &doc); err != nil {
		t.Fatalf("output not valid json: %v", err)
	}
	got := doc.Messages[0].Content[0].Content
	if n := utf8.RuneCountInString(got); n > MinToolResultMaxChars {
		t.Fatalf("budgeted text %d runes exceeds cap %d", n, MinToolResultMaxChars)
	}
	if !strings.Contains(got, ToolResultBudgetSentinel) {
		t.Fatal("marker missing from truncated text")
	}
}

func TestBudgetChineseRunesAndLineAlignment(t *testing.T) {
	// 400 Chinese lines, each 20 Han runes (~60 bytes).
	var lines []string
	for i := range 400 {
		lines = append(lines, "这是第"+itoaTest(i)+"行中文内容用于测试行对齐截断行为保留首尾证据")
	}
	text := strings.Join(lines, "\n")
	out, rep := budgetBody(t, text, 1024)
	if rep.Truncated != 1 {
		t.Fatalf("expected truncation: %+v", rep)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	blocks := doc["messages"].([]any)[0].(map[string]any)["content"].([]any)
	block := blocks[0].(map[string]any)
	got := block["content"].(string)
	if n := utf8.RuneCountInString(got); n > 1024 {
		t.Fatalf("Chinese output %d runes > cap", n)
	}
	if !utf8.ValidString(got) {
		t.Fatal("output must be valid UTF-8")
	}
	// The retained head must begin at a whole-line boundary (first line intact).
	if !strings.HasPrefix(got, lines[0]) {
		t.Fatalf("head not line-aligned: prefix=%q", firstRunes(got, 40))
	}
	// The retained tail must end with the last whole line.
	if !strings.HasSuffix(strings.TrimRight(got, "\n"), lines[len(lines)-1]) {
		t.Fatalf("tail not line-aligned; suffix=%q", lastRunes(got, 40))
	}
}

func TestBudgetInvalidUTF8DoesNotPanicAndBounded(t *testing.T) {
	// Direct unit on budgetText with invalid bytes mixed into a long doc.
	raw := []byte("head-line\n")
	raw = append(raw, bytes.Repeat([]byte{0xff, 0xfe}, 2000)...)
	raw = append(raw, []byte("\ntail-line\n")...)
	text := string(raw)
	out, truncated, orig, kept, _ := budgetGenericText(text, 1024, 0, toolGeneric)
	if !truncated {
		t.Fatal("long invalid-UTF8 doc should truncate")
	}
	if utf8.RuneCountInString(out) > 1024 {
		t.Fatalf("output %d runes > cap", utf8.RuneCountInString(out))
	}
	if orig < 4000 {
		t.Fatalf("orig rune count unexpected: %d", orig)
	}
	if kept <= 0 || kept > 1024 {
		t.Fatalf("kept=%d out of range", kept)
	}
}

func TestBudgetRecoversFailureAndStackAnchors(t *testing.T) {
	var b strings.Builder
	b.WriteString("beginning of a long successful build output\n")
	for i := range 300 {
		b.WriteString("routine build log line number " + itoaTest(i) + " with ordinary content\n")
	}
	// Anchors deliberately placed in the omitted middle.
	b.WriteString("--- FAIL: TestPaymentRefund (0.42s)\n")
	b.WriteString("    refund_test.go:88: expected status 200 got 500\n")
	b.WriteString("Traceback (most recent call last):\n")
	b.WriteString("  File \"billing/refund.py\", line 142, in refund\n")
	b.WriteString("    raise RuntimeError(\"gateway timeout\")\n")
	b.WriteString("internal/pay/refund.go:217:34: nil pointer dereference\n")
	for i := range 300 {
		b.WriteString("more routine log lines after the failure " + itoaTest(i) + "\n")
	}
	b.WriteString("final tail marker line\n")
	text := b.String()
	out, rep := budgetBody(t, text, 1400)
	if rep.Truncated != 1 || rep.Anchors == 0 {
		t.Fatalf("expected truncation and anchors, rep=%+v", rep)
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	blocks := doc["messages"].([]any)[0].(map[string]any)["content"].([]any)
	got := blocks[0].(map[string]any)["content"].(string)
	for _, want := range []string{"--- FAIL: TestPaymentRefund", "Traceback (most recent call last)", "refund.go:217:34"} {
		if !strings.Contains(got, want) {
			t.Fatalf("anchor %q not retained in budgeted text:\n%s", want, got)
		}
	}
	if !strings.HasSuffix(strings.TrimRight(got, "\n"), "final tail marker line") {
		t.Fatal("tail evidence line must be retained")
	}
}

func TestBudgetPreservesImageUnknownFieldsAndCacheControl(t *testing.T) {
	content := []any{
		map[string]any{"type": "text", "text": strings.Repeat("z", 3000)},
		map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": "AAAA"}},
		map[string]any{"type": "text", "text": "second text block", "cache_control": map[string]any{"type": "ephemeral"}},
	}
	body, err := json.Marshal(map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": []any{
			map[string]any{
				"type": "tool_result", "tool_use_id": "u9", "is_error": true,
				"cache_control": map[string]any{"type": "ephemeral"},
				"custom_field":  "keep-me",
				"content":       content,
			},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.Truncated != 1 {
		t.Fatalf("expected the first text block truncated: %+v", rep)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	block := doc["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)
	if block["tool_use_id"] != "u9" || block["is_error"] != true {
		t.Fatalf("identity fields lost: %+v", block)
	}
	if block["custom_field"] != "keep-me" {
		t.Fatal("unknown field must be preserved")
	}
	if cc, ok := block["cache_control"].(map[string]any); !ok || cc["type"] != "ephemeral" {
		t.Fatalf("block cache_control lost: %+v", block["cache_control"])
	}
	blocks := block["content"].([]any)
	if len(blocks) != 3 {
		t.Fatalf("content blocks must not be dropped: %d", len(blocks))
	}
	img := blocks[1].(map[string]any)
	if img["type"] != "image" {
		t.Fatalf("image block lost/changed: %+v", img)
	}
	second := blocks[2].(map[string]any)
	if second["text"] != "second text block" {
		t.Fatal("short second text block must remain untouched")
	}
	if cc, ok := second["cache_control"].(map[string]any); !ok || cc["type"] != "ephemeral" {
		t.Fatalf("text block cache_control lost: %+v", second["cache_control"])
	}
}

func TestBudgetMultipleTextBlocksIndependently(t *testing.T) {
	content := []any{
		map[string]any{"type": "text", "text": strings.Repeat("a", 2000)},
		map[string]any{"type": "text", "text": "middle short"},
		map[string]any{"type": "text", "text": strings.Repeat("c", 2000)},
	}
	out, rep := budgetBody(t, content, 1024)
	// Two oversized blocks truncated -> Truncated counts text blocks (2).
	if rep.Truncated != 2 {
		t.Fatalf("expected 2 truncated text blocks, rep=%+v", rep)
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	blocks := doc["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["content"].([]any)
	for i, raw := range blocks {
		tb := raw.(map[string]any)
		txt := tb["text"].(string)
		if n := utf8.RuneCountInString(txt); n > 1024 {
			t.Fatalf("block %d exceeds cap: %d", i, n)
		}
	}
	if blocks[1].(map[string]any)["text"] != "middle short" {
		t.Fatal("short middle block must be preserved verbatim")
	}
}

func TestBudgetIdempotentAndSentinelShape(t *testing.T) {
	text := strings.Repeat("q", 5000)
	body, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"content": []any{
		map[string]any{"type": "tool_result", "content": text},
	}}}})
	once, r1 := ApplyToolResultBudget(body, 1024)
	if r1.Truncated != 1 {
		t.Fatalf("first pass should truncate: %+v", r1)
	}
	twice, r2 := ApplyToolResultBudget(once, 1024)
	if r2.Truncated != 0 {
		t.Fatalf("second pass must not re-truncate: %+v", r2)
	}
	if !bytes.Equal(once, twice) {
		t.Fatal("second pass must be byte-stable")
	}

	// A repository result that merely mentions the sentinel token (without the
	// complete marker shape) must still be budgeted.
	decoy := strings.Repeat("x", 4000) + " see " + ToolResultBudgetSentinel + " here"
	out, rep := budgetBody(t, decoy, 1024)
	if rep.Truncated != 1 {
		t.Fatalf("bare sentinel mention must not disable budgeting: %+v", rep)
	}
	if bytes.Contains(out, []byte("original 400")) == false && !strings.Contains(string(out), "original") {
		t.Fatal("expected a real marker")
	}
}

func TestBudgetInvalidJSONFailsOpen(t *testing.T) {
	bad := []byte(`{"messages": [ {"content":`)
	out, rep := ApplyToolResultBudget(bad, 1024)
	if !bytes.Equal(out, bad) {
		t.Fatal("unparseable body must be returned unchanged")
	}
	if !rep.DecodeFailed {
		t.Fatal("report must flag decode failure")
	}
}

func TestBudgetPlainStringMessageContentUntouched(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"` + strings.Repeat("s", 5000) + `"}]}`)
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.ToolResults != 0 || rep.Truncated != 0 {
		t.Fatalf("plain string content is not a tool_result: %+v", rep)
	}
	if !bytes.Equal(out, body) {
		t.Fatal("plain user string must never be truncated")
	}
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func lastRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

func itoaTest(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}
