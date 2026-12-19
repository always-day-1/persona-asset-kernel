package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBuildRelayBudgetNoticeStages(t *testing.T) {
	// Early turn with plenty of time produces no notice.
	if msg, soft := buildRelayBudgetNotice(3, 20, 30*time.Second, 480*time.Second, 20*time.Second, 0); msg != "" || soft != 0 {
		t.Fatalf("early turn should not emit notice, got msg=%q soft=%d", msg, soft)
	}
	// maxTurns-2 emits soft wrap-up.
	msg, soft := buildRelayBudgetNotice(18, 20, 60*time.Second, 480*time.Second, 20*time.Second, 0)
	if !strings.Contains(msg, "BUDGET WRAP-UP") || !strings.Contains(msg, "turn 18 of 20") || soft != 18 {
		t.Fatalf("expected soft wrap-up at maxTurns-2, got msg=%q soft=%d", msg, soft)
	}
	// maxTurns-1 emits hard final-turn warning.
	msg, soft = buildRelayBudgetNotice(19, 20, 60*time.Second, 480*time.Second, 20*time.Second, soft)
	if !strings.Contains(msg, "FINAL TURN WARNING") || !strings.Contains(msg, "Do NOT invoke any tools") || soft != 18 {
		t.Fatalf("expected final turn warning at maxTurns-1, got msg=%q soft=%d", msg, soft)
	}
	// Long 900s session: stays quiet at 620s (280s left > 210s reserve), fires soft wrap-up at 700s,
	// and NEVER goes silent on the next turn (immediately escalates to FINAL TURN WARNING).
	if msg, soft = buildRelayBudgetNotice(5, 36, 620*time.Second, 900*time.Second, 30*time.Second, 0); msg != "" || soft != 0 {
		t.Fatalf("900s session should still have headroom at 620s, got msg=%q soft=%d", msg, soft)
	}
	msg, soft = buildRelayBudgetNotice(6, 36, 700*time.Second, 900*time.Second, 30*time.Second, 0)
	if !strings.Contains(msg, "BUDGET WRAP-UP") || soft != 6 {
		t.Fatalf("expected wall-clock soft notice at 700s/900s, got msg=%q soft=%d", msg, soft)
	}
	msg, soft = buildRelayBudgetNotice(7, 36, 725*time.Second, 900*time.Second, 30*time.Second, soft)
	if !strings.Contains(msg, "FINAL TURN WARNING") || soft != 6 {
		t.Fatalf("turn after soft wrap-up must escalate to FINAL TURN WARNING (zero blind gap), got msg=%q soft=%d", msg, soft)
	}
	// Slow-pool adaptive headroom: 65s/req on 480s timeout triggers wrap-up at 290s (190s left <= 195s adaptive soft reserve)
	// and hard final warning at 355s (125s left <= 130s adaptive hard reserve).
	msg, soft = buildRelayBudgetNotice(5, 20, 290*time.Second, 480*time.Second, 65*time.Second, 0)
	if !strings.Contains(msg, "BUDGET WRAP-UP") || soft != 5 {
		t.Fatalf("expected adaptive soft wrap-up for slow pool at 290s/480s, got msg=%q soft=%d", msg, soft)
	}
	msg, _ = buildRelayBudgetNotice(5, 20, 355*time.Second, 480*time.Second, 65*time.Second, 0)
	if !strings.Contains(msg, "FINAL TURN WARNING") {
		t.Fatalf("expected adaptive final warning for slow pool at 355s/480s, got %q", msg)
	}
}

func TestAppendUserBudgetNoticePreservesToolResultsAndNumbers(t *testing.T) {
	// Array content with tool_result block.
	arrBody := []byte(`{"model":"m1","max_tokens":16384,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"u1","name":"Read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"u1","content":"ok"}]}]}`)
	out := transformRelayMessagesBody(arrBody, "<budget-notice>FINAL</budget-notice>", nil, nil)
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("invalid json after notice injection: %v", err)
	}
	msgs := parsed["messages"].([]any)
	lastContent := msgs[1].(map[string]any)["content"].([]any)
	if len(lastContent) != 2 {
		t.Fatalf("expected 2 content blocks in trailing user message, got %d", len(lastContent))
	}
	if lastContent[0].(map[string]any)["type"] != "tool_result" {
		t.Fatalf("tool_result block altered: %+v", lastContent[0])
	}
	if lastContent[1].(map[string]any)["text"] != "<budget-notice>FINAL</budget-notice>" {
		t.Fatalf("unexpected injected block: %+v", lastContent[1])
	}

	// String content.
	strBody := []byte(`{"model":"m1","messages":[{"role":"user","content":"hello"}]}`)
	outStr := transformRelayMessagesBody(strBody, "<budget-notice>WRAP</budget-notice>", nil, nil)
	if !strings.Contains(string(outStr), "hello\\n\\n<budget-notice>WRAP</budget-notice>") {
		t.Fatalf("string user content not updated: %s", outStr)
	}

	// Non-user trailing message left untouched.
	asstBody := []byte(`{"model":"m1","messages":[{"role":"assistant","content":"hi"}]}`)
	if got := transformRelayMessagesBody(asstBody, "<budget-notice>X</budget-notice>", nil, nil); !bytes.Equal(got, asstBody) {
		t.Fatalf("non-user trailing message must stay unchanged, got %s", got)
	}
}

func TestModelRelayInjectsNoticeOnlyOnMessagesAndSkipsCountTokens(t *testing.T) {
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		seen = append(seen, r.URL.Path+"|"+string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	relay := &modelRelay{
		upstream:       upURL,
		models:         []string{"m1"},
		client:         upstream.Client(),
		maxTurns:       4,
		startedAt:      time.Now(),
		sessionTimeout: 480 * time.Second,
	}

	post := func(path string) {
		t.Helper()
		payload := `{"model":"m1","messages":[{"role":"user","content":"step"}]}`
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
		rec := httptest.NewRecorder()
		relay.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned status %d", path, rec.Code)
		}
	}

	// count_tokens should never advance msgTurns or inject budget notices.
	post("/v1/messages/count_tokens")
	post("/v1/messages/count_tokens")
	// Turn 1 of 4: no notice.
	post("/v1/messages")
	// Turn 2 of 4 (maxTurns-2): soft wrap-up.
	post("/v1/messages")
	// Turn 3 of 4 (maxTurns-1): hard final-turn warning.
	post("/v1/messages")

	if len(seen) != 5 {
		t.Fatalf("expected 5 forwarded requests, got %d", len(seen))
	}
	if strings.Contains(seen[0], "budget-notice") || strings.Contains(seen[1], "budget-notice") || strings.Contains(seen[2], "budget-notice") {
		t.Fatalf("unexpected early budget notice: %v", seen[:3])
	}
	if !strings.Contains(seen[3], "BUDGET WRAP-UP") {
		t.Fatalf("expected BUDGET WRAP-UP on turn 2/4, got %s", seen[3])
	}
	if !strings.Contains(seen[4], "FINAL TURN WARNING") {
		t.Fatalf("expected FINAL TURN WARNING on turn 3/4, got %s", seen[4])
	}
}

func TestModelRelayEnforcesExplicitPoolThinkingOverride(t *testing.T) {
	var seen []map[string]any
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		seen = append(seen, doc)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	// Explicit enabled budget_tokens overrides CLI adaptive thinking.
	relayOn := &modelRelay{
		upstream: upURL,
		models:   []string{"m1"},
		client:   upstream.Client(),
		thinking: map[string]any{"type": "enabled", "budget_tokens": 4096},
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"m1","thinking":{"type":"adaptive"},"messages":[{"role":"user","content":"hi"}]}`))
	rec := httptest.NewRecorder()
	relayOn.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(seen) != 1 {
		t.Fatalf("relayOn failed: code=%d seen=%d", rec.Code, len(seen))
	}
	thk, _ := seen[0]["thinking"].(map[string]any)
	if thk["type"] != "enabled" || thk["budget_tokens"] != float64(4096) {
		t.Fatalf("expected thinking enabled/4096, got %+v", thk)
	}

	// Explicit disabled overrides even when CLI omits or sets thinking.
	relayOff := &modelRelay{
		upstream: upURL,
		models:   []string{"m1"},
		client:   upstream.Client(),
		thinking: map[string]any{"type": "disabled"},
	}
	req2 := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"m1","messages":[{"role":"user","content":"hi"}]}`))
	rec2 := httptest.NewRecorder()
	relayOff.ServeHTTP(rec2, req2)
	thk2, _ := seen[1]["thinking"].(map[string]any)
	if thk2["type"] != "disabled" {
		t.Fatalf("expected thinking disabled, got %+v", thk2)
	}
}

func TestClassifyMakeUTAndStaleMarkingAfterEdit(t *testing.T) {
	if got := classifyTestCommand("make ut"); got != "make_check" {
		t.Fatalf("classifyTestCommand('make ut') = %q, want make_check", got)
	}
	line := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	toolUse := func(id, name string, input map[string]any) string {
		return line(map[string]any{"type": "assistant", "message": map[string]any{"model": "m", "content": []any{
			map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}}}})
	}
	toolResult := func(id, text string, isError bool) string {
		return line(map[string]any{"type": "user", "message": map[string]any{"content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": id, "content": text, "is_error": isError}}}})
	}
	raw := strings.Join([]string{
		toolUse("t1", "Bash", map[string]any{"command": "go test -v ./pkg/..."}),
		toolResult("t1", "--- PASS: TestA (0.00s)\nok demo/pkg 0.01s\n", false),
		toolUse("t2", "Edit", map[string]any{"file_path": "/work/pkg/a.go"}),
		toolResult("t2", "edited", false),
		toolUse("t3", "Bash", map[string]any{"command": "go vet ./pkg/..."}),
		toolResult("t3", "", false),
	}, "\n")
	stream := parseAgentStream([]byte(raw))
	if len(stream.TestRuns) != 2 {
		t.Fatalf("expected 2 test runs, got %+v", stream.TestRuns)
	}
	if !stream.TestRuns[0].Stale {
		t.Fatalf("test run before Edit must be marked Stale, got %+v", stream.TestRuns[0])
	}
	if stream.TestRuns[1].Stale {
		t.Fatalf("test run after Edit must not be Stale, got %+v", stream.TestRuns[1])
	}
}

func TestSummarizeTestRunStripsANSIAndParsesGoTestJSON(t *testing.T) {
	ansiOut := "\x1b[32m--- PASS: TestAlpha (0.01s)\x1b[0m\n\x1b[32m--- PASS: TestBeta (0.02s)\x1b[0m\n"
	got := summarizeTestRun("go_test", ansiOut, false)
	if got.Status != "passed" || got.Passed != 2 || got.Failed != 0 || got.CountUnit != "tests" {
		t.Fatalf("ANSI go test output not parsed: %+v", got)
	}

	jsonOut := strings.Join([]string{
		`{"Action":"run","Package":"demo/pkg","Test":"TestOne"}`,
		`{"Action":"pass","Package":"demo/pkg","Test":"TestOne","Elapsed":0.01}`,
		`{"Action":"pass","Package":"demo/pkg","Test":"TestTwo","Elapsed":0.01}`,
		`{"Action":"skip","Package":"demo/pkg","Test":"TestThree","Elapsed":0.00}`,
		`{"Action":"pass","Package":"demo/pkg","Elapsed":0.02}`,
	}, "\n")
	gotJSON := summarizeTestRun("go_test", jsonOut, false)
	if gotJSON.Status != "passed" || gotJSON.Passed != 2 || gotJSON.Skipped != 1 || gotJSON.CountUnit != "tests" {
		t.Fatalf("go test -json output not parsed: %+v", gotJSON)
	}
}
