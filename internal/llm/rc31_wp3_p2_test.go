package llm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// rc31CapturedRelay runs a relay whose upstream records every forwarded body.
func rc31CapturedRelay(t *testing.T, maxTurns int) (*modelRelay, *rc31Capture) {
	t.Helper()
	cap := &rc31Capture{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cap.add(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	t.Cleanup(upstream.Close)
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	relay := &modelRelay{
		upstream:       u,
		models:         []string{"m1"},
		client:         upstream.Client(),
		maxTurns:       maxTurns,
		startedAt:      time.Now(),
		sessionTimeout: 480 * time.Second,
	}
	return relay, cap
}

type rc31Capture struct {
	mu     sync.Mutex
	bodies [][]byte
}

func (c *rc31Capture) add(b []byte) {
	c.mu.Lock()
	c.bodies = append(c.bodies, append([]byte(nil), b...))
	c.mu.Unlock()
}

func (c *rc31Capture) snapshot() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.bodies))
	for i, b := range c.bodies {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

// rc31IdenticalUserBody builds turn k: k byte-identical user messages. This is
// the S6 P2 #2 shape: a CLI that resends the same question at every turn.
func rc31IdenticalUserBody(k int) string {
	msgs := make([]any, 0, k)
	for i := 0; i < k; i++ {
		msgs = append(msgs, map[string]any{"role": "user", "content": "same repeated question"})
	}
	raw, _ := json.Marshal(map[string]any{"model": "m1", "messages": msgs})
	return string(raw)
}

func rc31MessageContents(t *testing.T, body []byte) []string {
	t.Helper()
	var doc struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode forwarded body: %v", err)
	}
	out := make([]string, len(doc.Messages))
	for i, m := range doc.Messages {
		if s, ok := m.Content.(string); ok {
			out[i] = s
		}
	}
	return out
}

// rc31NoticeSuffix extracts the injected budget-notice block (empty when the
// message carries none).
func rc31NoticeSuffix(content string) string {
	start := strings.Index(content, "<budget-notice>")
	end := strings.Index(content, "</budget-notice>")
	if start < 0 || end < 0 || end < start {
		return ""
	}
	return content[start : end+len("</budget-notice>")]
}

// TestRC31WP3DuplicateUserMessagesDoNotDriftPrefix reproduces S6 P2 #2: with
// four identical user messages, turns 3 and 4 used to rewrite message 0 with
// the latest notice because notices were keyed by content hash alone. Every
// position must keep the exact notice it first received.
func TestRC31WP3DuplicateUserMessagesDoNotDriftPrefix(t *testing.T) {
	relay, cap := rc31CapturedRelay(t, 4)
	for turn := 1; turn <= 4; turn++ {
		wp7Post(t, relay, "/v1/messages", rc31IdenticalUserBody(turn))
	}
	bodies := cap.snapshot()
	if len(bodies) != 4 {
		t.Fatalf("upstream received %d bodies, want 4", len(bodies))
	}

	firstNotice := make(map[int]string)
	noticesSeen := 0
	for turn, body := range bodies {
		contents := rc31MessageContents(t, body)
		if len(contents) != turn+1 {
			t.Fatalf("turn %d: %d messages, want %d", turn+1, len(contents), turn+1)
		}
		for i, content := range contents {
			notice := rc31NoticeSuffix(content)
			if notice != "" {
				noticesSeen++
			}
			if prev, ok := firstNotice[i]; ok {
				if notice != prev {
					t.Fatalf("turn %d position %d notice drifted:\nfirst: %s\nnow:   %s",
						turn+1, i, prev, notice)
				}
			} else {
				firstNotice[i] = notice
			}
		}
	}
	if noticesSeen == 0 {
		t.Fatal("budget notices never fired; test is not exercising replay")
	}

	// The exact S6 symptom: message 0 never received a notice on turn 1
	// (wrap-up starts at turn 2), so turns 3 and 4 must leave it untouched.
	for _, turn := range []int{2, 3} { // zero-based: turns 3 and 4
		msg0 := rc31MessageContents(t, bodies[turn])[0]
		if rc31NoticeSuffix(msg0) != "" {
			t.Fatalf("turn %d rewrote message 0 with a notice:\n%s", turn+1, msg0)
		}
	}

	// The relay's own prefix accounting must see no forwarded cache break.
	relay.mu.Lock()
	metrics := append([]RequestMetric(nil), relay.metrics...)
	relay.mu.Unlock()
	if len(metrics) != 4 {
		t.Fatalf("metrics=%d want 4", len(metrics))
	}
	for i := 1; i < len(metrics); i++ {
		p := metrics[i].Prefix
		if p == nil || p.Forwarded.CacheBreak || p.KernelBreak {
			t.Fatalf("request %d forwarded prefix broke: %+v", i, p)
		}
	}
}

// TestRC31WP3SamePositionReplayIsIdempotent re-posting the same history prefix
// must reapply the same notices at every history position without doubling.
func TestRC31WP3SamePositionReplayIsIdempotent(t *testing.T) {
	relay, cap := rc31CapturedRelay(t, 4)
	for turn := 1; turn <= 4; turn++ {
		wp7Post(t, relay, "/v1/messages", rc31IdenticalUserBody(turn))
	}
	turn4Raw := rc31IdenticalUserBody(4)
	wp7Post(t, relay, "/v1/messages", turn4Raw)

	bodies := cap.snapshot()
	if len(bodies) != 5 {
		t.Fatalf("bodies=%d want 5", len(bodies))
	}
	prev := rc31MessageContents(t, bodies[3])  // turn 4 forwarded
	again := rc31MessageContents(t, bodies[4]) // repeat of the same raw body
	if len(prev) != len(again) {
		t.Fatalf("message count changed: %d vs %d", len(prev), len(again))
	}
	// History positions 0..2 must be byte-identical after replay.
	for i := 0; i < len(prev)-1; i++ {
		if prev[i] != again[i] {
			t.Fatalf("history position %d changed on repeat:\nfirst: %s\nagain: %s", i, prev[i], again[i])
		}
		if strings.Count(again[i], "<budget-notice>") > 1 {
			t.Fatalf("position %d carries duplicated notices", i)
		}
	}
}

// TestRC31WP3GrepZeroHitUsesHeadingParsing guards S6 P2 #3: a heading-form
// Grep hit list whose code text mentions "no matches" must be recognised as
// real hits and budgeted, not preserved wholesale.
func TestRC31WP3GrepZeroHitUsesHeadingParsing(t *testing.T) {
	if !grepZeroHit("No matches found\n") {
		t.Fatal("plain zero-hit phrase must still be detected")
	}
	standard := "pkg/a.go:12: // no matches found here\n"
	if grepZeroHit(standard) {
		t.Fatal("standard path:line hit must veto zero-hit preservation")
	}
	heading := "pkg/a.go\n12: // no matches found here\n"
	if grepZeroHit(heading) {
		t.Fatal("heading-form location must veto zero-hit preservation")
	}

	var b strings.Builder
	for f := 0; f < 14; f++ {
		fmt.Fprintf(&b, "src/feature_%02d/file.go\n", f)
		for i := 1; i <= 24; i++ {
			if f == 3 && i == 7 {
				fmt.Fprintf(&b, "%d: // NOTE: comment mentions no matches found for the old sentinel\n", i)
			} else {
				fmt.Fprintf(&b, "%d: func handle_%02d_%02d() string { return strings.Repeat(\"abcdefgh\", 6) }\n", i, f, i)
			}
		}
	}
	text := b.String()
	if n := utf8.RuneCountInString(text); n < 7000 {
		t.Fatalf("fixture only %d runes, want >= 7000 to mirror S6", n)
	}
	body := wp3ResultBody(t, "Grep", "g-head", text)
	out, rep := ApplyToolResultBudget(body, 1024)
	if rep.Truncated != 1 || rep.Preserved != 0 {
		t.Fatalf("heading hits must be truncated, not preserved: %+v", rep)
	}
	got := wp3OnlyResultText(t, out)
	if n := utf8.RuneCountInString(got); n > 1024 {
		t.Fatalf("heading grep output %d runes > 1024", n)
	}
	if !strings.Contains(got, ToolResultBudgetSentinel) {
		t.Fatal("budget marker missing")
	}
	if !strings.Contains(got, "src/feature_00/file.go") {
		t.Fatalf("first heading file location must survive:\n%s", got)
	}
}

// TestRC31WP3ListHeaderOnlyBounded is the S6 "pure list header" shape: oversized
// text whose lines all look like `total` summaries yields zero entries and used
// to be returned untouched at 4,500 runes. The bounded fallback must keep the
// cap and recover failure anchors.
func TestRC31WP3ListHeaderOnlyBounded(t *testing.T) {
	var plain strings.Builder
	for i := 0; i < 420; i++ {
		fmt.Fprintf(&plain, "total %d\n", 1000+i)
	}
	if n := utf8.RuneCountInString(plain.String()); n < 4500 {
		t.Fatalf("plain header fixture %d runes < 4500", n)
	}
	out, rep := ApplyToolResultBudget(wp3ResultBody(t, "LS", "l-head", plain.String()), 1024)
	if rep.Truncated != 1 || rep.Preserved != 0 {
		t.Fatalf("header-only list must be truncated: %+v", rep)
	}
	got := wp3OnlyResultText(t, out)
	if n := utf8.RuneCountInString(got); n > 1024 {
		t.Fatalf("header-only list output %d runes > 1024", n)
	}
	if !strings.Contains(got, ToolResultBudgetSentinel) {
		t.Fatal("budget marker missing from fallback output")
	}

	// Same shape with a failure anchor buried in the middle: the generic
	// bounded fallback must recover it.
	var anchored strings.Builder
	for i := 0; i < 420; i++ {
		if i == 210 {
			anchored.WriteString("total 4096 --- FAIL: TestBudgetHeaderAnchor (0.03s)\n")
			continue
		}
		fmt.Fprintf(&anchored, "total %d\n", 1000+i)
	}
	out2, rep2 := ApplyToolResultBudget(wp3ResultBody(t, "ls", "l-anchor", anchored.String()), 1024)
	if rep2.Truncated != 1 {
		t.Fatalf("anchored header list must be truncated: %+v", rep2)
	}
	got2 := wp3OnlyResultText(t, out2)
	if n := utf8.RuneCountInString(got2); n > 1024 {
		t.Fatalf("anchored list output %d runes > 1024", n)
	}
	if !strings.Contains(got2, "FAIL: TestBudgetHeaderAnchor") {
		t.Fatalf("failure anchor lost in bounded fallback:\n%s", got2)
	}
}

// TestRC31WP3StrictCapAcrossDegenerateShapes is a matrix invariant: every
// oversized, non-sentinel, intentionally-preserved-zero-hit text must come back
// within maxChars once budgeted.
func TestRC31WP3StrictCapAcrossDegenerateShapes(t *testing.T) {
	shapes := map[string]string{
		"heading-grep": func() string {
			var b strings.Builder
			for f := 0; f < 30; f++ {
				fmt.Fprintf(&b, "dir/f_%02d.go\n", f)
				for i := 1; i <= 30; i++ {
					fmt.Fprintf(&b, "%d: code line %d with %s\n", i, i, strings.Repeat("z", 30))
				}
			}
			return b.String()
		}(),
		"total-list":                   strings.Repeat("total 12345\n", 400),
		"blank-lines":                  strings.Repeat("\n", 5000),
		"single-giant-line-with-panic": "prefix " + strings.Repeat("a", 4000) + " panic: boom\n" + strings.Repeat("b", 4000),
		"unrecognized-grep-shape":      strings.Repeat("some opaque search output line with padding\n", 200),
		"stack-only":                   strings.Repeat("	at example.com/x/pkg.Func()\n\t/go/src/runtime/proc.go:123 +0x123\n", 120),
	}
	for _, maxChars := range []int{1024, 256, 128} {
		for name, text := range shapes {
			t.Run(fmt.Sprintf("%s/%d", name, maxChars), func(t *testing.T) {
				out, oc := budgetToolText(text, "Grep", maxChars)
				if !oc.truncated {
					t.Fatalf("expected truncation for %d-rune input", oc.orig)
				}
				if n := utf8.RuneCountInString(out); n > maxChars {
					t.Fatalf("output %d runes exceeds cap %d", n, maxChars)
				}
				if !utf8.ValidString(out) {
					t.Fatal("output must be valid UTF-8")
				}
			})
		}
	}
}
