package redaction

import (
	"strings"
	"testing"
)

func TestControlBlocksAreCodeWithoutAnIndex(t *testing.T) {
	g := New(Config{})
	for name, text := range map[string]string{
		"assignment":      "if retryBudget <= 2 || cacheCold { degraded = true }",
		"parenthesised":   "校验写法是 while (cursor != tail) { cursor = step(cursor); }",
		"three-part loop": "for i := range parts; i < limit; i++ { total += parts[i] }",
		"multi-line":      "if stock < reserved && !preorder {\n\treturn false\n}",
		"cut short":       "if a.weight > b.weight { queue.swap(",

		"range renamed":       "if claimCount30 >= 4 && overseasFlag == false && payoutAmount > 21500 { escalate = true }",
		"range compact":       "if claimCount30>=4&&overseasFlag==false&&payoutAmount>21500{escalate=true}",
		"range parenthesised": "if (claimCount30 >= 4 && !overseasFlag && payoutAmount > 21500) { escalate = true; }",
		"range returning":     "if claimCount30 >= 4 && !overseasFlag { return true }",
		"range calling":       "if claimCount30 >= 4 && !overseasFlag { escalate(claim) }",
		"range string":        `if claimCount30 >= 4 && !overseasFlag { level = "manual" }`,
		"range snake case":    "if claim_count >= 4 && overseas_flag == false { escalate = true }",
		"range in a sentence": "The rule reads if claimCount30 >= 4 && !overseasFlag { escalate = true } and nothing else.",
		"range in Chinese":    "判定写成 if claimCount30 >= 4 && !overseasFlag { escalate = true }，其余放行。",

		"quoted apart":        "条件是 `if claimCount30 >= 4 && !overseasFlag` `{ escalate = true }`",
		"quoted condition":    "`if claimCount30 >= 4 && !overseasFlag` { escalate = true }",
		"both double quoted":  `the test "if claimCount30 >= 4 && !overseasFlag" "{ escalate = true }"`,
		"blank string":        `if mark == " " { gaps++ }`,
		"blank rune":          `for pos < end && text[pos] == ' ' { pos++ }`,
		"quote in a string":   `if mark == "it's" || mark == '"' { quoted = true }`,
		"double quotes":       `the test "if claimCount30 >= 4 && !overseasFlag" { escalate = true }`,
		"single quotes":       `the test 'while claimCount30 >= 4' { escalate(claim) }`,
		"bold condition":      "**if claimCount30 >= 4 && !overseasFlag** { escalate = true }",
		"go init":             "if n, err := size(name); err != nil || n > limit { return err }",
		"go range":            "for i := 0; i < len(rows); i++ { sum += rows[i] }",
		"go literal":          "if n > 0 && slices.ContainsFunc(xs, func(x string) bool { return x == y })",
		"flattened go":        "if tries >= ceiling && !forced { halted = true tries = 0 }",
		"go name":             "if got != in && got != ref { count++ }",
		"go word as name":     "if want == got && have != in { return got, nil }",
		"go lines":            "if tries >= ceiling && !forced {\n\thalted = true\n\ttries = 0\n}",
		"go compact string":   `else if run.Unit=="tests"&&!run.Hidden{verdict="GREEN"}`,
		"js throw":            `if(!a||0===a.length)throw Error("empty");if(!b){c=1}`,
		"js strict":           "if (state !== 'idle' && typeof next === 'function') { next(state) }",
		"js minified":         "if(a>=b&&c){d=1,e=2}",
		"js comma":            "if (typeof files === 'function') { done = files, files = null }",
		"js else if":          "} else if (left === right) { left = null; }",
		"js for of":           "for (const row of rows) if (row.count >= limit) { full = true }",
		"ts cast":             "if ((value as number) >= limit) { capped = true }",
		"ts readonly":         "if (row.kind && (KINDS as readonly string[]).includes(row.kind)) { kind = row.kind; }",
		"rust guard":          "if n != 0 && matches!(kind(n), Kind::Def(v, _) if v.open()) { best = n }",
		"java declaration":    "for (int i = 0; i < size; i++) { total += read(i); }",
		"java stream":         "while ((line = reader.readLine()) != null) { count++; }",
		"java pattern":        "if (shape instanceof Circle c && c.radius() > limit) { return c; }",
		"c pointer":           "while (node->next != NULL && node->size < 16u) { node = node->next; }",
		"rust let":            "if let Some(item) = queue.pop() && item.rank >= floor { best = item }",
		"rust cast":           "if total as usize >= rows.len() { return None }",
		"rust byte":           "while pos < end && buf[pos] != b'x' { pos += 1 }",
		"php":                 "if ($count >= $limit && !$trusted) { $review = true; }",
		"php words":           "if ($count >= $limit and not $trusted) { $review = true; }",
		"statements in prose": "if retries >= 3 the worker runs { queue.push(job); return false; }",
	} {
		if v := g.InspectJSON(map[string]any{"summary": text}); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
			t.Errorf("%s: code passed: %+v", name, v.Violations)
		}
	}
	split := map[string]any{"notes": []any{"if depth >= ceiling && !forced {", " halted = true }"}}
	if v := g.InspectJSON(split); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
		t.Errorf("code split across a list passed: %+v", v.Violations)
	}
	for name, text := range map[string]string{
		"prose":             "当重试次数不低于上限且缓存未命中时，标记为降级。",
		"prose operators":   "if retries >= 3 and the cache is cold, the call is degraded",
		"python shape":      "if retries >= 3 and cold: degrade()",
		"set after a rule":  "for sizes >= 3 the reader accepts {small, medium}",
		"template":          "if count >= 3 the label reads {name} (or {total})",
		"json":              `if status == 429 the body is {"code": "busy", "retry": true}`,
		"css behind markup": `<p>for <b>all</b> cards</p><style>.card{color:red;margin:0}</style>`,
		"route pattern":     "for a -> b the route is /orders/{id}",
		"empty literal":     "falls through when kind != text and returns Outcome{}",
	} {
		gapPass(t, g, name, map[string]any{"summary": text})
	}
}

// Log lines and metric selectors carry key=value pairs in braces. Next to a
// threshold they are a question about behavior, not a block of code.
func TestLabelsBehindAThresholdAreNotCode(t *testing.T) {
	g := New(Config{})
	texts := []string{
		// Found by independent review.
		`if status == 429 the log says {retry=2, wait=5s}`,
		`for latency >= 200 ms check request_duration{region="west"}`,
		`Please check if status == 429 in the log {retry=2, wait=5s}.`,
		`Can you check the p95 for latency >= 200 ms on request_duration{region="west"}?`,

		// Metric selectors.
		`for latency >= 200ms check request_duration{region="west", env="prod"}`,
		`for error rate >= 5% look at http_requests_total{code=~"5..", region!="east"}`,
		`if errors > 5 && http_requests_total{code="500"} > 2 the alert fires`,
		`if p95 >= 200 check histogram_quantile(0.95, request_duration_bucket{le="0.5"})`,
		`Why does the alert fire for latency >= 200 ms on rate(http_requests_total{code="500"}[5m])?`,
		`while the backlog >= 100, which pods report queue_depth{pool="slow"}?`,
		`if queue_depth{pool="slow"} >= 100 then compare request_duration{region="west"}`,

		`if latency >= 200 ms the panel shows {sum(rate(request_duration_sum[5m]))}`,

		// Log lines.
		`if status == 429 {retry=2, wait=5s}`,
		`if (status == 429) {retry=2, wait=5s}`,
		`if status == 429 {retry=2 wait=5s}`,
		`if (status == 429) { retry = 2, wait = 5s }`,
		`if status == 429 the log says {retry=2}`,
		`if status == 429 the log says { retry = 2, wait = 5s }`,
		`if status == 429 the log says {retry=2 wait=5s}`,
		`if status == 429 the log says {retry=2; wait=5s}`,
		`if status == 429 the log says {reason=too many requests, retry=2}`,
		"if status == 429 the log says {\n  retry=2,\n  wait=5s\n}",
		`if status == 429, expect {msg="slow down; retry", wait=5s}`,
		`for retries >= 3 && timeouts >= 2 the trace shows {attempt=3, cached=false}`,
		`Does the worker stop if attempts >= 3 and the entry reads {state=halted, attempt=3}?`,
		`Is it expected that if attempts != 0 the span has {attempt=1}?`,
		`What happens for size >= 10 MB when the line is {size=12MB, dropped=true}?`,

		"With `if status == 429` the log says `{retry=2}`",
		`The rule "for latency >= 200" matches request_duration{region="west"}`,
		"Does **if retries >= 3** print {retry=2, wait=5s}?",
		`it doesn't stop if status == 429, the entry isn't {retry=2}`,

		// Chinese around the same content.
		`请看 if status == 429 时日志里的 {retry=2, wait=5s}`,
		`排查 for latency >= 200 ms，指标是 request_duration{region="west"}`,
		`if status == 429，日志为 {retry=2}`,
	}
	for _, text := range texts {
		gapPass(t, g, text, map[string]any{"summary": text})
		gapPass(t, g, "finding: "+text, map[string]any{"findings": []any{map[string]any{"claim": text, "symbol": "retryLoop"}}})
		if left, right, ok := strings.Cut(text, "{"); ok {
			gapPass(t, g, "list: "+text, map[string]any{"notes": []any{left, "{" + right}})
		}
	}
}
