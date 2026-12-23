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

// blockSpacings writes entries behind head in braces, once per combination of
// spaces at the brace, inside it, at the separator and around the operator.
// An entry holds its operator between two bars: busy|=|true.
func blockSpacings(head, sep string, entries ...string) []string {
	var out []string
	for _, brace := range []string{"{", " {"} {
		for _, pad := range []string{"", " "} {
			for _, behind := range []string{"", " "} {
				for _, around := range [][2]string{{"", ""}, {" ", ""}, {"", " "}, {" ", " "}} {
					parts := strings.Split(strings.Join(entries, sep+behind), "|")
					for i := 1; i < len(parts); i += 2 {
						parts[i] = around[0] + parts[i] + around[1]
					}
					body := strings.Join(parts, "")
					out = append(out, head+brace+pad+body+pad+"}")
				}
			}
		}
	}
	return out
}

// Spaces mean nothing to JavaScript, so they must not decide either.
func TestCommaAssignmentsAreCodeHoweverSpaced(t *testing.T) {
	g := New(Config{})
	refuse := func(text string) {
		t.Helper()
		if v := g.InspectJSON(map[string]any{"summary": text}); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
			t.Errorf("code passed: %q", text)
		}
	}
	for _, head := range []string{"if (size >= cap)", "while (n > 0 && !(done || idle))", "if (size >= cap) for (const row of rows)", "if (size >= cap) /* full */"} {
		for _, entries := range [][]string{
			{"busy|=|true", "count|=|0"},
			{"left|-=|1", "right|=|left-1", "ratio|=|.5"},
			{`state|=|"idle"`, `next|=|'none'`},
			{"mask|=|~bits", "last|=|new Date", "box.max|=|0xFF"},
			{"tail|=|this.#head", "form|=|/a b/g", "kind|=|row as Kind"},
		} {
			for _, text := range blockSpacings(head, ",", entries...) {
				refuse(text)
			}
		}
		for _, text := range blockSpacings(head, ",", "mask|=|~bits") {
			refuse(text)
		}
	}
	// A value no language reads keeps the same braces a log line.
	for _, entries := range [][]string{
		{"retry|=|2", "wait|=|5s"},
		{"wait|=|200ms", "retry|=|2"},
		{"ratio|=|5%", "attempt|=|3"},
		{"reason|=|too many requests", "retry|=|2"},
		{"code|=|5xx", "version|=|1.2.3"},
		{"at|=|10:32:01", "lvl|=|warn"},
		{"retry-after|=|2", "attempt|=|3"},
	} {
		for _, text := range blockSpacings("if (status >= 500)", ",", entries...) {
			gapPass(t, g, text, map[string]any{"summary": text})
		}
	}
}

// A selector on a metric is told from an assignment by the comparison behind
// it or by a metric name the brace touches.
func TestSelectorsInAConditionAreNotCode(t *testing.T) {
	g := New(Config{})
	refuse := func(text string) {
		t.Helper()
		if v := g.InspectJSON(map[string]any{"summary": text}); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
			t.Errorf("code passed: %q", text)
		}
	}
	for _, op := range []string{"=", "!=", "=~", "!~"} {
		for _, selector := range blockSpacings("up", ",", "job|"+op+`|"api"`) {
			for _, behind := range []string{" == 0", " != 1", " > 0", " < 1", " >= 0.5", "<=2", "==0", " > bool 0", " > floor"} {
				text := "if failures >= 2 && " + selector + behind + " alert the operator"
				gapPass(t, g, text, map[string]any{"summary": text})
			}
		}
	}
	for _, text := range []string{
		// Found by independent review.
		`if failures >= 2 && up{job="api"} == 0 alert the operator`,
		`if failures >= 2 && queue_depth{pool = "blue"} > 0 alert the operator`,

		`if failures >= 2 && up{job="api"} alert the operator`,
		`if failures >= 2 && queue_depth{ pool = "blue", } alert the operator`,
		`if failures>=2&&errors{code="500"}>5 alert the operator`,
		`if (failures >= 2 && errors{code="500"} > 5) alert the operator`,
		`if failures >= 2 && rate(errors{code="500"}[5m]) > 1 alert the operator`,
		`if failures >= 2 && absent(errors{code="500"}) alert the operator`,
		`if failures >= 2 && up{job="api"} == 0 && errors{code="500"} > 5 alert the operator`,
		`if failures >= 2 && up{job="api"} == 0 the log says {retry=2, wait=5s}`,
		`当 if failures >= 2 && up{job="api"} == 0 时通知值班人`,
	} {
		gapPass(t, g, text, map[string]any{"summary": text})
		gapPass(t, g, "finding: "+text, map[string]any{"findings": []any{map[string]any{"claim": text, "symbol": "alertRule"}}})
	}

	for _, head := range []string{"if failures >= 2 && cond", "if (failures >= 2)", "while failures >= 2 && queue_depth"} {
		for _, body := range []string{`{ job = "api" }`, `{job="api"}`, `{ job = "api"; }`} {
			for _, behind := range []string{"", " and nothing else", "\n> 3 replicas", " ==", " -> next"} {
				refuse(head + " " + body + behind)
			}
		}
	}
	for _, text := range []string{
		`if (failures >= 2){job="api"}`,
		`if failures>=2&&hidden{verdict="GREEN"}`,
		`(the rule is if failures >= 2 && cond { job = "api" })`,
		`if (failures >= 2 && rows.any{ job = "api" })`,
		`if failures >= 2 && cond { retries = 0 } == 0`,

		// A selector inside the condition does not hide the block behind it.
		`if failures >= 2 && up{job="api"} == 0 { paused = true }`,
		`if failures >= 2 && queue_depth{pool = "blue", env!="dev"} > 0 { return true }`,
		`if (failures >= 2 && up{job="api"} == 0) { paused=true, retries=0 }`,
		`if failures >= 2 && rate(errors{code="500"}[5m]) > 1 { page(team) }`,
	} {
		refuse(text)
	}
}

// Behind words, assignments split by semicolons or lines are statements. One
// value that is no code makes them a log line, and so do commas.
func TestStatementsBehindWords(t *testing.T) {
	g := New(Config{})
	for _, head := range []string{"if attempts >= 2 the action is", "if attempts >= 2 时执行"} {
		for _, text := range append(blockSpacings(head, ";", "paused|=|true", "retries|=|0"),
			head+" {\n\tpaused = true\n\tretries = 0\n}", head+" { paused = true; }", head+" { stop(job); start(job) }") {
			if v := g.InspectJSON(map[string]any{"summary": text}); !hasRule(v, "INLINE_CODE_EXCERPT_DENIED") {
				t.Errorf("code passed: %q", text)
			}
		}
		for _, text := range append(blockSpacings(head, ";", "retry|=|2", "wait|=|5s"),
			head+" {reason=too many requests; retry=2}", head+" {at=10:32:01; retry=2}", head+" {retry=2, attempt=3}",
			head+" {\n  retry=2,\n  attempt=3\n}", head+" {\n  retry=2\n  wait=5s\n}", head+" { paused = true }") {
			gapPass(t, g, text, map[string]any{"summary": text})
		}
	}
}
