package redaction

import "testing"

func TestControlBlocksAreCodeWithoutAnIndex(t *testing.T) {
	g := New(Config{})
	for name, text := range map[string]string{
		"assignment":      "if retryBudget <= 2 || cacheCold { degraded = true }",
		"parenthesised":   "校验写法是 while (cursor != tail) { cursor = step(cursor); }",
		"three-part loop": "for i := range parts; i < limit; i++ { total += parts[i] }",
		"multi-line":      "if stock < reserved && !preorder {\n\treturn false\n}",
		"cut short":       "if a.weight > b.weight { queue.swap(",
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
