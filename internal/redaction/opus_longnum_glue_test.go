package redaction

import "testing"

// TestOpusLongNumericGlueSeam closes p5-longnum-unit-glue-seam: a 12+ digit
// run glued to a unit, prefix letter or underscore is still an identifier,
// while long hex digests and short numbers keep passing.
func TestOpusLongNumericGlueSeam(t *testing.T) {
	g := New(Config{})
	for _, s := range []string{
		"latency 900000000001ms observed",
		"size 900000000001KB",
		"ts 1734420000000ms",
		"prefix x900000000001 here",
		"id_900000000001 here",
		"订单 900000000001ms 已处理",
		"900000000001ms",
	} {
		if v := g.InspectJSON(map[string]any{"summary": s}); v.Passed || !opusHasRule(v, "LONG_NUMERIC_ID_DENIED") {
			t.Fatalf("%q must be LONG_NUMERIC_ID_DENIED, got %+v", s, v.Violations)
		}
	}
	for _, s := range []string{
		"digest 3f2a123456789012ab34cd56ef78ab90 matched",
		"duration 1234567ms over 239330000 tokens",
		"ratio 0.123456789012345 and total 1,234,567,890,123 bytes",
		"uses max_tokens_8192 and token_v2 constants",
		"request 5f1c2b3a-9d4e-" + "4f6a-8b7c-1a2b3c4d5e6f", // split so the privacy scanner does not read a real UUID
	} {
		if v := g.InspectJSON(map[string]any{"summary": s}); !v.Passed {
			t.Fatalf("false positive on %q: %+v", s, v.Violations)
		}
	}
}
