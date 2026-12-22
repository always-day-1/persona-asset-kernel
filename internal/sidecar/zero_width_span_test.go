package sidecar

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func gapFeedback(t *testing.T, v redaction.Verdict) []redaction.RewriteFeedbackItem {
	t.Helper()
	raw, err := json.Marshal(v.Violations)
	if err != nil {
		t.Fatal(err)
	}
	var out []redaction.RewriteFeedbackItem
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// Invisible characters in front of or inside a source fragment used to shift
// the reported span, so the repair cut the wrong range and left source text.
func TestSpanRedactionIgnoresInvisibleCharacters(t *testing.T) {
	src := "package pay\nfunc apply() error {\n\tif couponStackDepth > maxCouponStack && orderChannel == channelLive && retryBudget < minRetryBudget { return errCouponStackExceeded }\n\treturn nil\n}\n"
	g := redaction.New(redaction.Config{SourceContents: map[string]string{"pay/x.go": src}})
	leaked := "couponStackDepth maxCouponStack orderChannel channelLive retryBudget minRetryBudget return errCouponStackExceeded"
	const before, after = "前置说明", " 然后结束，后续还有一段补充说明文字用于占位，避免越界。"
	for _, hidden := range []string{"\u200b", "\u00ad", "\ufeff"} {
		for _, n := range []int{0, 5, 40} {
			pad := strings.Repeat(hidden, n)
			for name, text := range map[string]string{
				"in front": before + pad + " " + leaked + after,
				"inside":   before + " " + leaked[:30] + pad + leaked[30:] + after,
			} {
				t.Run(fmt.Sprintf("%s/%U/%d", name, []rune(hidden)[0], n), func(t *testing.T) {
					draft := map[string]any{"status": "OK", "findings": []any{map[string]any{"claim": text}}}
					v := g.InspectJSON(draft)
					if v.Passed {
						t.Fatal("fixture should be refused first")
					}
					out, changed := applyFeedbackSpanRedactions(draft, gapFeedback(t, v))
					if !changed {
						t.Fatalf("no span repair for %+v", v.Violations)
					}
					claim, _ := getJSONFieldString(out, "findings[0].claim")
					for _, word := range strings.Fields(leaked) {
						for size := 5; size <= len(word); size++ {
							if strings.Contains(claim, word[len(word)-size:]) || strings.Contains(claim, word[:size]) {
								t.Fatalf("residue of %q in %q", word, claim)
							}
						}
					}
					if !strings.HasPrefix(claim, before) || !strings.HasSuffix(claim, after) {
						t.Fatalf("surrounding text was cut: %q", claim)
					}
					if again := g.InspectJSON(out); !again.Passed {
						t.Fatalf("repaired draft refused: %+v", again.Violations)
					}
				})
			}
		}
	}
}

// New built-in key families are credentials: quarantine must refuse the whole
// receipt instead of dropping only the finding that holds the key.
func TestQuarantineRefusesBuiltInKeyFamilies(t *testing.T) {
	g := redaction.New(redaction.Config{})
	for name, secret := range map[string]string{
		"slack":    "xo" + "xb-" + "000000000000-SyntheticSyntheticAb",
		"google":   "AI" + "za" + "SyntheticSyntheticSynthetic01234567",
		"sentence": "口令为 " + "Zx9" + "kQ2vLm7Pt",
	} {
		findings := []any{map[string]any{"claim": "夹具里出现 " + secret + " 建议替换。"}}
		for i := 0; i < 5; i++ {
			findings = append(findings, map[string]any{"claim": fmt.Sprintf("第 %d 处先核对版本再写入。", i)})
		}
		draft := map[string]any{"status": "OK", "findings": findings}
		v := g.InspectJSON(draft)
		if _, _, deny := quarantineAdmission("research", draft, v); deny != mcp.GateDiagDenyCredential {
			t.Errorf("%s: quarantine answered %q for %+v", name, deny, v.Violations)
		}
	}
}

// Look-alike letters and invisible characters together: source fragments are
// cut at their original offsets and the result passes again. Addresses and
// host-registered names never carry spans, so a disguised one must stay refused
// as a whole, like its plain form, instead of being half repaired.
func TestSpanRedactionIgnoresLookAlikeLetters(t *testing.T) {
	src := "package pay\nfunc apply() error {\n\tif couponStackDepth > maxCouponStack && orderChannel == channelLive && retryBudget < minRetryBudget { return errCouponStackExceeded }\n\treturn nil\n}\n"
	g := redaction.New(redaction.Config{
		SourceContents: map[string]string{"pay/x.go": src},
		CustomPatterns: map[string]string{"NAME": "nebula-harbor"},
	})
	const before, after = "前置说明", " 然后结束，后续还有一段补充说明文字用于占位，避免越界。"
	disguise := strings.NewReplacer("a", "\u0430", "e", "\u0435", "o", "\u043e\u200b", "p", "\u0440").Replace
	for name, tc := range map[string]struct {
		leaked string
		repair bool
	}{
		"source": {"couponStackDepth maxCouponStack orderChannel channelLive retryBudget minRetryBudget return errCouponStackExceeded", true},
		"email":  {"someone.else" + "@" + "example-corp.com", false},
		"custom": {"nebula-harbor", false},
	} {
		t.Run(name, func(t *testing.T) {
			hidden := disguise(tc.leaked)
			draft := map[string]any{"status": "OK", "findings": []any{map[string]any{"claim": before + " " + hidden + after}}}
			v := g.InspectJSON(draft)
			if v.Passed {
				t.Fatal("fixture should be refused first")
			}
			out, changed := applyFeedbackSpanRedactions(draft, gapFeedback(t, v))
			if changed != tc.repair {
				t.Fatalf("repaired=%v, want %v for %+v", changed, tc.repair, v.Violations)
			}
			if !changed {
				return
			}
			claim, _ := getJSONFieldString(out, "findings[0].claim")
			for _, word := range strings.Fields(hidden) {
				if strings.Contains(claim, word) {
					t.Fatalf("residue of %q in %q", word, claim)
				}
			}
			if !strings.HasPrefix(claim, before) || !strings.HasSuffix(claim, after) {
				t.Fatalf("surrounding text was cut: %q", claim)
			}
			if again := g.InspectJSON(out); !again.Passed {
				t.Fatalf("repaired draft refused: %+v", again.Violations)
			}
		})
	}
}
