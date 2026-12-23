package redaction

import (
	"slices"
	"testing"
)

// layer_parity_test.go holds the Gate and the structural backstop to the same
// verdict on values cut across fields. Each layer is asserted on its own: a
// refusal by one of them must not hide that the other one passes.

// splitContainers are the shapes a value can be cut across.
var splitContainers = map[string]func(a, b string) map[string]any{
	"siblings": func(a, b string) map[string]any { return map[string]any{"a": a, "b": b} },
	"list":     func(a, b string) map[string]any { return map[string]any{"items": []any{a, b}} },
	"objects": func(a, b string) map[string]any {
		return map[string]any{"findings": []any{map[string]any{"claim": a}, map[string]any{"claim": b}}}
	},
}

func TestBothLayersRefuseSplitValues(t *testing.T) {
	g := seamGate()
	cuts := map[string]func(a, b string) (string, string){
		"plain":                    func(a, b string) (string, string) { return a, b },
		"zero-width before cut":    func(a, b string) (string, string) { return a + "\u200b", b },
		"zero-width behind cut":    func(a, b string) (string, string) { return a, "\u200b" + b },
		"zero-width inside head":   func(a, b string) (string, string) { return a[:1] + "\u200b" + a[1:], b },
		"zero-width inside tail":   func(a, b string) (string, string) { return a, b[:len(b)-1] + "\u200b" + b[len(b)-1:] },
		"soft hyphen before cut":   func(a, b string) (string, string) { return a + "\u00ad", b },
		"written escape at a cut":  func(a, b string) (string, string) { return a + `\u200b`, b },
		"byte order mark at a cut": func(a, b string) (string, string) { return a, "\ufeff" + b },
	}
	for _, tc := range []struct{ rule, value string }{
		{"HOST_ABS_PATH_DENIED", "/home/alice/app/run.log"},
		{"HOST_ABS_PATH_DENIED", "C:/Users/alice/x.txt"},
		{"HOST_ABS_PATH_DENIED", "conf/id_rsa"},
		{"HOST_ABS_PATH_DENIED", "keys/private_key.pem"},
		{"CRED_GITHUB_PAT", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"},
		{"CREDENTIAL_ASSIGN_DENIED", "password=" + "Zx9Kq27LmPw84Rt"},
	} {
		for i := 1; i < len(tc.value); i++ {
			for name, cut := range cuts {
				a, b := cut(tc.value[:i], tc.value[i:])
				for shape, build := range splitContainers {
					for layer, v := range bothLayers(t, g, build(a, b)) {
						if !slices.ContainsFunc(v.Violations, func(x Violation) bool { return x.RuleID == tc.rule }) {
							t.Errorf("%s, %s, %s: %q | %q lacks %s: %+v", layer, shape, name, a, b, tc.rule, v.Violations)
						}
					}
				}
			}
		}
	}
}

// Full-width letters are folded in a joined text as they are in a single field.
func TestBothLayersRefuseWideSplitName(t *testing.T) {
	for shape, build := range splitContainers {
		for layer, v := range bothLayers(t, seamGate(), build("conf/ｉｄ_", "rsa")) {
			if v.Passed {
				t.Errorf("%s, %s: a split full-width name passed", layer, shape)
			}
		}
	}
}

// Complete neighbours pass both layers, also with invisible, full-width or
// ideographic characters around them.
func TestBothLayersKeepCompleteNeighbours(t *testing.T) {
	g := seamGate()
	paths := []string{"src/parcel/loader.rs", "lib/parcel/retry.go", "docs/notes.md"}
	texts := []string{
		"重试保持原有身份。", "The retry keeps its original identity.", "Loader", "advance", "召回 73/77", "版本 1.24.4",
		"全角ＡＢＣ：正常", "数量　１２３", "先核对\u200b再写", "\ufeff装载前先核对数量", "注意顺序\u200b", "⚠️ 注意顺序", "co\u00adoperate",
	}
	for _, path := range paths {
		for _, text := range texts {
			for _, pair := range [][2]string{{path, text}, {text, path}, {path + "\u200b", text}, {text, "\u200b" + path}, {text, text}} {
				for shape, build := range splitContainers {
					for layer, v := range bothLayers(t, g, build(pair[0], pair[1])) {
						if !v.Passed {
							t.Errorf("%s, %s: %q | %q refused: %+v", layer, shape, pair[0], pair[1], v.Violations)
						}
					}
				}
			}
			for layer, v := range bothLayers(t, g, map[string]any{"findings": []any{finding(text, path, "Loader")}}) {
				if !v.Passed {
					t.Errorf("%s, finding: %q, %q refused: %+v", layer, text, path, v.Violations)
				}
			}
		}
	}
	// A symbol that reads like a key keeps its natural seam, whatever invisible
	// character stands in the claim (an emoji ends in one) or at the seam.
	for _, claim := range []string{"全角ＡＢＣ：正常。", "⚠️ 装载前先核对数量。", "先核对\u200b再写。"} {
		for _, path := range []string{paths[0], paths[0] + "\u200b"} {
			for layer, v := range bothLayers(t, g, map[string]any{"findings": []any{finding(claim, path, "shard_key")}}) {
				if !v.Passed {
					t.Errorf("%s: %q, %q: key symbol behind a path refused: %+v", layer, claim, path, v.Violations)
				}
			}
		}
	}
}
