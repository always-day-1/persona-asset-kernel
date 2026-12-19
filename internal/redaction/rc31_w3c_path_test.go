package redaction

import (
	"encoding/json"
	"testing"
)

func rc31GateVerdict(t *testing.T, g *Gate, text string) Verdict {
	t.Helper()
	return g.InspectJSON(map[string]any{
		"doc_updates": map[string]string{"blk_001": text},
	})
}

func rc31HasRule(v Verdict, rule string) bool {
	for _, violation := range v.Violations {
		if violation.RuleID == rule {
			return true
		}
	}
	return false
}

func TestRC31W3CNamespaceLiteralExemptionIsExact(t *testing.T) {
	g := New(Config{})
	passing := map[string]string{
		"svg_double_quote":   `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>`,
		"svg_single_quote":   `<svg xmlns='http://www.w3.org/2000/svg' viewBox="0 0 10 10"></svg>`,
		"xlink_double_quote": `<svg xmlns:xlink="http://www.w3.org/1999/xlink"></svg>`,
		"xlink_single_quote": `<svg xmlns:xlink='http://www.w3.org/1999/xlink'></svg>`,
		"both_namespaces": `<svg xmlns="http://www.w3.org/2000/svg" ` +
			`xmlns:xlink="http://www.w3.org/1999/xlink"></svg>`,
	}
	for name, text := range passing {
		t.Run("pass_"+name, func(t *testing.T) {
			v := rc31GateVerdict(t, g, text)
			if !v.Passed {
				t.Fatalf("exact W3C namespace must pass: %+v", v.Violations)
			}
			payload, _ := json.Marshal(map[string]any{"doc_updates": map[string]string{"blk_001": text}})
			if sv := InspectStructuralJSONWithRelPaths(payload, g.RelPathSet()); !sv.Passed {
				t.Fatalf("structural backstop rejected exact namespace: %+v", sv.Violations)
			}
		})
	}

	blocked := map[string]string{
		"extra_query":        `<svg xmlns="http://www.w3.org/2000/svg?x=1"></svg>`,
		"extra_fragment":     `<svg xmlns="http://www.w3.org/2000/svg#evil"></svg>`,
		"extra_path":         `<svg xmlns="http://www.w3.org/2000/svg/extra"></svg>`,
		"other_scheme":       `<svg xmlns="https://www.w3.org/2000/svg"></svg>`,
		"other_host":         `<svg xmlns="http://www.w3.org.example/2000/svg"></svg>`,
		"plain_href":         `<a href="http://www.w3.org/2000/svg">x</a>`,
		"similarly_named":    `<svg data-xmlns="http://www.w3.org/2000/svg"></svg>`,
		"space_around_equal": `<svg xmlns = "http://www.w3.org/2000/svg"></svg>`,
		"xlink_extra_path":   `<svg xmlns:xlink="http://www.w3.org/1999/xlink/extra"></svg>`,
		"host_path":          `检查 /home/u/private/notes.md 与 xmlns="http://www.w3.org/2000/svg"`,
	}
	for name, text := range blocked {
		t.Run("block_"+name, func(t *testing.T) {
			v := rc31GateVerdict(t, g, text)
			if v.Passed {
				t.Fatalf("non-exact or additional URL/path must remain blocked: %q", text)
			}
			if name != "host_path" && !rc31HasRule(v, "URL_SCHEME_DENIED") {
				t.Fatalf("expected URL_SCHEME_DENIED, got %+v", v.Violations)
			}
			if name == "host_path" && !rc31HasRule(v, "HOST_ABS_PATH_DENIED") {
				t.Fatalf("expected HOST_ABS_PATH_DENIED, got %+v", v.Violations)
			}
			payload, _ := json.Marshal(map[string]any{"doc_updates": map[string]string{"blk_001": text}})
			if sv := InspectStructuralJSONWithRelPaths(payload, g.RelPathSet()); sv.Passed {
				t.Fatalf("structural backstop passed non-exact URL/path: %q", text)
			}
		})
	}
}

func TestRC31QuintApalacheProsePairDoesNotBecomePath(t *testing.T) {
	g := New(Config{})
	prose := "将网络延迟、响应乱序、重试、超时与跨端事件抽象为有界事件交错，" +
		"先验安全性；活性只在后端版本支持且明确网络恢复、超时和公平假设时检查" +
		"（Quint/Apalache 对时序性质仅部分支持，勿将默认不变量检查等同于活性验证）"
	v := rc31GateVerdict(t, g, prose)
	if !v.Passed {
		t.Fatalf("Quint/Apalache prose pair must pass: %+v", v.Violations)
	}
	payload, _ := json.Marshal(map[string]any{"doc_updates": map[string]string{"blk_013": prose}})
	if sv := InspectStructuralJSONWithRelPaths(payload, g.RelPathSet()); !sv.Passed {
		t.Fatalf("structural backstop rejected Quint/Apalache: %+v", sv.Violations)
	}

	for name, text := range map[string]string{
		"extensionless_relative": "检查 mcp/internal/runtimepath/module 的调用链",
		"parenthesised_relative": "检查（mcp/internal/runtimepath/module 的调用链）",
		"three_segment_pair":     "检查（Quint/Apalache/secret 的实现）",
		"other_proper_pair":      "检查（Secret/Path 对调用链的影响）",
		"absolute_path":          "检查（/home/u/private/module 的调用链）",
	} {
		t.Run("block_"+name, func(t *testing.T) {
			v := rc31GateVerdict(t, g, text)
			if v.Passed || !rc31HasRule(v, "HOST_ABS_PATH_DENIED") {
				t.Fatalf("real path-shaped candidate must remain blocked: %+v", v.Violations)
			}
		})
	}
}
