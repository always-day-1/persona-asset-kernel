package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func enforceWithoutModel(t *testing.T, g *redaction.Gate, draft map[string]any, reply string) (redaction.SelfHealOutcome, int) {
	t.Helper()
	calls := 0
	client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		calls++
		if reply == "" {
			return llm.CompletionResponse{}, errors.New("no model in this test")
		}
		return llm.CompletionResponse{Content: reply}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	return g.EnforceWithRewrite(draft, 3, 4096, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil), calls
}

// The rule reads the field name, so only the placeholder can pass. A statement
// is replaced without a model call.
func TestCredentialStatementHealsWithoutModel(t *testing.T) {
	for name, value := range map[string]any{
		"chinese": "导出只需要读权限，凭据留在服务端。",
		"english": "Export needs read access only, the token stays on the server.",
		"list":    []any{"导出只需要读权限。", "查询不需要权限，也不发放凭据。"},
	} {
		t.Run(name, func(t *testing.T) {
			g := redaction.New(redaction.Config{})
			draft := map[string]any{
				"summary":     "导出入口先核对调用方身份。",
				"constraints": map[string]any{"authorization": value, "retry": "失败后不重试。"},
			}
			before, _ := json.Marshal(draft)
			out, calls := enforceWithoutModel(t, g, draft, "")
			if !out.Passed || calls != 0 || out.Rewrites != 1 {
				t.Fatalf("passed=%v calls=%d rewrites=%d violations=%+v", out.Passed, calls, out.Rewrites, out.LastVerdict.Violations)
			}
			raw, _ := json.Marshal(out.Payload)
			for _, leak := range []string{"读权限", "read access"} {
				if strings.Contains(string(raw), leak) {
					t.Errorf("%q survived: %s", leak, raw)
				}
			}
			if !strings.Contains(string(raw), "失败后不重试。") {
				t.Errorf("a clean field changed: %s", raw)
			}
			if after, _ := json.Marshal(draft); string(after) != string(before) {
				t.Errorf("the caller's draft changed: %s", after)
			}
		})
	}
}

// What could be the credential itself blocks the draft as before.
func TestCredentialValueStaysBlocked(t *testing.T) {
	const value = "Zq7-Xw2-Lm9-Rt4"
	for name, v := range map[string]any{
		"value":             value,
		"short value":       "hunter2",
		"number":            float64(48201733),
		"value in a text":   "调用服务端接口时填写 " + value + " 即可。",
		"value among texts": []any{"导出只需要读权限。", value},
	} {
		t.Run(name, func(t *testing.T) {
			g := redaction.New(redaction.Config{})
			if out, _ := enforceWithoutModel(t, g, map[string]any{"summary": "导出入口已核对。", "token": v}, ""); out.Passed {
				t.Errorf("draft passed: %v", out.Payload)
			}
		})
	}
}

// Masking one field must not release a value that also stands elsewhere.
func TestCredentialRepairRefusesRepeatedValue(t *testing.T) {
	const value = "Zq7-Xw2-Lm9-Rt4"
	for name, draft := range map[string]map[string]any{
		"same text":  {"password": value, "summary": "登录时填写 " + value + " 即可。"},
		"other case": {"password": value, "summary": "登录时填写 " + strings.ToLower(value) + " 即可。"},
		"statement":  {"password": "导出只需要读权限。", "summary": "导出只需要读权限。"},
		"field name": {"password": value, "limits": map[string]any{value: "上限"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := redaction.New(redaction.Config{})
			if _, _, ok := applyCredentialPlaceholders(draft, g.InspectJSON(draft).RewriteFeedback()); ok {
				t.Error("the repair released a repeated value")
			}
			if out, _ := enforceWithoutModel(t, g, draft, ""); out.Passed {
				t.Errorf("draft passed: %v", out.Payload)
			}
		})
	}
}

// Other violations of the same draft still go to the model.
func TestCredentialRepairLeavesOtherViolations(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{
		"token":    "令牌始终留在服务端。",
		"findings": []any{map[string]any{"claim": "db.internal stores records"}},
	}
	out, calls := enforceWithoutModel(t, g, draft, `{"patches":{"findings[0].claim":"an internal database stores aggregate records"}}`)
	if !out.Passed || calls != 1 {
		t.Fatalf("passed=%v calls=%d violations=%+v", out.Passed, calls, out.LastVerdict.Violations)
	}
}

// A path next to a symbol that names a key needs no rewrite at all.
func TestPathBesideKeySymbolNeedsNoRewrite(t *testing.T) {
	g := redaction.New(redaction.Config{KnownRelPaths: []string{"src/parcel/loader.rs"}})
	out, calls := enforceWithoutModel(t, g, map[string]any{"findings": []any{
		map[string]any{"claim": "标签由批次号和序号拼成。", "path": "src/parcel/loader.rs", "symbol": "shard_key", "lines": "12-18"},
	}}, "")
	if !out.Passed || calls != 0 || out.Rewrites != 0 {
		t.Fatalf("passed=%v calls=%d rewrites=%d violations=%+v", out.Passed, calls, out.Rewrites, out.LastVerdict.Violations)
	}
}
