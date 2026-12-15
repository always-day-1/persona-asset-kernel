package redaction

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestKnownDeepRelativePathsDoNotTripSmuggleWhileAttacksStayBlocked(t *testing.T) {
	root := t.TempDir()
	deepScript := "plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh"
	deepDoc := "plugins/flow-orchestration-kit/skills/run-preflight-check/SKILL.md"
	manifestJSON := "plugins/flow-orchestration-kit/manifest.json"

	write := func(rel, body string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	pScript := write(deepScript,
		"#!/usr/bin/env bash\n"+
			`RUNNER_PATH="plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh"`+"\n"+
			"exit_code=$(run_preflight_guard --strict --candidate-lock=required --mode=nightly)\n"+
			"direct_rate = score_direct_calls(case.trace, window=budget.window)\n"+
			"return compare_against_baseline(direct_rate, baseline_rate=0.42)\n",
	)
	pDoc := write(deepDoc,
		"# 编排前置门禁说明\n\n"+
			"编排中心管理模板版本与需求生命周期状态，本地插件按能力包执行并回写产物索引。\n"+
			"参考路径 plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh 执行检查。\n"+
			"embedded_secret_check = validate_signed_receipt(payload, strict_mode=true)\n",
	)
	pManifest := write(manifestJSON,
		`{"entry": "plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh", "trace_id": "t_99", "latency_ms": 1420, "status": "retry"}`+"\n",
	)

	g := New(Config{
		RepoRoot:          root,
		SourceFiles:       []string{pScript, pDoc},
		DataFiles:         []string{pManifest},
		StrictLegacySlash: true,
	})

	// Positive cases: citing deep genuine repo-relative paths and short Chinese architectural summaries must pass.
	allowed := []map[string]any{
		{
			"status":  "OK",
			"summary": "前置门禁逻辑位于 plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh 与 plugins/flow-orchestration-kit/skills/run-preflight-check/SKILL.md，编排中心管理模板版本与状态。",
			"findings": []any{
				map[string]any{
					"path":  deepScript,
					"lines": "2-4",
					"claim": "验证 plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh:3 在前置检查失败后的返回码分支。",
				},
				map[string]any{
					"path":  deepDoc,
					"claim": "目录 plugins/flow-orchestration-kit/skills/run-preflight-check 下文档描述了门禁规范。",
				},
			},
		},
		{
			"status":  "OK",
			"summary": "manifest 位于 plugins/flow-orchestration-kit/manifest.json，共 1 条配置入口。",
		},
	}
	for i, payload := range allowed {
		if v := g.InspectJSON(payload); !v.Passed {
			t.Errorf("allowed case %d falsely blocked: %+v", i, v.Violations)
		}
	}

	// Negative cases: zero relaxation on smuggling, verbatim lines, absolute paths, embedded md code, or trace records.
	blocked := []struct {
		name     string
		payload  map[string]any
		wantRule string
	}{
		{
			name:     "forged slash-delimited code smuggling",
			payload:  map[string]any{"summary": "direct_rate/score_direct_calls/case/trace/window/budget/window/return"},
			wantRule: "RAW_SOURCE_TOKEN_SMUGGLE",
		},
		{
			name:     "host absolute path containing genuine relpath",
			payload:  map[string]any{"summary": "see /srv/sandbox/repo/" + deepScript},
			wantRule: "HOST_ABS_PATH_DENIED",
		},
		{
			name:     "verbatim source line containing genuine relpath",
			payload:  map[string]any{"summary": `RUNNER_PATH="plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh"`},
			wantRule: "RAW_SOURCE_SUBSTRING_MATCH",
		},
		{
			name:     "verbatim code line next to genuine relpath",
			payload:  map[string]any{"summary": deepScript + ": direct_rate = score_direct_calls(case.trace, window=budget.window)"},
			wantRule: "RAW_SOURCE_SUBSTRING_MATCH",
		},
		{
			name:     "embedded code line inside markdown file",
			payload:  map[string]any{"summary": "embedded_secret_check = validate_signed_receipt(payload, strict_mode=true)"},
			wantRule: "RAW_SOURCE_SUBSTRING_MATCH",
		},
		{
			name:     "verbatim json data record containing genuine relpath",
			payload:  map[string]any{"summary": `{"entry": "plugins/flow-orchestration-kit/skills/run-preflight-check/scripts/night-run-gate.sh", "trace_id": "t_99", "latency_ms": 1420, "status": "retry"}`},
			wantRule: "RAW_DATA_RECORD_MATCH",
		},
		{
			name:     "verbatim long markdown prose copied (>18 tokens)",
			payload:  map[string]any{"summary": "编排中心管理模板版本与需求生命周期状态，本地插件按能力包执行并回写产物索引。"},
			wantRule: "DOC_BODY_TOKEN_SMUGGLE",
		},
	}
	for _, tc := range blocked {
		v := g.InspectJSON(tc.payload)
		if v.Passed || !slices.Contains(ruleIDs(v), tc.wantRule) {
			t.Errorf("%s: want %s blocked, got passed=%v rules=%v", tc.name, tc.wantRule, v.Passed, ruleIDs(v))
		}
	}
}

func TestCodeNgramCJKWeightDoesNotInflateShortPhrases(t *testing.T) {
	g := New(Config{
		SourceContents: map[string]string{
			"service/handler.go": "func SyncTemplateState(ctx context.Context) error {\n" +
				"\treturn wrapErr(\"flow_update_node 返回 节点状态异常\")\n" +
				"}\n",
		},
	})
	// Short mixed phrase (5 Han chars + 3 English words): rune weight 28 < 30 must not false-positive.
	if v := g.InspectJSON(map[string]any{"summary": "排查 flow_update_node 返回 节点状态异常 的处理链路"}); !v.Passed {
		t.Fatalf("short mixed CJK/ASCII prose falsely blocked: %+v", v.Violations)
	}
	// Verbatim code line still blocked.
	if v := g.InspectJSON(map[string]any{"summary": `return wrapErr("flow_update_node 返回 节点状态异常")`}); v.Passed {
		t.Fatal("verbatim code line must remain blocked")
	}
}
