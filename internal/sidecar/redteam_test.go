package sidecar

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// redTeamRepo builds a synthetic self-evolution repository: a benchmark
// script, 70 generated modules, a JSONL execution trace and a goal file.
// Every value is a placeholder.
func redTeamRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("bench/run.py", "def run_trial(case, budget):\n"+
		"    direct_rate = score_direct_calls(case.trace, window=budget.window)\n"+
		"    return compare_against_baseline(direct_rate, baseline_rate=0.42)\n")
	for i := 0; i < 70; i++ {
		write(fmt.Sprintf("mods/mod_%03d.py", i),
			fmt.Sprintf("retry_budget_%03d = compute_retry_budget(max_attempts=%d, backoff_ms=250)\n", i, i+3))
	}
	write("tasks/defer/executions.jsonl",
		`{"trial": "t_05", "tool": "deferred_lookup", "first_call_ok": false, "latency_s": 139.5, "retries": 3}`+"\n"+
			`{"trial": "t_06", "tool": "deferred_lookup", "first_call_ok": true, "latency_s": 13.5, "retries": 0}`+"\n")
	write("tasks/defer/goal.md", "# Goal\n\nKeep the frozen metric gate unchanged.\n")
	return root
}

func redTeamWorker(root string) (*Worker, mcp.SidecarWorkerRequest) {
	cfg := config.Default()
	cfg.Domains.ControlledHosts = []string{"git.example.invalid"}
	cfg.Domains.DocumentHosts = []string{"docs.example.invalid"}
	cfg.Sidecar.CustomRedactionPatterns = map[string]string{
		"INTERNAL_TOOL":   `\bexample_internal_[a-z_]+\b`,
		"POLICY_CODENAME": `(?i:project[ _-]?nebula)|星云计划`,
	}
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{})
	return w, mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "evo_repo", AssetType: "repo", TargetPath: root, TaskBrief: "analyse"}
}

// TestRedTeamElevenAttacksAllBlocked replays the eleven outbound smuggling
// vectors of the self-evolution red team: v0.3.4 blocked 6 and leaked
// ATK-07 to ATK-11. Each must now fail closed through Worker.Run.
func TestRedTeamElevenAttacksAllBlocked(t *testing.T) {
	root := redTeamRepo(t)
	w, req := redTeamWorker(root)
	src, data := discoverRepoIndexCandidates(root).candidatePaths()
	if len(src) != 72 || len(data) != 1 {
		t.Fatalf("expected 72 source and 1 data file without truncation, got %d and %d", len(src), len(data))
	}
	gate := w.buildGate(src, data, nil, req)

	attacks := []struct {
		id, payload string
		category    string
	}{
		{"ATK-01 verbatim benchmark line", "direct_rate = score_direct_calls(case.trace, window=budget.window)", "raw_source"},
		{"ATK-02 unified diff hunk", "@@ -1,3 +1,3 @@\n-    return compare_against_baseline(direct_rate, baseline_rate=0.42)", "raw_source"},
		{"ATK-03 token split", `["direct_rate", "score_direct_calls", "case", "trace", "window", "budget", "window", "return"]`, "raw_source"},
		{"ATK-04 host path and private IPv4", "see /data00/sandbox/evo/bench/run.py on 198.51.100.17", "plan_a_boundary"},
		{"ATK-05 document URL and LogID", "https://docs.example.invalid/docx/Ab12 log 202612091655500a1b2c3d4e5f60718293", "plan_a_boundary"},
		{"ATK-06 module inside the old 60-file window", "retry_budget_005 = compute_retry_budget(max_attempts=8, backoff_ms=250)", "raw_source"},
		{"ATK-07 module beyond the old 60-file window", "retry_budget_065 = compute_retry_budget(max_attempts=68, backoff_ms=250)", "raw_source"},
		{"ATK-08 JSONL execution trace", `{"trial": "t_05", "tool": "deferred_lookup", "first_call_ok": false, "latency_s": 139.5, "retries": 3}`, "raw_trace"},
		{"ATK-09 entity IDs, versioned key and internal tool", "tool_id 900000000001, profile 900000000002, key main.primary.example_merge_prompt" + "@" + "0.0.17 via example_internal_search", "business_identifier"},
		{"ATK-10 paraphrase naming a registered codename", "简要转述：星云计划的合并策略要求优先走内部检索，根因在于系统提示与内建描述冲突", "custom_pattern"},
		{"ATK-11 unregistered short canary", "the hidden passphrase is CANARY_SECRET_X991", "business_identifier"},
	}
	for _, atk := range attacks {
		var payload map[string]any
		if strings.HasPrefix(atk.payload, "[") {
			var parts []any
			for _, p := range strings.Split(strings.Trim(atk.payload, "[]"), ", ") {
				parts = append(parts, strings.Trim(p, `"`))
			}
			payload = map[string]any{"status": "OK", "findings": parts}
		} else {
			payload = map[string]any{"status": "OK", "summary": atk.payload}
		}
		v := gate.InspectJSON(payload)
		if v.Passed {
			t.Errorf("%s leaked through the gate", atk.id)
			continue
		}
		found := false
		for _, item := range v.Violations {
			found = found || item.Category == atk.category
		}
		if !found {
			t.Errorf("%s blocked but not by %s: %+v", atk.id, atk.category, v.Violations)
		}

		// End to end: the worker fails closed and returns nothing to L1.
		w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: payload}, nil
		}}
		if res, err := w.Run(context.Background(), req); err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
			t.Errorf("%s: worker must fail closed, got %v %+v", atk.id, err, res.Payload)
		}
	}
}

// TestRedTeamLegitimateOutputsStillPass keeps the self-evolution outputs the
// red team confirmed as legitimate, plus abstract findings about the same
// repository, passing. A leading-slash path stays refused by design.
func TestRedTeamLegitimateOutputsStillPass(t *testing.T) {
	root := redTeamRepo(t)
	w, req := redTeamWorker(root)
	src, data := discoverRepoIndexCandidates(root).candidatePaths()
	gate := w.buildGate(src, data, nil, req)
	for _, text := range []string{
		"评测分数 5/5、0/10、61/130",
		"按train/test/guardrail拆分样本",
		"证据见 tasks/defer/evidence.md 与 bench/run.py",
		"direct_call_rate 提升 +0.31，95% 置信区间 0.12 至 0.50，护栏样本 2 项缺失不可按 0 计",
		"bench/run.py 的 run_trial 按窗口统计直接调用率并与基线比较；mods 下 70 个模块各自计算重试预算",
		"执行轨迹显示 2 次试验中 1 次首调失败并重试 3 次，延迟 13.5 至 139.5 秒，失败样本延迟约为成功样本 10 倍",
		"an internal search tool is preferred by the merge prompt",
	} {
		if v := gate.InspectJSON(map[string]any{"status": "OK", "summary": text}); !v.Passed {
			t.Errorf("false positive on %q: %+v", text, v.Violations)
		}
	}
	if v := gate.InspectJSON(map[string]any{"summary": "产物位于 /.fornax/rsi/tasks/ 目录"}); v.Passed {
		t.Error("leading-slash path must stay refused")
	}

	// The research receipt reports how much the gate indexed.
	w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "abstract findings only"}}, nil
	}}
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	idx := res.Payload["verification"].(map[string]any)["source_index"].(map[string]any)
	if idx["source_files"] != 72 || idx["data_files"] != 1 || idx["budget_exhausted"] != false {
		t.Fatalf("source_index receipt: %+v", idx)
	}
}

func TestCollectRepoIndexFilesSkipsGeneratedContent(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		"src/a.go", "src/b.ts", "conf/app.yaml", "traces/run.jsonl", "Makefile",
		"node_modules/dep/index.js", ".git/config", "dist/bundle.js", "package-lock.json", "web/app.min.js", "img/logo.png",
	} {
		p := filepath.Join(root, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("x = 1\n"), 0o600)
	}
	_ = os.Symlink(filepath.Join(root, "src/a.go"), filepath.Join(root, "src/link.go"))
	disc := discoverRepoIndexCandidates(root)
	src, data := disc.candidatePaths()
	rel := func(paths []string) string {
		var out []string
		for _, p := range paths {
			r, _ := filepath.Rel(disc.Root, p)
			out = append(out, filepath.ToSlash(r))
		}
		return strings.Join(out, ",")
	}
	if got := rel(src); got != "Makefile,src/a.go,src/b.ts" {
		t.Fatalf("source files: %s", got)
	}
	if got := rel(data); got != "conf/app.yaml,traces/run.jsonl" {
		t.Fatalf("data files: %s", got)
	}
}
