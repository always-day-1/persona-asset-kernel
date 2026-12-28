package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// syncStubLLM is a goroutine-safe stub for batched rewrite completions.
type syncStubLLM struct {
	mu   sync.Mutex
	reqs []llm.CompletionRequest
	fn   func(req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (s *syncStubLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.mu.Unlock()
	return s.fn(req)
}

func (s *syncStubLLM) calls(pool string) []llm.CompletionRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []llm.CompletionRequest
	for _, r := range s.reqs {
		if pool == "" || r.Pool == pool {
			out = append(out, r)
		}
	}
	return out
}

func truncatedErr() error {
	return fmt.Errorf("%w: finish_reason=max_tokens", llm.ErrOutputTruncated)
}

func requestBody(t *testing.T, req llm.CompletionRequest) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
		t.Errorf("rewrite user prompt is not JSON: %v", err)
	}
	return body
}

func requestedFields(t *testing.T, req llm.CompletionRequest) map[string]any {
	t.Helper()
	fields, _ := requestBody(t, req)["violating_fields"].(map[string]any)
	return fields
}

// cleanPatchFor returns a gate-clean patch envelope for every requested field.
func cleanPatchFor(t *testing.T, req llm.CompletionRequest) string {
	t.Helper()
	patches := map[string]any{}
	for path := range requestedFields(t, req) {
		patches[path] = "该处已改为仓内相对路径与抽象语义概括"
	}
	raw, _ := json.Marshal(map[string]any{"patches": patches})
	return string(raw)
}

func readSecurityRows(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var row map[string]any
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}

// ① format_error: fenced/prose/wrapper/list/echo variants are normalized; a
// bare request-shell echo and non-JSON stay format errors with a reason.
func TestWPJ2RewriteFormatVariantsParseAndRegate(t *testing.T) {
	cases := map[string]string{
		"fence_and_trailing_prose": "```json\n{\"patches\":{\"summary\":\"已改为合规的抽象结论\"}}\n```\n以上为修复结果。",
		"wrapper_object":           `说明如下：{"result":{"patches":{"$.summary":"已改为合规的抽象结论"}}}`,
		"patch_list":               `{"patches":[{"field_path":"summary","value":"已改为合规的抽象结论"}]}`,
		"single_string_object":     `{"patches":{"summary":{"text":"已改为合规的抽象结论"}}}`,
		"echoed_violating_fields":  `{"violating_fields":{"summary":"已改为合规的抽象结论"},"violations_to_fix":[]}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: content}, nil
			}}
			w := NewWorker(config.Default(), nil, nil, client, nil)
			g := redaction.New(redaction.Config{})
			draft := map[string]any{"status": "OK", "summary": "see /data00/private/host.go", "keep": "untouched"}
			out := g.EnforceWithRewrite(draft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
				return w.rewriteBlockedPayload(context.Background(), "primary", rw)
			}, nil)
			if !out.Passed {
				t.Fatalf("variant must parse and pass the full gate: %+v", out.AuditTrail)
			}
			if out.Payload["keep"] != "untouched" {
				t.Fatalf("unrequested field changed: %+v", out.Payload)
			}
		})
	}

	for name, tc := range map[string]struct{ content, reason string }{
		"bare_shell_echo": {`{"previous_draft_json":{"status":"OK"},"violations_to_fix":[],"rule_category_brief":[]}`, "shell_echo"},
		"not_json":        {"抱歉，我无法输出 JSON。", "unparseable_json"},
	} {
		t.Run(name, func(t *testing.T) {
			client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: tc.content}, nil
			}}
			w := NewWorker(config.Default(), nil, nil, client, nil)
			g := redaction.New(redaction.Config{})
			draft := map[string]any{"status": "OK", "summary": "see /data00/private/host.go"}
			out := g.EnforceWithRewrite(draft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
				return w.rewriteBlockedPayload(context.Background(), "primary", rw)
			}, nil)
			if out.Passed {
				t.Fatal("format failure must fail closed")
			}
			last := out.AuditTrail[len(out.AuditTrail)-1]
			if last["format_error"] != true || last["format_reason"] != tc.reason {
				t.Fatalf("want format_error reason %q, got %+v", tc.reason, last)
			}
		})
	}

	// Full-draft mode: a draft wrapped in the echoed request shell is unwrapped,
	// the shell keys are dropped, and the inner draft is fully re-gated.
	client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"rewrite_mode":"full_draft","previous_draft_json":{"status":"OK","summary":"已移除违禁原始字段并汇总结论","findings":[]},"violations_to_fix":[]}`}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"status": "OK", "summary": "ok", "raw_source": "should be removed"}
	out := g.EnforceWithRewrite(draft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if !out.Passed {
		t.Fatalf("wrapped full draft should unwrap and pass: %+v", out.AuditTrail)
	}
	for _, key := range append([]string{"raw_source"}, shellEchoKeys...) {
		if _, ok := out.Payload[key]; ok {
			t.Fatalf("key %q leaked into the released payload: %+v", key, out.Payload)
		}
	}
}

// ② truncated: a multi-field batch that truncates is split in half until it
// fits; every field is repaired within one round and the call count is bounded.
func TestWPJ2TruncatedPatchBatchSplitsAndRecovers(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"status": "OK"}
	var findings []any
	for i := 0; i < 3; i++ {
		findings = append(findings, map[string]any{
			"claim": fmt.Sprintf("模块 %d 的入口位于 /srv/build/leak%d.go，负责调度与重试。", i, i),
		})
	}
	draft["findings"] = findings
	if g.InspectJSON(draft).Passed {
		t.Fatal("fixture should be blocked")
	}
	client := &syncStubLLM{}
	client.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if len(requestedFields(t, req)) > 1 {
			return llm.CompletionResponse{}, truncatedErr()
		}
		return llm.CompletionResponse{Content: cleanPatchFor(t, req)}, nil
	}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	out := g.EnforceWithRewrite(draft, 1, 4096, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if !out.Passed {
		t.Fatalf("split batches should repair every field in one round: %+v", out.AuditTrail)
	}
	calls := client.calls("")
	if len(calls) > maxRewriteCallsPerRound {
		t.Fatalf("calls=%d exceed the per-round bound %d", len(calls), maxRewriteCallsPerRound)
	}
	if first := requestedFields(t, calls[0]); len(first) != 3 {
		t.Fatalf("small fields should first share one batch, got %d", len(first))
	}
}

// ② truncated: a single field that truncates is retried once with a doubled
// budget; an oversized field is planned with the doubled budget up front.
func TestWPJ2TruncatedSingleFieldEscalatesBudget(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"status": "OK", "summary": "see /data00/private/host.go"}
	client := &syncStubLLM{}
	client.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.MaxTokens < 2048 {
			return llm.CompletionResponse{}, truncatedErr()
		}
		return llm.CompletionResponse{Content: cleanPatchFor(t, req)}, nil
	}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	out := g.EnforceWithRewrite(draft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if !out.Passed {
		t.Fatalf("doubled budget retry should recover: %+v", out.AuditTrail)
	}
	if calls := client.calls(""); len(calls) != 2 || calls[1].MaxTokens != 2048 {
		t.Fatalf("want one truncated call then one 2x call, got %d calls", len(calls))
	}

	long := strings.Repeat("该模块按批次调度任务并在失败后退避重试，", 400) + " 入口 /srv/build/huge.go"
	batches := planPatchBatches(map[string]string{"summary": long, "gaps[0]": "short"}, 1024)
	var oversized *patchBatch
	for i := range batches {
		if len(batches[i].paths) == 1 && batches[i].paths[0] == "summary" {
			oversized = &batches[i]
		}
	}
	if oversized == nil || !oversized.escalated || oversized.maxTokens != 2048 {
		t.Fatalf("oversized field must get its own escalated batch: %+v", batches)
	}

	// Full-draft mode keeps one doubled-budget retry after truncation.
	fullClient := &syncStubLLM{}
	fullClient.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.MaxTokens < 2048 {
			return llm.CompletionResponse{}, truncatedErr()
		}
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"已移除违禁原始字段","findings":[]}`}, nil
	}
	fw := NewWorker(config.Default(), nil, nil, fullClient, nil)
	fullDraft := map[string]any{"status": "OK", "summary": "ok", "raw_source": "x"}
	fout := g.EnforceWithRewrite(fullDraft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return fw.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if !fout.Passed || len(fullClient.calls("")) != 2 {
		t.Fatalf("full draft truncation should retry once with 2x budget: passed=%v calls=%d", fout.Passed, len(fullClient.calls("")))
	}
}

// ③ a single HOST_ABS_PATH_DENIED whose tail is a registered repo-relative
// path is relativized deterministically (value, file-path-keyed value and
// key) and then passes the complete gate without any model call.
func TestWPJ2SingleHostAbsPathRelativizedAndRegated(t *testing.T) {
	const rel = "internal/sidecar/worker.go"
	g := redaction.New(redaction.Config{StrictLegacySlash: true, KnownRelPaths: []string{rel}})
	drafts := map[string]map[string]any{
		"cjk_glued_value": {"status": "OK", "summary": "入口位于/tmp/akse-run/se-9/repo/" + rel + ":1032 的门禁调用"},
		"file_path_keyed": {"status": "OK", "files": map[string]any{rel: "门禁入口见 /tmp/akse-run/repo/" + rel}},
		"abs_path_key":    {"status": "OK", "files": map[string]any{"/tmp/akse-run/repo/" + rel: "门禁入口"}},
	}
	for name, draft := range drafts {
		t.Run(name, func(t *testing.T) {
			first := g.InspectJSON(draft)
			if first.Passed {
				t.Fatal("fixture should be blocked")
			}
			for _, v := range first.Violations {
				if v.RuleID != "HOST_ABS_PATH_DENIED" {
					t.Fatalf("fixture should only trip HOST_ABS_PATH_DENIED: %+v", first.Violations)
				}
			}
			client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
				t.Error("relativizable host path must not need a model call")
				return llm.CompletionResponse{}, errors.New("unexpected")
			}}
			w := NewWorker(config.Default(), nil, nil, client, nil)
			out := g.EnforceWithRewrite(draft, 2, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
				return w.rewriteBlockedPayload(context.Background(), "primary", rw)
			}, nil)
			if !out.Passed {
				t.Fatalf("relativized payload must pass the full gate: %+v", out.LastVerdict.Violations)
			}
			raw, _ := json.Marshal(out.Payload)
			if strings.Contains(string(raw), "/tmp/") || strings.Contains(string(raw), "akse-run") || !strings.Contains(string(raw), rel) {
				t.Fatalf("host prefix must go and the repo-relative path must stay: %s", raw)
			}
		})
	}
}

// ③/⑤ a host path WITHOUT a registered relative tail is never masked or
// disguised: legacy slash normalization no longer turns it into '、'-joined
// prose, so without a real repair it stays blocked.
func TestWPJ2UnknownHostPathIsNeverDisguisedOrMasked(t *testing.T) {
	g := redaction.New(redaction.Config{StrictLegacySlash: true})
	draft := map[string]any{"status": "OK", "summary": "入口位于/data00/home/someuser/repo/internal/x/y.go 的函数"}
	verdict := g.InspectJSON(draft)
	if verdict.Passed {
		t.Fatal("fixture should be blocked")
	}
	if repaired, ok := applyDeterministicFeedbackRepairsWithGate(g, draft, verdict.RewriteFeedback()); ok {
		t.Fatalf("no lossless deterministic fix exists, got %+v", repaired)
	}
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"summary":"入口位于/data00/home/someuser/repo/internal/x/y.go 的函数"}}`}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	out := g.EnforceWithRewrite(draft, 2, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if out.Passed || out.ErrorCode != redaction.CodeBlocked {
		t.Fatalf("unrepaired host path must fail closed: %+v", out)
	}
}

func wpj2Worker(t *testing.T, client llm.Client, draft map[string]any) (*Worker, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 1
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fallback_pool"}
	w := NewWorker(cfg, nil, nil, client, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: draft}, nil
		},
	})
	logPath := filepath.Join(t.TempDir(), "security.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	w.Security = logger
	return w, logPath
}

func fallbackRepairRows(t *testing.T, logPath string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, row := range readSecurityRows(t, logPath) {
		if row["event"] == auditlog.EventRedactionVerdict && row["fallback_repair"] == true {
			out = append(out, row)
		}
	}
	return out
}

// ④ the primary pool's localized repair keeps truncating; the fallback pool
// gets a bounded, tool-free targeted repair of only the violating fields,
// which passes the complete gate and is audited with its pool.
func TestWPJ2CrossPoolTargetedRepairRescuesTruncatedPrimary(t *testing.T) {
	draft := map[string]any{
		"status":  "OK",
		"summary": "研究结论：门禁在写回前执行",
		"findings": []any{
			map[string]any{"path": "internal/a.go", "claim": "入口在 /srv/build/a.go 中完成校验"},
		},
	}
	client := &syncStubLLM{}
	client.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent != nil {
			t.Error("repairs must be tool-free completions")
		}
		if req.Pool != "fallback_pool" {
			return llm.CompletionResponse{}, truncatedErr()
		}
		body := requestBody(t, req)
		if body["rewrite_mode"] != "field_patch" {
			t.Errorf("fallback must stay a targeted field repair, got %v", body["rewrite_mode"])
		}
		if _, full := body["previous_draft_json"]; full {
			t.Error("targeted repair must not resend the whole draft")
		}
		return llm.CompletionResponse{Content: cleanPatchFor(t, req)}, nil
	}
	w, logPath := wpj2Worker(t, client, draft)
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "a", TaskBrief: "x", Pool: "primary",
	})
	if err != nil {
		t.Fatalf("fallback targeted repair should rescue the run: %v", err)
	}
	raw, _ := json.Marshal(res.Payload)
	if strings.Contains(string(raw), "/srv/") {
		t.Fatalf("released payload still carries the host path: %s", raw)
	}
	if res.Payload["summary"] != "研究结论：门禁在写回前执行" {
		t.Fatalf("passing field must be preserved verbatim: %+v", res.Payload["summary"])
	}
	rows := fallbackRepairRows(t, logPath)
	if len(rows) != 1 || rows[0]["passed"] != true || rows[0]["pool"] != "fallback_pool" {
		t.Fatalf("want one audited passing fallback round on fallback_pool, got %+v", rows)
	}
}

// ④ two bounded fallback rounds: the second round only sees the residual
// verdict of the first candidate and finishes the repair.
func TestWPJ2CrossPoolRepairSecondRoundUsesResidualVerdict(t *testing.T) {
	draft := map[string]any{
		"status":  "OK",
		"summary": "入口 /srv/build/a.go",
		"gaps":    []any{"未核实 /srv/build/b.go 的回退分支"},
	}
	client := &syncStubLLM{}
	fallbackRound := 0
	client.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool != "fallback_pool" {
			return llm.CompletionResponse{Content: `{"previous_draft_json":{"status":"OK"}}`}, nil
		}
		fallbackRound++
		fields := requestedFields(t, req)
		if fallbackRound == 1 {
			if len(fields) != 2 {
				t.Errorf("first fallback round should see both fields, got %v", fields)
			}
			return llm.CompletionResponse{Content: `{"patches":{"summary":"入口为构建模块的主文件"}}`}, nil
		}
		if _, ok := fields["gaps[0]"]; !ok || len(fields) != 1 {
			t.Errorf("second round should only see the residual field, got %v", fields)
		}
		return llm.CompletionResponse{Content: `{"patches":{"gaps[0]":"未核实构建模块回退分支"}}`}, nil
	}
	w, logPath := wpj2Worker(t, client, draft)
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "a", TaskBrief: "x", Pool: "primary",
	})
	if err != nil {
		t.Fatalf("second bounded round should finish the repair: %v", err)
	}
	rows := fallbackRepairRows(t, logPath)
	if len(rows) != 2 || rows[0]["passed"] != false || rows[1]["passed"] != true {
		t.Fatalf("want a failing then a passing audited fallback round, got %+v", rows)
	}
}

// ⑤ the repair keeps leaking real secrets or smuggled source: every round is
// rejected by the full gate, the fallback stays bounded and the run fails
// closed with OUTBOUND_REDACTION_BLOCKED.
func TestWPJ2RepairStillLeakingFailsClosed(t *testing.T) {
	const source = "package svc\n\nfunc computeRetryBudget(attempts int, ceiling int) int {\n" +
		"\tif attempts > ceiling {\n\t\treturn ceiling*backoffFactor + jitterWindowSeconds\n\t}\n" +
		"\treturn attempts*backoffFactor + jitterWindowSeconds\n}\n"
	smuggle := "核心逻辑 if attempts > ceiling { return ceiling*backoffFactor + jitterWindowSeconds } return attempts*backoffFactor + jitterWindowSeconds"
	g := redaction.New(redaction.Config{
		SourceContents: map[string]string{"svc/retry.go": source},
		ForbiddenHosts: []string{"db.internal"},
	})
	draft := map[string]any{"status": "OK", "summary": smuggle, "gaps": []any{"写入 db.internal 的记录未核实"}}
	verdict := g.InspectJSON(draft)
	categories := map[string]bool{}
	for _, v := range verdict.Violations {
		categories[v.Category] = true
	}
	if verdict.Passed || !categories["raw_source"] {
		t.Fatalf("fixture should be blocked for source smuggling, got %+v", verdict.Violations)
	}

	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fallback_pool"}
	client := &syncStubLLM{}
	client.fn = func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		patches := map[string]any{}
		for path := range requestedFields(t, req) {
			if strings.HasPrefix(path, "gaps") {
				patches[path] = "写入 db.internal 节点 的记录未核实"
			} else {
				patches[path] = smuggle + " 补充"
			}
		}
		raw, _ := json.Marshal(map[string]any{"patches": patches})
		return llm.CompletionResponse{Content: string(raw)}, nil
	}
	w := NewWorker(cfg, nil, nil, client, nil)
	primary := g.EnforceWithRewrite(draft, 1, 1024, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if primary.Passed {
		t.Fatal("primary repair still leaking must not pass")
	}
	res := w.fallbackTargetedRepair(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", Pool: "primary"},
		g, primary.LastDraft, primary.LastVerdict, primary.Rewrites, primary.Attempts, 1024, nil)
	if res.ok || res.payload != nil {
		t.Fatalf("still-leaking fallback repair must fail closed: %+v", res.trail)
	}
	if !res.attempted || res.rounds < 1 || res.rounds > maxFallbackRepairRounds {
		t.Fatalf("fallback must be attempted and bounded, rounds=%d", res.rounds)
	}
	for _, entry := range res.trail {
		if entry["passed"] == true {
			t.Fatalf("no fallback round may pass: %+v", res.trail)
		}
	}
	last := res.trail[len(res.trail)-1]
	cats, _ := last["categories"].([]string)
	if !strings.Contains(strings.Join(cats, ","), "raw_source") {
		t.Fatalf("last fallback verdict must still block the smuggled source: %+v", last)
	}
	if len(client.calls("fallback_pool")) > maxFallbackRepairRounds*maxRewriteCallsPerRound {
		t.Fatalf("fallback model calls unbounded: %d", len(client.calls("fallback_pool")))
	}
}
