package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const (
	primaryPool  = "doc_primary"
	fallbackPool = "doc_fallback"
)

func newFallbackFixture(t *testing.T, fallback string, blockedPools ...string) (*Worker, *[]string, *bytes.Buffer) {
	t.Helper()
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	if fallback != "" {
		cfg.Sidecar.ModeFallbackPools = map[string]string{"doc": fallback}
	}
	prov := &memoryDocProvider{
		docID:    "sandbox-doc-1",
		title:    "受控副本",
		revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
		},
	}
	var pools []string
	worker := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(_ context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			pools = append(pools, req.Pool)
			summary := "已完成非保护章节撰写。"
			for _, blocked := range blockedPools {
				if req.Pool == blocked {
					summary = "leak /home/u/private/notes.md"
				}
			}
			return SessionOutput{
				Payload:    map[string]any{"status": "OK", "summary": summary},
				DocUpdates: map[string]string{"blk_001": "# 结论\n\n结论：建议推进下一步。"},
			}, nil
		},
	})
	audit := &bytes.Buffer{}
	worker.AuditLog = audit
	return worker, &pools, audit
}

func docRequest(pool string) mcp.SidecarWorkerRequest {
	return mcp.SidecarWorkerRequest{
		Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1",
		TaskBrief: "重写文档", Pool: pool,
	}
}

func TestWorkerDocDraftRepairOnRedactionBlocked(t *testing.T) {
	worker, pools, audit := newFallbackFixture(t, fallbackPool, primaryPool)
	// Primary-pool in-loop rewrites keep leaking and exhaust the bounded
	// retry budget; the single fallback-pool draft repair returns a clean
	// field patch. The agent/executor must run exactly once.
	worker.llm = &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool == fallbackPool {
			return llm.CompletionResponse{Content: `{"patches":{"summary":"已完成非保护章节撰写。"}}`}, nil
		}
		return llm.CompletionResponse{Content: `{"patches":{"summary":"leak /home/u/private/notes.md"}}`}, nil
	}}
	res, err := worker.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("expected fallback draft repair to succeed, got %v", err)
	}
	if len(*pools) != 1 || (*pools)[0] != primaryPool {
		t.Fatalf("gate block must not re-run the agent; executor saw pools %v", *pools)
	}
	routing := res.Payload["pool_routing"].(map[string]any)
	if routing["pool"] != fallbackPool || routing["fallback_from_pool"] != primaryPool || routing["fallback_reason"] != redaction.CodeBlocked {
		t.Fatalf("unexpected pool_routing: %+v", routing)
	}
	ver := res.Payload["verification"].(map[string]any)
	if ver["pool"] != fallbackPool || ver["fallback_from_pool"] != primaryPool {
		t.Fatalf("verification must record fallback repair: %+v", ver)
	}
	if gate := res.Payload["redaction_gate"].(map[string]any); gate["passed"] != true {
		t.Fatalf("repair result must pass the same gate: %+v", gate)
	}
	if strings.Contains(mustJSON(t, res.Payload), "/home/") {
		t.Fatalf("repair result leaked blocked content: %+v", res.Payload)
	}
	line := audit.String()
	for _, want := range []string{`"event":"sidecar_pool_fallback"`, `"from_pool":"doc_primary"`, `"to_pool":"doc_fallback"`, `"outcome":"ok"`} {
		if !strings.Contains(line, want) {
			t.Fatalf("audit line missing %s: %s", want, line)
		}
	}
	if strings.Count(line, "\n") != 1 {
		t.Fatalf("expected exactly one audit line, got %q", line)
	}
}

func TestWorkerDocFallbackFailsClosedAfterFailedDraftRepair(t *testing.T) {
	worker, pools, audit := newFallbackFixture(t, fallbackPool, primaryPool, fallbackPool)
	// Every repair attempt keeps the leak; the fallback must not relax the gate.
	worker.llm = &stubLLM{fn: func(_ llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"summary":"still leaking /home/u/private/notes.md"}}`}, nil
	}}
	_, err := worker.Run(context.Background(), docRequest(primaryPool))
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s after failed repair, got %v", redaction.CodeBlocked, err)
	}
	if len(*pools) != 1 {
		t.Fatalf("agent must run exactly once even when repair fails, pools=%v", *pools)
	}
	if !strings.Contains(audit.String(), `"outcome":"error"`) || !strings.Contains(audit.String(), `"error_code":"OUTBOUND_REDACTION_BLOCKED"`) {
		t.Fatalf("audit must record failed repair: %s", audit.String())
	}
}

func TestWorkerGateBlockWithoutLLMFailsClosedWithoutAgentRerun(t *testing.T) {
	// Nil rewriter/LLM: after the in-loop gate, no repair is possible and the
	// whole-order fallback replay must NOT happen.
	worker, pools, audit := newFallbackFixture(t, fallbackPool, primaryPool)
	_, err := worker.Run(context.Background(), docRequest(primaryPool))
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s, got %v", redaction.CodeBlocked, err)
	}
	if len(*pools) != 1 {
		t.Fatalf("gate block must not cold-start a second agent, pools=%v", *pools)
	}
	if audit.Len() != 0 {
		t.Fatalf("no repair attempted must not emit fallback audit, got %q", audit.String())
	}
}

func TestWorkerFallbackSkippedWhenUnconfiguredSamePoolOrOtherError(t *testing.T) {
	// No mode_fallback_pools: fail closed after one run (pre-0.3.4 behaviour).
	worker, pools, audit := newFallbackFixture(t, "", primaryPool)
	if _, err := worker.Run(context.Background(), docRequest(primaryPool)); err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s, got %v", redaction.CodeBlocked, err)
	}
	if len(*pools) != 1 || audit.Len() != 0 {
		t.Fatalf("no fallback configured: pools=%v audit=%q", *pools, audit.String())
	}

	// The run already used the fallback pool: no second attempt on it.
	worker, pools, audit = newFallbackFixture(t, fallbackPool, fallbackPool)
	if _, err := worker.Run(context.Background(), docRequest(fallbackPool)); err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s, got %v", redaction.CodeBlocked, err)
	}
	if len(*pools) != 1 || audit.Len() != 0 {
		t.Fatalf("same pool must not retry: pools=%v audit=%q", *pools, audit.String())
	}

	// Errors other than OUTBOUND_REDACTION_BLOCKED never trigger the fallback.
	worker, pools, audit = newFallbackFixture(t, fallbackPool)
	worker.executor = funcExecutor{fn: func(_ context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		*pools = append(*pools, req.Pool)
		return SessionOutput{}, errors.New("POLICY_DENIED: tool outside sandbox")
	}}
	if _, err := worker.Run(context.Background(), docRequest(primaryPool)); err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED, got %v", err)
	}
	if len(*pools) != 1 || audit.Len() != 0 {
		t.Fatalf("non-redaction error must not fall back: pools=%v audit=%q", *pools, audit.String())
	}

	// A clean first run reports the executing pool without fallback markers.
	worker, _, _ = newFallbackFixture(t, fallbackPool)
	res, err := worker.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("clean run failed: %v", err)
	}
	routing := res.Payload["pool_routing"].(map[string]any)
	if routing["pool"] != primaryPool || routing["fallback_from_pool"] != nil {
		t.Fatalf("unexpected pool_routing on clean run: %+v", routing)
	}
}

func TestWorkerFallbackUsesSingleL1WorkerCallBudget(t *testing.T) {
	worker, pools, _ := newFallbackFixture(t, fallbackPool, primaryPool)
	// Primary-pool rewrites keep failing; the single fallback-pool draft
	// repair cleans the field. The agent itself runs once per L1 call.
	worker.llm = &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool == fallbackPool {
			return llm.CompletionResponse{Content: `{"patches":{"summary":"已完成非保护章节撰写。"}}`}, nil
		}
		return llm.CompletionResponse{Content: `{"patches":{"summary":"leak /home/u/private/notes.md"}}`}, nil
	}}
	cfg := worker.cfg
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		primaryPool:  {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-a"},
		fallbackPool: {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-b"},
	}
	cfg.Sidecar.ModePools = map[string]string{"doc": primaryPool}
	cfg.Sidecar.ModeAllowedPools = map[string][]string{"doc": {primaryPool, fallbackPool}}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	srv := mcp.NewServer(cfg, worker.docs, nil, worker)

	var in bytes.Buffer
	for id := 1; id <= 2; id++ {
		line, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": "tools/call",
			"params": map[string]any{"name": "l2_worker_run", "arguments": map[string]any{
				"mode": "doc", "asset_ref": "target_doc", "task_brief": "重写文档",
			}},
		})
		in.Write(append(line, '\n'))
	}
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, &in, &out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	var used []float64
	scanner := bufio.NewScanner(&out)
	for scanner.Scan() {
		var resp struct {
			Result struct {
				IsError           bool           `json:"isError"`
				StructuredContent map[string]any `json:"structuredContent"`
				Content           []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		payload := resp.Result.StructuredContent
		if payload == nil && len(resp.Result.Content) > 0 {
			_ = json.Unmarshal([]byte(resp.Result.Content[0].Text), &payload)
		}
		if resp.Result.IsError || payload == nil {
			t.Fatalf("unexpected tool response: %s", scanner.Text())
		}
		routing := payload["pool_routing"].(map[string]any)
		if routing["pool"] != fallbackPool || routing["fallback_from_pool"] != primaryPool {
			t.Fatalf("unexpected pool_routing: %+v", routing)
		}
		used = append(used, payload["worker_budget"].(map[string]any)["used"].(float64))
	}
	if len(used) != 2 || used[0] != 1 || used[1] != 2 {
		t.Fatalf("each draft-repair-recovered call must consume exactly one worker call, got used=%v", used)
	}
	if len(*pools) != 2 {
		t.Fatalf("expected one agent execution per L1 call (draft repair is not an agent run), got pools=%v", *pools)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
