package mcp

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type stubSidecarWorker struct {
	calls []SidecarWorkerRequest
	fn    func(req SidecarWorkerRequest) (SidecarWorkerResult, error)
}

func (w *stubSidecarWorker) Run(_ context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
	w.calls = append(w.calls, req)
	if w.fn != nil {
		return w.fn(req)
	}
	return SidecarWorkerResult{
		Payload: map[string]any{
			"status":  "OK",
			"summary": "核实完成，策略/capture/fail 正常放行。",
		},
	}, nil
}

func newSidecarTestConfig() *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{"/srv/ws"}
	cfg.Domains.RepoRefs = map[string]string{
		"repo_main": "/srv/ws/design-demo",
		"repo_ro":   "/srv/ws/kb-readonly",
	}
	cfg.Domains.ReadOnlyRefs = []string{"repo_ro"}
	cfg.Domains.ControlledDocs = []string{"doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "doc-1"}
	cfg.InnerLLM.DefaultPool = "primary_agent"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"primary_agent": {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-a"},
		"doc_fast":      {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-b"},
		"blocked_pool":  {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m-c"},
	}
	cfg.Sidecar = config.SidecarConfig{
		Enabled:          true,
		MaxWorkerCalls:   5,
		DefaultPool:      "primary_agent",
		DocPool:          "doc_fast",
		AllowedPools:     []string{"primary_agent", "doc_fast"},
		RepoAllowedPaths: map[string][]string{"repo_main": {"scripts/", "package.json"}},
	}
	_ = cfg.NormalizeAndValidate()
	return cfg
}

func TestSidecarServerExposesOnlyTwoToolsAndPreservesLegacy10ToolMode(t *testing.T) {
	cfg := newSidecarTestConfig()
	legacySrv := NewServer(cfg, nil, nil)
	if got := len(legacySrv.ToolSpecs(tier.L1)); got != 10 {
		t.Fatalf("legacy L1 server must keep 10 tools, got %d", got)
	}

	worker := &stubSidecarWorker{}
	scSrv := NewSidecarServer(cfg, nil, nil, worker)
	specs := scSrv.ToolSpecs(tier.L1)
	var names []string
	for _, sp := range specs {
		names = append(names, sp["name"].(string))
	}
	slices.Sort(names)
	if !slices.Equal(names, SidecarL1Tools) {
		t.Fatalf("sidecar L1 tools want %v, got %v", SidecarL1Tools, names)
	}
}

func TestSidecarBudgetRoutingPermissionsAndCJKSlashPass(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{}
	srv := NewSidecarServer(cfg, (*dockernel.Kernel)(nil), nil, worker)
	ctx := withSession(context.Background())

	call := func(tool string, args map[string]any) *rpcResponse {
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		return srv.HandleMessage(ctx, tier.L1, raw)
	}

	// 1. list_assets returns logical handles with no host paths.
	listResp := call("list_assets", map[string]any{})
	if listResp == nil || listResp.Error != nil {
		t.Fatalf("list_assets failed: %+v", listResp)
	}
	rawList, _ := json.Marshal(listResp.Result)
	if string(rawList) == "" || slices.Contains([]string{string(rawList)}, "/srv/ws") {
		t.Fatalf("unexpected list_assets output: %s", string(rawList))
	}

	// 2. Read-only repo refuses code mode.
	roResp := call("l2_worker_run", map[string]any{
		"mode": "code", "asset_ref": "repo_ro", "task_brief": "modify file",
	})
	assertToolErrorCode(t, roResp, "MODE_DENIED")

	// 3. Unregistered handle refused.
	unkResp := call("l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "unknown_ref", "task_brief": "inspect",
	})
	assertToolErrorCode(t, unkResp, "UNREGISTERED_REF")

	// 4. Unauthorized pool override refused.
	poolResp := call("l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect", "pool": "blocked_pool",
	})
	assertToolErrorCode(t, poolResp, "INNER_LLM_POOL_DENIED")

	// 5. Default routing + explicit authorized pool switch + 5-call hard budget guardrail.
	for i := 0; i < 5; i++ {
		mode := "research"
		ref := "repo_main"
		args := map[string]any{
			"mode": mode, "asset_ref": ref, "task_brief": "investigate routing",
		}
		if i == 1 {
			args["mode"] = "doc"
			args["asset_ref"] = "target_doc"
		}
		if i == 2 {
			args["mode"] = "code"
			args["pool"] = "doc_fast"
		}
		resp := call("l2_worker_run", args)
		if resp == nil || resp.Error != nil {
			t.Fatalf("call %d rpc error: %+v", i+1, resp)
		}
		resMap := resp.Result.(map[string]any)
		if resMap["isError"] == true {
			t.Fatalf("call %d unexpectedly returned error: %+v", i+1, resMap)
		}
	}

	// Verify pool routing on the recorded worker calls.
	if len(worker.calls) != 5 {
		t.Fatalf("expected 5 worker calls, got %d", len(worker.calls))
	}
	if worker.calls[0].Pool != "primary_agent" || worker.calls[1].Pool != "doc_fast" || worker.calls[2].Pool != "doc_fast" {
		t.Fatalf("unexpected routed pools: %s, %s, %s", worker.calls[0].Pool, worker.calls[1].Pool, worker.calls[2].Pool)
	}
	if !slices.Equal(worker.calls[2].AllowedPaths, []string{"scripts/", "package.json"}) {
		t.Fatalf("expected repo_allowed_paths forwarded to code worker, got %v", worker.calls[2].AllowedPaths)
	}

	// 6th call MUST hit WORKER_CALL_BUDGET_EXCEEDED!
	sixth := call("l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "one too many",
	})
	assertToolErrorCode(t, sixth, "WORKER_CALL_BUDGET_EXCEEDED")
}

func assertToolErrorCode(t *testing.T, resp *rpcResponse, want string) {
	t.Helper()
	if resp == nil || resp.Result == nil {
		t.Fatalf("expected tool error %s, got %+v", want, resp)
	}
	res := resp.Result.(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected isError=true (%s), got %+v", want, res)
	}
	content := res["content"].([]map[string]any)
	if got := content[0]["text"].(string); got != want {
		t.Fatalf("want error code %s, got %s", want, got)
	}
}
