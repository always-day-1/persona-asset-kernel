package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type stubSidecarWorker struct {
	mu    sync.Mutex
	calls []SidecarWorkerRequest
	fn    func(req SidecarWorkerRequest) (SidecarWorkerResult, error)
}

func (w *stubSidecarWorker) Run(_ context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
	w.mu.Lock()
	w.calls = append(w.calls, req)
	w.mu.Unlock()
	if w.fn != nil {
		return w.fn(req)
	}
	// The production worker pre-normalizes CJK-glued slash prose, so the
	// stub returns the legacy-wire-clean form it would deliver.
	return SidecarWorkerResult{
		Payload: map[string]any{
			"status":  "OK",
			"summary": "核实完成，策略、capture、fail 正常放行。",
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
		MaxWorkerCalls:   5,
		DefaultPool:      "primary_agent",
		DocPool:          "doc_fast",
		AllowedPools:     []string{"primary_agent", "doc_fast"},
		RepoAllowedPaths: map[string][]string{"repo_main": {"scripts/", "package.json"}},
		// The breaker is off by default; tests exercise it explicitly.
		RedactionBreakerThreshold: 5,
	}
	_ = cfg.NormalizeAndValidate()
	return cfg
}

func TestServerExposesOnlyTwoSidecarTools(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{}
	srv := NewServer(cfg, nil, nil, worker)
	specs := srv.ToolSpecs(tier.L1)
	var names []string
	for _, sp := range specs {
		names = append(names, sp["name"].(string))
	}
	slices.Sort(names)
	if !slices.Equal(names, SidecarL1Tools) {
		t.Fatalf("L1 tools want %v, got %v", SidecarL1Tools, names)
	}
	for _, retired := range []string{
		"doc_outline", "doc_meta", "repo_tree", "repo_verify_gate", "repo_outline",
		"repo_exec_packet", "doc_exec_packet", "repo_bundle_close", "repo_review_packet", "assertion_register",
	} {
		if _, ok := srv.lookupTool(retired); ok {
			t.Fatalf("retired legacy tool %q must not exist", retired)
		}
	}
}

func TestSidecarBudgetRoutingPermissionsAndCJKSlashPass(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{}
	srv := NewServer(cfg, (*dockernel.Kernel)(nil), nil, worker)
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
	if strings.Contains(string(rawList), "/srv/ws") {
		t.Fatalf("list_assets leaked host path: %s", string(rawList))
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
	assertToolErrorCode(t, unkResp, "ASSET_REF_UNKNOWN")

	// 4. Unauthorized pool override refused.
	poolResp := call("l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect", "pool": "blocked_pool",
	})
	assertToolErrorCode(t, poolResp, "INNER_LLM_POOL_DENIED")

	// 5. Default routing + explicit authorized pool switch + 5-call hard budget guardrail.
	for i := 0; i < 5; i++ {
		args := map[string]any{
			"mode": "research", "asset_ref": "repo_main", "task_brief": "investigate routing",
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

// TestSidecarFinalGateStrictByDefaultForCJKSlash pins the production default:
// with strict_legacy_slash unset, a raw CJK-glued slash term that the legacy
// wire auditor rejects never reaches L1 (the mcp_final gate fails closed),
// while the context-free L1 backstop still does not treat it as a host path.
// Only an explicitly non-strict gate lets it through.
func TestSidecarFinalGateStrictByDefaultForCJKSlash(t *testing.T) {
	raw := "核实完成，策略/capture/fail 正常放行。"
	if !redaction.HasLeadingSlashPath(raw) {
		t.Fatal("precondition: the legacy wire rule must hit the raw value")
	}
	cfg := newSidecarTestConfig()
	if cfg.Sidecar.StrictLegacySlash {
		t.Fatal("precondition: the test config must leave strict_legacy_slash unset")
	}
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": raw}}, nil
	}}
	run := func(srv *Server) *rpcResponse {
		msg, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "l2_worker_run",
				"arguments": map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect"},
			},
		})
		return srv.HandleMessage(withSession(context.Background()), tier.L1, msg)
	}
	srv := NewServer(cfg, nil, nil, worker)
	if srv.leaksToL1([]byte(`{"summary":"` + raw + `"}`)) {
		t.Fatal("the L1 backstop must not classify CJK-glued prose as a host path")
	}
	assertToolErrorCode(t, run(srv), redaction.CodeBlocked)

	loose := NewServer(cfg, nil, nil, worker)
	loose.SetSidecarGate(redaction.New(redaction.Config{}))
	resp := run(loose)
	if resp == nil || resp.Error != nil || resp.Result.(map[string]any)["isError"] == true {
		t.Fatalf("an explicitly non-strict gate is the documented looser baseline, got %+v", resp)
	}
}

func TestSidecarOutboundGateBackstopBlocksLeakedWorkerPayload(t *testing.T) {
	cfg := newSidecarTestConfig()
	leakingWorker := &stubSidecarWorker{
		fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			return SidecarWorkerResult{
				Payload: map[string]any{
					"status":  "OK",
					"summary": "leaked host path /data00/home/dev/repo/main.go",
				},
			}, nil
		},
	}
	srv := NewServer(cfg, nil, nil, leakingWorker)
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "l2_worker_run",
			"arguments": map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect"},
		},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
	assertToolErrorCode(t, resp, redaction.CodeBlocked)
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
	content, ok := res["content"].([]map[string]any)
	if !ok || len(content) == 0 {
		t.Fatalf("unexpected content %T (%+v)", res["content"], res["content"])
	}
	got := content[0]["text"].(string)
	if got != want {
		t.Fatalf("want error code %s, got %s (full: %+v)", want, got, res)
	}
}

func TestSidecarModeAllowedPoolsDenyCodeOverrideOutsideModeList(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.ModeAllowedPools = map[string][]string{
		"code":     {"primary_agent"},
		"research": {"primary_agent", "doc_fast"},
		"doc":      {"doc_fast", "primary_agent"},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	worker := &stubSidecarWorker{}
	srv := NewServer(cfg, (*dockernel.Kernel)(nil), nil, worker)
	ctx := withSession(context.Background())
	call := func(args map[string]any) *rpcResponse {
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "l2_worker_run", "arguments": args},
		})
		return srv.HandleMessage(ctx, tier.L1, raw)
	}

	// doc_fast is in the global allowed_pools, but code's per-mode list wins.
	denied := call(map[string]any{"mode": "code", "asset_ref": "repo_main", "task_brief": "edit", "pool": "doc_fast"})
	assertToolErrorCode(t, denied, "INNER_LLM_POOL_DENIED")
	if len(worker.calls) != 0 {
		t.Fatalf("denied override must not reach the worker: %+v", worker.calls)
	}

	for _, args := range []map[string]any{
		{"mode": "code", "asset_ref": "repo_main", "task_brief": "edit"},
		{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect", "pool": "doc_fast"},
		{"mode": "doc", "asset_ref": "target_doc", "task_brief": "write"},
	} {
		resp := call(args)
		if resp == nil || resp.Error != nil || resp.Result.(map[string]any)["isError"] == true {
			t.Fatalf("args %v: unexpected error %+v", args, resp)
		}
	}
	got := []string{worker.calls[0].Pool, worker.calls[1].Pool, worker.calls[2].Pool}
	if !slices.Equal(got, []string{"primary_agent", "doc_fast", "doc_fast"}) {
		t.Fatalf("unexpected routed pools %v", got)
	}
}

func TestInitializeInstructionsCoverageFirstAndGapTargetedScheduling(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": ProtocolVersion},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
	if resp == nil || resp.Error != nil {
		t.Fatalf("initialize error: %+v", resp)
	}
	res := resp.Result.(map[string]any)
	instructions, _ := res["instructions"].(string)
	promptBytes, err := os.ReadFile(filepath.Join("..", "..", "prompts", "instructions.md"))
	if err != nil {
		t.Fatalf("read prompts/instructions.md: %v", err)
	}
	fullPrompt := string(promptBytes)

	for _, want := range []string{
		"one focused first-wave call per required asset",
		"With 3 calls and 2 required assets",
		"question-critical",
	} {
		if !strings.Contains(instructions, want) {
			t.Errorf("initialize instructions missing %q", want)
		}
		if !strings.Contains(fullPrompt, want) {
			t.Errorf("prompts/instructions.md missing %q", want)
		}
	}
}

func TestModeMaxWorkerCallsTracksEachModeIndependently(t *testing.T) {
	s := &Server{cfg: &config.Config{Sidecar: config.SidecarConfig{
		MaxWorkerCalls: 5,
		ModeMaxWorkerCalls: map[string]int{
			"research": 5,
			"code":     3,
			"doc":      2,
		},
	}}}
	for mode, want := range map[string]int{"research": 5, "code": 3, "doc": 2, "unknown": 5} {
		if got := s.sidecarMaxWorkerCallsForMode(mode); got != want {
			t.Fatalf("mode %s max=%d want %d", mode, got, want)
		}
	}
	budget := s.currentBudget(context.Background())
	if budget.Max != 5 || budget.ModeMaxWorkerCalls["code"] != 3 || budget.ModeMaxWorkerCalls["doc"] != 2 {
		t.Fatalf("unexpected mode budget: %+v", budget)
	}

	ctx := withSession(context.Background())
	for i := 0; i < 3; i++ {
		if _, ok := reserveWorkerCallForMode(ctx, 8, "research", 5); !ok {
			t.Fatalf("research reservation %d failed", i+1)
		}
	}
	if _, ok := reserveWorkerCallForMode(ctx, 8, "code", 3); !ok {
		t.Fatal("code must not inherit research reservations")
	}
	if _, ok := reserveWorkerCallForMode(ctx, 8, "code", 3); !ok {
		t.Fatal("second code reservation failed")
	}
	if _, ok := reserveWorkerCallForMode(ctx, 8, "code", 3); !ok {
		t.Fatal("third code reservation failed")
	}
	if _, ok := reserveWorkerCallForMode(ctx, 8, "code", 3); ok {
		t.Fatal("fourth code reservation must hit the code-only cap")
	}
	if got := currentWorkerCalls(ctx); got != 6 {
		t.Fatalf("total used=%d want 6", got)
	}
	got := currentWorkerCallsByMode(ctx)
	if got["research"] != 3 || got["code"] != 3 {
		t.Fatalf("mode counts=%v want research=3 code=3", got)
	}
}
