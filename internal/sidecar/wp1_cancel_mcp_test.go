package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type cancelPatchProvider struct {
	*memoryDocProvider
	mu        sync.Mutex
	calls     int
	blockAt   int
	started   chan struct{}
	startOnce sync.Once
	patched   []string
}

func (p *cancelPatchProvider) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	block := call == p.blockAt
	p.mu.Unlock()
	if block {
		p.startOnce.Do(func() { close(p.started) })
		<-ctx.Done()
		return dockernel.PatchResult{}, ctx.Err()
	}
	res, err := p.memoryDocProvider.Patch(ctx, req)
	if err == nil {
		p.mu.Lock()
		p.patched = append(p.patched, req.SectionID)
		p.mu.Unlock()
	}
	return res, err
}

func (p *cancelPatchProvider) firstPatched() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.patched) == 0 {
		return ""
	}
	return p.patched[0]
}

func wp1CancelConfig() *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.InnerLLM.DefaultPool = "primary"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"primary": {Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m"},
	}
	cfg.Sidecar.DefaultPool = "primary"
	cfg.Sidecar.DocPool = "primary"
	cfg.Sidecar.AllowedPools = []string{"primary"}
	cfg.Sidecar.MaxWorkerCalls = 8
	cfg.Sidecar.RedactionBreakerThreshold = -1
	_ = cfg.NormalizeAndValidate()
	return cfg
}

func wp1CancelDocFixture(t *testing.T, blockAt int) (*Worker, *cancelPatchProvider) {
	t.Helper()
	base := &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
			{SectionID: "blk_002", Heading: "附注", Level: 1, Content: "待补充"},
			{SectionID: "audit_anchor", Heading: "保护区", Level: 1, Protected: true, Content: "审计锚点，禁止更新。"},
		},
	}
	prov := &cancelPatchProvider{memoryDocProvider: base, blockAt: blockAt, started: make(chan struct{})}
	cfg := wp1CancelConfig()
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{"status": "OK", "summary": "已完成两节结论整理。"},
				DocUpdates: map[string]string{
					"blk_001": "## 决策\n\n结论：采用方案甲。",
					"blk_002": "## 附注\n\n结论：补充风险说明。",
				},
			}, nil
		},
	})
	w.MinDocCards = 0
	w.AuditLog = nil
	return w, prov
}

type mcpEnvelope struct {
	Result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
	} `json:"result"`
}

func runCancelThroughMCP(t *testing.T, w *Worker, prov *cancelPatchProvider, logPath string) mcpEnvelope {
	t.Helper()
	srv := mcp.NewServer(w.cfg, nil, nil, w)
	if logPath != "" {
		logger, err := auditlog.New(logPath)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetSecurityLogger(logger)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "l2_worker_run", "arguments": map[string]any{
			"mode": "doc", "asset_ref": "target_doc", "task_brief": "取消写入",
		}},
	})
	type reply struct{ raw []byte }
	replyCh := make(chan reply, 1)
	go func() {
		resp := srv.HandleMessage(ctx, tier.L1, raw)
		b, _ := json.Marshal(resp)
		replyCh <- reply{raw: b}
	}()
	select {
	case <-prov.started:
	case <-time.After(10 * time.Second):
		t.Fatal("blocking patch did not start")
	}
	cancel()
	select {
	case got := <-replyCh:
		var env mcpEnvelope
		if err := json.Unmarshal(got.raw, &env); err != nil {
			t.Fatalf("bad response %s: %v", got.raw, err)
		}
		return env
	case <-time.After(10 * time.Second):
		t.Fatal("MCP cancellation response did not arrive")
	}
	return mcpEnvelope{}
}

func TestWP1MCPDocCancelKeepsCommitFacts(t *testing.T) {
	opIDRX := regexp.MustCompile(`^[0-9a-fA-F]{32}(?:-[0-9]+)?$`)
	for _, tc := range []struct {
		name         string
		blockAt      int
		wantPartial  bool
		wantChanged  int
		wantRevision string
	}{
		{name: "before_first_ack", blockAt: 1, wantPartial: false, wantChanged: 0},
		{name: "after_first_ack", blockAt: 2, wantPartial: true, wantChanged: 1, wantRevision: "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, prov := wp1CancelDocFixture(t, tc.blockAt)
			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			env := runCancelThroughMCP(t, w, prov, logPath)
			sc := env.Result.StructuredContent
			if !env.Result.IsError || len(env.Result.Content) != 1 || env.Result.Content[0].Text != "REQUEST_CANCELLED" {
				t.Fatalf("cancel result shape wrong: %+v", env.Result)
			}
			if sc["code"] != "REQUEST_CANCELLED" || sc["error_code"] != "REQUEST_CANCELLED" {
				t.Fatalf("double cancel code missing: %+v", sc)
			}
			if sc["phase"] != "doc_commit" || sc["action"] != "doc_patch" || sc["reason"] != "cancelled" {
				t.Fatalf("inner doc phase lost: %+v", sc)
			}
			if sc["write_started"] != true || sc["uncertain"] != true {
				t.Fatalf("write facts lost: %+v", sc)
			}
			if sc["started"] != true || sc["budget_reserved"] != true {
				t.Fatalf("budget facts lost: %+v", sc)
			}
			if budget, _ := sc["worker_budget"].(map[string]any); budget == nil || budget["scope"] != "daemon_process" {
				t.Fatalf("live budget missing: %+v", sc)
			}
			op, _ := sc["operation_id"].(string)
			if !opIDRX.MatchString(op) {
				t.Fatalf("operation_id=%q want real operation format", op)
			}
			if tc.wantPartial {
				if sc["partial"] != true {
					t.Fatalf("partial=true missing: %+v", sc)
				}
				changed, _ := sc["changed_sections"].([]any)
				if len(changed) != tc.wantChanged || changed[0] != prov.firstPatched() {
					t.Fatalf("changed_sections=%v want [%s]", changed, prov.firstPatched())
				}
				if sc["revision"] != tc.wantRevision || sc["current_revision"] != tc.wantRevision {
					t.Fatalf("revision facts lost: %+v", sc)
				}
			} else if _, present := sc["partial"]; present {
				t.Fatalf("partial must be omitted when no ack landed: %+v", sc)
			}

			f, err := os.Open(logPath)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var sawRun bool
			scan := bufio.NewScanner(f)
			for scan.Scan() {
				var ev map[string]any
				if json.Unmarshal(scan.Bytes(), &ev) != nil {
					continue
				}
				if ev["event"] == auditlog.EventWorkerRun {
					sawRun = true
					if ev["result"] != auditlog.ResultCancelled || ev["error_code"] != "REQUEST_CANCELLED" {
						t.Fatalf("worker_run audit wrong: %+v", ev)
					}
				}
			}
			if !sawRun {
				t.Fatal("missing worker_run audit event")
			}
		})
	}
}

func TestWP1DocCancelDoesNotLeakInternalCause(t *testing.T) {
	w, prov := wp1CancelDocFixture(t, 1)
	env := runCancelThroughMCP(t, w, prov, "")
	raw, _ := json.Marshal(env)
	for _, marker := range []string{"context canceled", "signal: killed", "/home/", "StderrTail"} {
		if strings.Contains(string(raw), marker) {
			t.Fatalf("internal cause marker %q leaked: %s", marker, raw)
		}
	}
}
