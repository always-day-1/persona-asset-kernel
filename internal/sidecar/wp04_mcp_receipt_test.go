package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// TestWP04MCPToolCodePublishFalseDeliveryReceipt drives the real MCP
// l2_worker_run tool through the final deterministic redaction backstop and
// asserts the discarded delivery contract survives the whole protocol path.
func TestWP04MCPToolCodePublishFalseDeliveryReceipt(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	publishFalse := false
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir}
	cfg.Sidecar.CodePublish = &publishFalse
	cfg.Sidecar.RepoAllowedPaths = map[string][]string{"repo_main": {"scripts/"}}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384},
	}
	repoK := repokernel.New(cfg, nil)
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			return llm.CompletionResponse{}, errors.New("unexpected rewrite")
		}
		cmd, err := req.Agent.Launch(context.Background(), nil, []string{"/bin/true"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		copyPath := ""
		for i := 0; i+2 < len(cmd.Args); i++ {
			if cmd.Args[i] == "--bind" && cmd.Args[i+2] == "/work" {
				copyPath = cmd.Args[i+1]
			}
		}
		_ = os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644)
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"updated app constant","findings":[]}`,
			Agent:   &llm.AgentRun{Turns: 3, ModelRequests: 3},
		}, nil
	}}
	worker := NewWorker(cfg, nil, repoK, client, nil)
	srv := mcp.NewServer(cfg, nil, repoK, worker)

	var in bytes.Buffer
	line, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "l2_worker_run", "arguments": map[string]any{
			"mode": "code", "asset_ref": "repo_main", "task_brief": "bump",
		}},
	})
	in.Write(append(line, '\n'))
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), tier.L1, &in, &out); err != nil {
		t.Fatalf("serve: %v", err)
	}

	scanner := bufio.NewScanner(&out)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	var payload map[string]any
	for scanner.Scan() {
		var resp struct {
			Result struct {
				IsError           bool           `json:"isError"`
				StructuredContent map[string]any `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			continue
		}
		if resp.Result.IsError {
			t.Fatalf("tool returned isError: %s", scanner.Text())
		}
		payload = resp.Result.StructuredContent
	}
	if payload == nil {
		t.Fatalf("no structured payload: %s", out.String())
	}
	if payload["delivery"] != "discarded" {
		t.Fatalf("top-level delivery=%v", payload["delivery"])
	}
	ver := payload["verification"].(map[string]any)
	if ver["delivery"] != "discarded" || ver["closure_ready"] != false {
		t.Fatalf("verification receipt wrong: %+v", ver)
	}
	raw, _ := json.Marshal(payload)
	if !strings.Contains(string(raw), "已丢弃") {
		t.Fatalf("discard gap missing from final payload: %s", string(raw))
	}
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "app.mjs"))
	if strings.Contains(string(got), "a = 2") {
		t.Fatalf("publish=false must not mutate target through MCP path: %q", got)
	}
}
