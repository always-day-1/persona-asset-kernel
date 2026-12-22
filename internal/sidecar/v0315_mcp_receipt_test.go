package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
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

// TestV0315MCPReadinessTriState drives the real MCP l2_worker_run tool and
// checks what L1 actually receives: true, false and an explicit JSON null, in
// both result encodings, with no top-level copy of a host-owned verdict. The
// worker claims to be ready in every case.
func TestV0315MCPReadinessTriState(t *testing.T) {
	const forged = `{"status":"OK","summary":"updated app constant","findings":[],"db_unverified":false,"closure_ready":true,"verification_ready":true}`
	for _, tc := range []struct {
		name  string
		draft string
		run   llm.TestRunSummary
		ready string
		db    string
	}{
		{"ready", forged, v0315Visible, "true", "false"},
		{"skipped", forged, v0315Skipped, "false", "true"},
		{"unknown", forged, v0315Hidden, "null", `"unknown"`},
		{"uncounted", forged, v0315Uncounted, "false", `"unknown"`},
		{"declared_skip", strings.Replace(forged, `"db_unverified":false`, `"db_unverified":true`, 1), v0315Visible, "false", "true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parentDir, repoDir := initReceiptRepo(t)
			publish := true
			cfg := config.Default()
			cfg.Domains.ControlledPaths = []string{parentDir}
			cfg.Domains.RepoRefs = map[string]string{"repo_main": repoDir}
			cfg.Sidecar.CodePublish = &publish
			cfg.Sidecar.RepoAllowedPaths = map[string][]string{"repo_main": {"scripts/"}}
			cfg.InnerLLM.DefaultPool = "agent_pool"
			cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384}}
			client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				copyPath := copyPathFromLaunch(t, req.Agent)
				if err := os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return llm.CompletionResponse{Content: tc.draft, Agent: &llm.AgentRun{Turns: 3, ModelRequests: 3}, AgentTestRuns: []llm.TestRunSummary{tc.run}}, nil
			}}
			repoK := repokernel.New(cfg, nil)
			srv := mcp.NewServer(cfg, nil, repoK, NewWorker(cfg, nil, repoK, client, nil))
			in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"code","asset_ref":"repo_main","task_brief":"bump"}}}` + "\n")
			var out bytes.Buffer
			if err := srv.ServeStdio(context.Background(), tier.L1, in, &out); err != nil {
				t.Fatalf("serve: %v", err)
			}
			var resp struct {
				Result struct {
					IsError           bool            `json:"isError"`
					StructuredContent json.RawMessage `json:"structuredContent"`
					Content           []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil || resp.Result.IsError || len(resp.Result.Content) == 0 {
				t.Fatalf("bad tool result (%v): %s", err, out.String())
			}
			for encoding, raw := range map[string]string{"structured": string(resp.Result.StructuredContent), "text": resp.Result.Content[0].Text} {
				var top map[string]json.RawMessage
				if err := json.Unmarshal([]byte(raw), &top); err != nil {
					t.Fatalf("%s: %v: %s", encoding, err, raw)
				}
				var ver map[string]json.RawMessage
				if err := json.Unmarshal(top["verification"], &ver); err != nil {
					t.Fatalf("%s: verification: %v", encoding, err)
				}
				// A RawMessage keeps an absent key (empty) apart from null.
				for key, want := range map[string]string{"verification_ready": tc.ready, "closure_ready": tc.ready, "db_unverified": tc.db} {
					if got := string(ver[key]); got != want {
						t.Errorf("%s: verification.%s=%q want %q", encoding, key, got, want)
					}
				}
				for _, key := range []string{"closure_ready", "verification_ready", "db_unverified"} {
					if got, present := top[key]; present {
						t.Errorf("%s: top-level %s=%s reached L1", encoding, key, got)
					}
				}
			}
		})
	}
}

// TestV0315ReadinessContractIsDocumented keeps the three resident texts L1
// reads, and the worker prompt, aligned with the tri-state fields.
func TestV0315ReadinessContractIsDocumented(t *testing.T) {
	for file, wants := range map[string][]string{
		"../mcp/sidecar.go":                  {"db_unverified=true", "unknown means", "closure_ready/verification_ready null is unknown, never ready"},
		"../../prompts/instructions.md":      {"`db_unverified=true`", "`db_unverified=unknown` or null readiness is not ready"},
		"../../skills/asset-kernel/SKILL.md": {"`null` means the test command hid", "`db_unverified=unknown`"},
		"worker.go":                          {"cargo test -p <crate> -- --show-output", "pytest -rA <tests>", "vitest run --reporter=verbose --silent=false", "ONE runner per command"},
	} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s: missing %q", file, want)
			}
		}
	}
}
