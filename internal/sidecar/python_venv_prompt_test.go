package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func TestCodeAgentPromptIncludesPythonVenvHintOnlyWhenConfigured(t *testing.T) {
	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		realBase = base
	}
	repo := filepath.Join(realBase, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build a valid self-contained offline virtualenv outside controlled paths.
	venvDir := filepath.Join(realBase, "offline-venv")
	if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvDir, "bin", "python3"), []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte("home = /usr/bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	makeExecutor := func(pythonVenv string) (*defaultSessionExecutor, *agentCapableStubLLM) {
		cfg := config.Default()
		cfg.Domains.ControlledPaths = []string{repo}
		cfg.Gates.PythonVenv = pythonVenv
		cfg.InnerLLM.DefaultPool = "p1"
		cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
			"p1": {
				Mode: "worktree_agent", Kind: "anthropic_messages",
				Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
				CLIBinary: "/usr/bin/true", AgentMaxTurns: 36, AgentTimeoutSeconds: 600,
			},
		}
		stub := &agentCapableStubLLM{
			fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{
					Content: `{"status":"OK","summary":"done","findings":[],"changes":{"modified_files":[],"symbols_changed":[],"behavior_summary":"none"},"test_results":"none","recommendations":[],"gaps":[]}`,
					Agent:   &llm.AgentRun{Turns: 2, ModelRequests: 2, Subtype: "success"},
				}, nil
			},
		}
		return &defaultSessionExecutor{
			cfg:  cfg,
			repo: repokernel.New(cfg, stub),
			llm:  stub,
		}, stub
	}

	req := mcp.SidecarWorkerRequest{
		Mode:       "code",
		AssetRef:   "demo",
		AssetType:  "repo",
		TargetPath: repo,
		Pool:       "p1",
		TaskBrief:  "Run unit tests and verify module behavior.",
	}

	// 1. Configured python_venv injects the offline virtualenv prompt hint.
	exWith, stubWith := makeExecutor(venvDir)
	if !exWith.repo.HasPythonVenvConfigured() {
		t.Fatal("expected HasPythonVenvConfigured()=true for valid python_venv")
	}
	if _, _, err := exWith.runCodeAgentInCopy(context.Background(), req, repo); err != nil {
		t.Fatalf("runCodeAgentInCopy(with venv) failed: %v", err)
	}
	if len(stubWith.reqs) != 1 {
		t.Fatalf("expected 1 LLM request, got %d", len(stubWith.reqs))
	}
	for _, needle := range []string{
		"read-only offline Python virtualenv",
		"VIRTUAL_ENV set",
		"PIP_NO_INDEX=1",
		"python3 -m pytest",
		"python3 -m unittest",
	} {
		if !strings.Contains(stubWith.reqs[0].SystemPrompt, needle) {
			t.Fatalf("code worker system prompt missing %q when python_venv is configured", needle)
		}
	}

	// 2. Unconfigured python_venv omits the virtualenv prompt hint.
	exWithout, stubWithout := makeExecutor("")
	if exWithout.repo.HasPythonVenvConfigured() {
		t.Fatal("expected HasPythonVenvConfigured()=false when python_venv is unset")
	}
	if _, _, err := exWithout.runCodeAgentInCopy(context.Background(), req, repo); err != nil {
		t.Fatalf("runCodeAgentInCopy(without venv) failed: %v", err)
	}
	if len(stubWithout.reqs) != 1 {
		t.Fatalf("expected 1 LLM request, got %d", len(stubWithout.reqs))
	}
	if strings.Contains(stubWithout.reqs[0].SystemPrompt, "Python virtualenv") || strings.Contains(stubWithout.reqs[0].SystemPrompt, "VIRTUAL_ENV") {
		t.Fatalf("code worker system prompt unexpectedly mentioned Python virtualenv when unset")
	}
}
