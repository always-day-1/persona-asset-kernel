package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// W11: a follow-up code call starts from the edits earlier calls published.
func TestW11CodePromptCarriesPriorChanges(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(rel, body string) {
		t.Helper()
		path := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.invalid/m\n")
	write("pkg/a.go", "package pkg\n")
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "base")

	prompt := func() (string, map[string]any) {
		t.Helper()
		cfg := config.Default()
		cfg.Domains.ControlledPaths = []string{filepath.Dir(repo)}
		cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
			"p1": {Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
				CLIBinary: "/usr/bin/true", AgentMaxTurns: 45},
		}
		stub := &agentCapableStubLLM{}
		ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
		if _, _, err := ex.runCodeAgentInCopy(context.Background(), mcp.SidecarWorkerRequest{
			Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo, Pool: "p1", TaskBrief: "finish the helper",
		}, repo); err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(stub.reqs[0].UserPrompt), &body); err != nil {
			t.Fatal(err)
		}
		return stub.reqs[0].SystemPrompt, body
	}

	system, body := prompt()
	if _, ok := body["prior_changes"]; ok || strings.Contains(system, "PRIOR CHANGES") {
		t.Fatalf("a first call on a clean tree must keep the historical prompt: %+v", body)
	}

	// An earlier call published one edit and one new file.
	write("pkg/a.go", "package pkg\n\nfunc A() int { return 1 }\n")
	write("pkg/a_test.go", "package pkg\n")
	system, body = prompt()
	prior, _ := body["prior_changes"].(map[string]any)
	files, _ := prior["files"].([]any)
	if prior == nil || prior["files_changed"] != 2.0 || len(files) != 2 || !strings.Contains(system, "PRIOR CHANGES") {
		t.Fatalf("follow-up call must carry the prior delta: %+v\n%s", body, system)
	}
	first, _ := files[0].(map[string]any)
	if first["path"] != "pkg/a.go" || first["added"] != 2.0 {
		t.Fatalf("prior file entries are repo-relative paths with counts: %+v", files)
	}
	raw, _ := json.Marshal(prior)
	if strings.Contains(string(raw), repo) || strings.Contains(string(raw), "func A") {
		t.Fatalf("prior_changes must carry no host path or file content: %s", raw)
	}
}

func TestW11CodePromptKeepsPriorChangesWithBrowserNote(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(rel, body string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.invalid/m\n", 0o644)
	write("pkg/a.go", "package pkg\n", 0o644)
	browserDir := t.TempDir()
	browser := filepath.Join(browserDir, "chrome-headless-shell")
	if err := os.WriteFile(browser, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "base")
	write("pkg/a.go", "package pkg\n\nfunc A() int { return 1 }\n", 0o644)

	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{repo}
	cfg.Gates.BrowserBinary = browser
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"p1": {Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 45},
	}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, _, err := ex.runCodeAgentInCopy(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo, Pool: "p1", TaskBrief: "finish the helper",
	}, repo); err != nil {
		t.Fatal(err)
	}
	if len(stub.reqs) == 0 {
		t.Fatal("expected a code-agent request")
	}
	system := stub.reqs[0].SystemPrompt
	if !strings.Contains(system, "PRIOR CHANGES") || !strings.Contains(system, "headless browser") {
		t.Fatalf("prior and browser guidance must coexist: %s", system)
	}
}
