package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseExampleConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}
	cfg, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if cfg.Sidecar.MaxWorkerCalls != 5 || cfg.Sidecar.RewriteMaxTokens != 8192 {
		t.Fatalf("unexpected sidecar config: %+v", cfg.Sidecar)
	}
	if len(cfg.Domains.ControlledHosts) != 1 || cfg.Domains.ControlledHosts[0] != "git.internal.example.com" {
		t.Fatalf("unexpected controlled_hosts: %+v", cfg.Domains.ControlledHosts)
	}
	if cfg.InnerLLM.DefaultPool != "kernel_worker" || cfg.InnerLLM.ReasoningPool != "kernel_reasoner" {
		t.Fatalf("unexpected inner_llm pools: %+v", cfg.InnerLLM)
	}
	if cfg.Sidecar.DefaultPool != "kernel_reasoner" || cfg.Sidecar.DocPool != "kernel_worker" {
		t.Fatalf("unexpected sidecar pools: %+v", cfg.Sidecar)
	}
	if cfg.Gates.Presets["go_test"] != "go test ./..." {
		t.Fatalf("unexpected gates presets: %+v", cfg.Gates.Presets)
	}
}

func TestInnerExecutionMode(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg, err := ParseBytes([]byte(`
version: 1
inner_llm:
  pools:
    worker:
      mode: worktree_agent
      kind: anthropic_messages
      endpoint: http://127.0.0.1:9/v1/messages
      model: route-a
      cli_binary: ~/bin/claude
    other:
      mode: http
`))
	if err != nil {
		t.Fatal(err)
	}
	worker := cfg.InnerLLM.Pools["worker"]
	if worker.CLIBinary != filepath.Join(os.Getenv("HOME"), "bin/claude") || worker.AgentMaxTurns != 60 ||
		worker.AgentTimeoutSeconds != 900 || !slices.Equal(worker.AgentModels(), []string{"route-a"}) ||
		worker.TimeoutSeconds != 600 || cfg.InnerLLM.Pools["other"].TimeoutSeconds != 600 {
		t.Fatal("unexpected pool defaults")
	}
	for _, mutate := range []func(*LLMPoolConfig){
		func(p *LLMPoolConfig) { p.Mode = "unknown" },
		func(p *LLMPoolConfig) { p.Mode = "claude_cli" },
		func(p *LLMPoolConfig) { p.Kind = "openai_compatible" },
		func(p *LLMPoolConfig) { p.Endpoint = "" },
		func(p *LLMPoolConfig) { p.CLIBinary = "claude" },
		func(p *LLMPoolConfig) { p.AllowedModels = []string{"route-b"} },
		func(p *LLMPoolConfig) { p.AgentSettings = "settings.json" },
	} {
		pool := worker
		mutate(&pool)
		cfg.InnerLLM.Pools["worker"] = pool
		if err := cfg.NormalizeAndValidate(); err == nil {
			t.Fatalf("accepted invalid pool %+v", pool)
		}
	}
}

func TestParseYAMLWithEnvExpansionAndValidation(t *testing.T) {
	t.Setenv("TEST_KERNEL_HOST", "git.corp.example.com")
	raw := []byte(`
version: 1
domains:
  controlled_hosts:
    - "${TEST_KERNEL_HOST}"
inner_llm:
  default_pool: "fast"
  pools:
    fast:
      kind: "openai_compatible"
      endpoint: "http://127.0.0.1:9000/v1/chat/completions"
      model: "worker-v1"
`)
	cfg, err := ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if cfg.Sidecar.MaxWorkerCalls != DefaultSidecarMaxWorkerCalls {
		t.Fatalf("expected default max_worker_calls=%d, got %d", DefaultSidecarMaxWorkerCalls, cfg.Sidecar.MaxWorkerCalls)
	}
	if cfg.Domains.ControlledHosts[0] != "git.corp.example.com" {
		t.Fatalf("env expansion failed: %+v", cfg.Domains.ControlledHosts)
	}

	bad := []byte(`
version: 1
inner_llm:
  default_pool: "missing_pool"
  pools: {}
`)
	if _, err := ParseBytes(bad); err == nil {
		t.Fatalf("expected error for unknown default_pool")
	}
}

func TestExampleConfigContractDefaults(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Gates.ByproductGlobs) != 6 || len(cfg.Sidecar.DependencyByproductDirs) == 0 {
		t.Fatalf("unexpected defaults: %+v %+v", cfg.Gates.ByproductGlobs, cfg.Sidecar.DependencyByproductDirs)
	}
	if def := Default(); len(def.Gates.ByproductGlobs) == 0 || def.Sidecar.MaxWorkerCalls != DefaultSidecarMaxWorkerCalls || def.Sidecar.RewriteMaxTokens != DefaultSidecarRewriteMaxTokens {
		t.Fatalf("defaults must include byproduct globs and sidecar guardrails: %+v", def)
	}
}

func TestLogicalHandlesStayInsideControlledScope(t *testing.T) {
	base := "version: 1\ndomains:\n  controlled_docs: [\"doc-a\"]\n  controlled_paths: [\"/srv/ws\"]\n"
	cfg, err := ParseBytes([]byte(base + "  repo_refs:\n    main: \"/srv/ws/main\"\n  doc_refs:\n    weekly: \"doc-a\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"main": "/srv/ws/main", "main/tools/lint": "/srv/ws/main/tools/lint",
		"main/.github/workflows": "/srv/ws/main/.github/workflows",
		"main/.github/":          "/srv/ws/main/.github",
		"main/tools/.eslintrc":   "/srv/ws/main/tools/.eslintrc",
		"main/.golangci.yml":     "/srv/ws/main/.golangci.yml",
	} {
		if got, ok := cfg.Domains.RepoPath(ref); !ok || got != want {
			t.Fatalf("%s -> %q %v", ref, got, ok)
		}
	}
	for _, ref := range []string{"", "other", "main/../x", "main/.git", "main//x", "/srv/ws/main", "Main",
		"main/.", "main/..", "main/.git/config", "main/work/.GiT/config", "main/./a", "main/.ci/../a",
		"main/~/x", "main/C:/temp", `main/a\..\x`, "main/.ci//", "main//"} {
		if _, ok := cfg.Domains.RepoPath(ref); ok {
			t.Fatalf("%q resolved", ref)
		}
	}
	if id, ok := cfg.Domains.DocID("weekly"); !ok || id != "doc-a" {
		t.Fatal("doc_ref")
	}
	for _, bad := range []string{
		"  repo_refs:\n    main: \"/etc\"\n",
		"  repo_refs:\n    Main: \"/srv/ws/main\"\n",
		"  doc_refs:\n    weekly: \"doc-b\"\n",
		"  doc_refs:\n    a: \"doc-a\"\n    b: \"doc-a\"\n",
		"  repo_refs:\n    shared: \"/srv/ws/main\"\n  doc_refs:\n    shared: \"doc-a\"\n",
	} {
		if _, err := ParseBytes([]byte(base + bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestConfiguredToolAllowsScopedPackageDirAndCodePublishFlag(t *testing.T) {
	dir := t.TempDir()
	scopedBin := filepath.Join(dir, "node_modules", "@vendor-scope", "agent-cli", "bin", "claude")
	if err := os.MkdirAll(filepath.Dir(scopedBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scopedBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gates := GatesConfig{ToolPaths: map[string]string{"claude": scopedBin}}
	got, err := gates.ConfiguredTool("claude", nil)
	if err != nil || got == "" {
		t.Fatalf("expected scoped package tool path accepted, got path=%q err=%v", got, err)
	}

	cfg, err := ParseBytes([]byte("version: 1\nsidecar:\n  code_publish: false\n"))
	if err != nil {
		t.Fatalf("parse sidecar.code_publish: %v", err)
	}
	if cfg.Sidecar.ShouldPublishCode() {
		t.Fatal("expected ShouldPublishCode() == false when explicitly disabled")
	}
	if !Default().Sidecar.ShouldPublishCode() {
		t.Fatal("expected Default().Sidecar.ShouldPublishCode() == true")
	}
}
