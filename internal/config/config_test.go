package config

import (
	"os"
	"path/filepath"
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
	if !cfg.ControlPlaneMode {
		t.Fatalf("expected control_plane_mode=true")
	}
	if cfg.DefaultMaxTurns != 3 {
		t.Fatalf("expected default_max_turns=3, got %d", cfg.DefaultMaxTurns)
	}
	if len(cfg.Domains.ControlledHosts) != 1 || cfg.Domains.ControlledHosts[0] != "git.internal.example.com" {
		t.Fatalf("unexpected controlled_hosts: %+v", cfg.Domains.ControlledHosts)
	}
	if cfg.InnerLLM.DefaultPool != "l3_kernel_worker" || cfg.InnerLLM.ReasoningPool != "l2_domain_reasoner" {
		t.Fatalf("unexpected inner_llm pools: %+v", cfg.InnerLLM)
	}
	if cfg.Gates.Presets["go_test"] != "go test ./..." {
		t.Fatalf("unexpected gates presets: %+v", cfg.Gates.Presets)
	}
}

func TestParseYAMLWithEnvExpansionAndValidation(t *testing.T) {
	t.Setenv("TEST_KERNEL_HOST", "git.corp.example.com")
	raw := []byte(`
version: 1
control_plane_mode: true
default_max_turns: 99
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
	if cfg.DefaultMaxTurns != HardMaxTurns {
		t.Fatalf("expected turns clamped to %d, got %d", HardMaxTurns, cfg.DefaultMaxTurns)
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
	if cfg.MaxSymbolSliceBytes != 65536 || len(cfg.Gates.ByproductGlobs) != 6 || len(cfg.Receipt.AllowedArtifactHosts) != 2 {
		t.Fatalf("unexpected contract defaults: %+v %+v %+v", cfg.MaxSymbolSliceBytes, cfg.Gates.ByproductGlobs, cfg.Receipt)
	}
	if def := Default(); len(def.Gates.ByproductGlobs) == 0 || def.MaxSymbolSliceBytes < def.MaxSliceBytes {
		t.Fatalf("defaults must include byproduct globs and a symbol budget")
	}
}
