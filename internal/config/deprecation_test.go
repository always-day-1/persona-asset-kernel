package config

import (
	"strings"
	"testing"
)

// TestDeprecatedFieldsAcceptedWithWarnings verifies the one-release
// smooth-compatibility contract: old dead configuration fields still decode
// (so DisallowUnknownFields never breaks production startup), produce a
// deprecation warning, and are ignored by validation/execution.
func TestDeprecatedFieldsAcceptedWithWarnings(t *testing.T) {
	raw := []byte(`
version: 1
domains:
  open_hosts:
    - github.com
inner_llm:
  reasoning_pool: legacy_reasoner
  pools:
    legacy_reasoner:
      kind: openai_compatible
      endpoint: http://127.0.0.1:9/v1
      model: m
gates:
  allowed_commands: ["go", "sh", "anything"]
  presets:
    go_test: "go test -exec /evil ./..."
    weird: "totally arbitrary legacy recipe"
  preset_dirs:
    go_test: "nested/dir"
  python_home: "/opt/legacy-python"
  pytest_packages: "/old/packages"
`)
	cfg, warnings, err := ParseBytesDetailed(raw)
	if err != nil {
		t.Fatalf("deprecated fields must not break startup: %v", err)
	}
	if len(warnings) != len(DeprecatedFields) {
		t.Fatalf("expected %d deprecation warnings, got %d: %v", len(DeprecatedFields), len(warnings), warnings)
	}
	joined := strings.Join(warnings, "\n")
	for _, field := range []string{
		"inner_llm.reasoning_pool",
		"domains.open_hosts",
		"gates.allowed_commands",
		"gates.presets",
		"gates.preset_dirs",
		"gates.python_home",
		"gates.pytest_packages",
	} {
		if !strings.Contains(joined, field) {
			t.Errorf("warnings missing %q: %v", field, warnings)
		}
	}
	// Values remain decodable for inspection but no longer gate anything.
	if cfg.InnerLLM.ReasoningPool != "legacy_reasoner" {
		t.Errorf("reasoning_pool should still decode, got %q", cfg.InnerLLM.ReasoningPool)
	}
	if len(cfg.Gates.AllowedCommands) != 3 || cfg.Gates.Presets["go_test"] == "" {
		t.Errorf("dead gate fields should still decode: %+v", cfg.Gates)
	}
	if cfg.Gates.PythonHome != "/opt/legacy-python" {
		t.Errorf("python_home should still decode, got %q", cfg.Gates.PythonHome)
	}
	// A stale reasoning_pool that no longer names a pool must not fail.
	stale := []byte(`
version: 1
inner_llm:
  reasoning_pool: gone_pool
  pools: {}
`)
	if _, _, err := ParseBytesDetailed(stale); err != nil {
		t.Fatalf("stale reasoning_pool must be ignored, got %v", err)
	}
}

func TestDeprecatedFieldsJSONShape(t *testing.T) {
	// JSON documents follow the same compatibility path.
	raw := []byte(`{"version":1,"gates":{"allowed_commands":["sh"],"presets":{"x":"y"}}}`)
	cfg, warnings, err := ParseBytesDetailed(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 {
		t.Fatalf("expected 2 warnings, got %v", warnings)
	}
	if len(cfg.Gates.AllowedCommands) != 1 {
		t.Fatalf("field not retained: %+v", cfg.Gates)
	}
}

// TestRemovedRecipeLayerDoesNotConstrainKeptToolPaths keeps the security
// checks that belong to the live runtime-trust layer even though the old
// Recipe execution layer is gone.
func TestRemovedRecipeLayerDoesNotConstrainKeptToolPaths(t *testing.T) {
	for _, raw := range []string{
		`{"gates":{"tool_paths":{"git":"./git"}}}`,
		`{"gates":{"tool_paths":{"bwrap":"~/bin/bwrap"}}}`,
		`{"gates":{"tool_paths":{"bash":"/bin/bash"}}}`,
		`{"gates":{"tool_paths":{"go":"${HOME}/go"}}}`,
	} {
		if _, err := ParseBytes([]byte(raw)); err == nil {
			t.Errorf("expected live tool_paths validation to reject %s", raw)
		}
	}
}

func TestStrictUnknownFieldsStillRejected(t *testing.T) {
	// Deprecated fields are known and warned, but genuinely unknown fields
	// still fail fast under DisallowUnknownFields.
	if _, _, err := ParseBytesDetailed([]byte(`{"version":1,"gates":{"totally_new_field":1}}`)); err == nil {
		t.Fatal("unknown field must still be rejected")
	}
}
