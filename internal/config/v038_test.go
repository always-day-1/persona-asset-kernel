package config

import (
	"strings"
	"testing"
)

func TestSidecarModeMaxTurnsValidation(t *testing.T) {
	validYAML := `
version: 1
domains:
  controlled_paths: ["/srv/ws"]
  repo_refs:
    repo_main: "/srv/ws/demo"
inner_llm:
  default_pool: "p1"
  pools:
    p1:
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:8080/v1/messages"
      model: "m1"
sidecar:
  mode_max_turns:
    research: 16
    doc: 12
    code: 32
`
	cfg, err := ParseBytes([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid mode_max_turns config, got %v", err)
	}
	if got := cfg.SidecarModeMaxTurns("research"); got != 16 {
		t.Fatalf("research mode_max_turns: got %d, want 16", got)
	}
	if got := cfg.SidecarModeMaxTurns("doc"); got != 12 {
		t.Fatalf("doc mode_max_turns: got %d, want 12", got)
	}
	if got := cfg.SidecarModeMaxTurns("code"); got != 32 {
		t.Fatalf("code mode_max_turns: got %d, want 32", got)
	}
	if got := cfg.SidecarModeMaxTurns("unknown"); got != 0 {
		t.Fatalf("unknown mode_max_turns: got %d, want 0", got)
	}

	invalidCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "unsupported mode",
			yaml:    "version: 1\nsidecar:\n  mode_max_turns:\n    audit: 15\n",
			wantErr: "unsupported mode",
		},
		{
			name:    "below minimum",
			yaml:    "version: 1\nsidecar:\n  mode_max_turns:\n    research: 2\n",
			wantErr: "between",
		},
		{
			name:    "above maximum",
			yaml:    "version: 1\nsidecar:\n  mode_max_turns:\n    code: 200\n",
			wantErr: "between",
		},
	}
	for _, tc := range invalidCases {
		_, err := ParseBytes([]byte(tc.yaml))
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.wantErr, err)
		}
	}
}
