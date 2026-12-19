package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWP05ExampleYAMLParsesAssetHints(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("example config invalid with asset_hints: %v", err)
	}
	hint, ok := cfg.Domains.AssetHints["managed"]
	if !ok {
		t.Fatalf("asset_hints.managed not parsed: %+v", cfg.Domains.AssetHints)
	}
	if hint.Description == "" || len(hint.Keywords) != 3 {
		t.Fatalf("unexpected parsed hint: %+v", hint)
	}
}

func TestWP05AssetHintsValidationAndNormalization(t *testing.T) {
	cfg := Default()
	cfg.Domains.ControlledPaths = []string{"/srv/ws"}
	cfg.Domains.RepoRefs = map[string]string{"repo_main": "/srv/ws/main"}
	cfg.Domains.AssetHints = map[string]AssetHint{
		"repo_main": {
			Description: "  Go kernel  ",
			Keywords:    []string{" MCP ", "go", "mcp", "dispatch"},
		},
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid hints rejected: %v", err)
	}
	h := cfg.Domains.AssetHints["repo_main"]
	if h.Description != "Go kernel" {
		t.Fatalf("description not trimmed: %q", h.Description)
	}
	if len(h.Keywords) != 3 || h.Keywords[0] != "MCP" {
		t.Fatalf("keywords not trimmed/deduped case-sensitively: %+v", h.Keywords)
	}

	cases := []struct {
		name string
		hint AssetHint
	}{
		{"description too long", AssetHint{Description: strings.Repeat("字", MaxAssetHintDescriptionRunes+1)}},
		{"description newline", AssetHint{Description: "line1\nline2"}},
		{"keyword too long", AssetHint{Keywords: []string{strings.Repeat("a", MaxAssetHintKeywordRunes+1)}}},
		{"keyword slash", AssetHint{Keywords: []string{"a/b"}}},
		{"keyword space", AssetHint{Keywords: []string{"a b"}}},
		{"too many keywords", AssetHint{Keywords: func() []string {
			ks := make([]string, MaxAssetHintKeywords+1)
			for i := range ks {
				ks[i] = "k" + strings.Repeat("x", 3) + string(rune('a'+i%26)) + string(rune('0'+i/26))
			}
			return ks
		}()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			c.Domains.ControlledPaths = []string{"/srv/ws"}
			c.Domains.RepoRefs = map[string]string{"repo_main": "/srv/ws/main"}
			c.Domains.AssetHints = map[string]AssetHint{"repo_main": tc.hint}
			if err := c.NormalizeAndValidate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	t.Run("unknown ref", func(t *testing.T) {
		c := Default()
		c.Domains.ControlledPaths = []string{"/srv/ws"}
		c.Domains.RepoRefs = map[string]string{"repo_main": "/srv/ws/main"}
		c.Domains.AssetHints = map[string]AssetHint{"ghost": {Description: "x"}}
		if err := c.NormalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "asset_hints.ghost") {
			t.Fatalf("expected unknown-ref hint error, got %v", err)
		}
	})
}
