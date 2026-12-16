package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactionBreakerDefaultsAndBounds(t *testing.T) {
	cfg := Default()
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Sidecar.RedactionBreakerThreshold != 5 || cfg.Sidecar.RedactionBreakerCooldownSeconds != 300 {
		t.Fatalf("defaults: %d/%d", cfg.Sidecar.RedactionBreakerThreshold, cfg.Sidecar.RedactionBreakerCooldownSeconds)
	}
	for _, tc := range []struct {
		threshold, cooldown int
		ok                  bool
	}{
		{-1, 0, true}, {0, 0, true}, {1, 30, true}, {100, 3600, true},
		{-2, 0, false}, {101, 0, false}, {5, 29, false}, {5, 3601, false}, {5, -1, false},
	} {
		cfg := Default()
		cfg.Sidecar.RedactionBreakerThreshold = tc.threshold
		cfg.Sidecar.RedactionBreakerCooldownSeconds = tc.cooldown
		if err := cfg.NormalizeAndValidate(); (err == nil) != tc.ok {
			t.Errorf("threshold=%d cooldown=%d: err=%v want ok=%v", tc.threshold, tc.cooldown, err, tc.ok)
		}
	}
}

func TestWritableRefMustNotAliasReadOnlyRef(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"repos/org/cart", "repos/org/cart/sub", "worktrees/cart"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "worktrees/cart-link")
	if err := os.Symlink(filepath.Join(root, "repos/org/cart"), link); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(root, "repos/org/cart")
	for name, tc := range map[string]struct {
		writable string
		ok       bool
	}{
		"separate worktree": {filepath.Join(root, "worktrees/cart"), true},
		"same tree":         {ro, false},
		"nested below":      {filepath.Join(root, "repos/org/cart/sub"), false},
		"parent above":      {filepath.Join(root, "repos/org"), false},
		"symlink alias":     {link, false},
	} {
		cfg := Default()
		cfg.Domains.ControlledPaths = []string{root}
		cfg.Domains.RepoRefs = map[string]string{"cart": ro, "cart_wt": tc.writable}
		cfg.Domains.ReadOnlyRefs = []string{"cart"}
		err := cfg.NormalizeAndValidate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v want ok=%v", name, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "overlaps read-only handle cart") {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
}
