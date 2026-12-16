package dockernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/procenv"
)

func writeProviderScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "provider.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCommandProviderDoesNotInheritCredentialEnv(t *testing.T) {
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "inner-placeholder-value")
	t.Setenv("LARKSUITE_CLI_PROFILE", "kept-profile")
	script := writeProviderScript(t, `cat >/dev/null
printf '{"ok":true,"data":{"key":"%s","profile":"%s"}}' "${ASSET_KERNEL_INNER_API_KEY:-}" "${LARKSUITE_CLI_PROFILE:-}"
`)
	p := NewCommandDocProvider(config.CommandProviderConfig{Command: script, TimeoutSeconds: 10})
	var out struct{ Key, Profile string }
	if err := p.call(context.Background(), "doc_meta", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
	if out.Key != "" || out.Profile != "kept-profile" {
		t.Fatalf("provider env: key=%q profile=%q", out.Key, out.Profile)
	}
}

func TestCommandProviderOutputCapFailsClosed(t *testing.T) {
	script := writeProviderScript(t, `cat >/dev/null
head -c 70000000 /dev/zero | tr '\0' 'a'
`)
	p := NewCommandDocProvider(config.CommandProviderConfig{Command: script, TimeoutSeconds: 30})
	err := p.call(context.Background(), "doc_meta", map[string]any{}, nil)
	if !errors.Is(err, procenv.ErrOutputLimit) {
		t.Fatalf("want %v, got %v", procenv.ErrOutputLimit, err)
	}
	if strings.Contains(err.Error(), "aaaa") {
		t.Fatal("error must not echo provider output")
	}
}
