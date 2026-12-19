package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestApplyMCPServeMemoryLimit(t *testing.T) {
	t.Run("unset uses default", func(t *testing.T) {
		var got int64
		applyMCPServeMemoryLimit(func(string) (string, bool) { return "", false }, func(limit int64) int64 {
			got = limit
			return 0
		})
		if got != defaultMCPServeMemoryLimit {
			t.Fatalf("limit=%d want %d", got, defaultMCPServeMemoryLimit)
		}
	})
	t.Run("explicit value is preserved", func(t *testing.T) {
		called := false
		applyMCPServeMemoryLimit(func(string) (string, bool) { return "off", true }, func(int64) int64 {
			called = true
			return 0
		})
		if called {
			t.Fatal("explicit GOMEMLIMIT must not be overridden")
		}
	})
}

func TestResolveBindings(t *testing.T) {
	env := map[string]string{"RUNTIME_DIR": "/run/ak"}
	get := func(k string) string { return env[k] }

	b, err := resolveBindings(serveFlags{}, get)
	if err != nil || len(b) != 0 {
		t.Fatalf("no flags must mean stdio, got %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{dualSocket: true}, get)
	if err != nil || len(b) != 2 || b[0] != (socketBinding{tier.L1, "/run/ak/l1.sock"}) || b[1] != (socketBinding{tier.L2, "/run/ak/l2.sock"}) {
		t.Fatalf("dual socket from $RUNTIME_DIR: %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{runtimeDir: "/x", l2Socket: "/y/custom.sock"}, get)
	if err != nil || b[0].path != "/x/l1.sock" || b[1].path != "/y/custom.sock" {
		t.Fatalf("explicit socket overrides runtime dir: %v %v", b, err)
	}
	b, err = resolveBindings(serveFlags{socket: "/x/legacy.sock"}, get)
	if err != nil || len(b) != 1 || b[0].tier != tier.L1 {
		t.Fatalf("legacy --socket binds L1 only: %v %v", b, err)
	}
	if _, err := resolveBindings(serveFlags{l1Socket: "/a.sock", l2Socket: "/a.sock"}, get); err == nil {
		t.Fatalf("same path for both tiers must fail")
	}
	if _, err := resolveBindings(serveFlags{dualSocket: true}, func(string) string { return "" }); err == nil {
		t.Fatalf("--dual-socket without RUNTIME_DIR must fail")
	}
	if _, err := tier.ParseOperatorFlag("L3"); err == nil {
		t.Fatalf("L3 no longer exists; only L1 and L2 bind")
	}
}

func TestHelpDeclaresManifestRequires(t *testing.T) {
	var top bytes.Buffer
	printHelpTo(&top)
	for _, keyword := range []string{"mcp-bridge", "asset-kernel"} {
		if !strings.Contains(top.String(), keyword) {
			t.Fatalf("top-level --help missing %q:\n%s", keyword, top.String())
		}
	}

	var sub bytes.Buffer
	var subErr bytes.Buffer
	if err := runMCPBridge([]string{"--help"}, func(string) string { return "" }, strings.NewReader(""), &sub, &subErr); err != nil {
		t.Fatalf("mcp-bridge --help returned error: %v", err)
	}
	for _, keyword := range []string{"mcp-bridge", "asset-kernel", "--socket-env", "--socket"} {
		if !strings.Contains(sub.String(), keyword) {
			t.Fatalf("mcp-bridge --help missing %q:\n%s", keyword, sub.String())
		}
	}
}

func TestResolveBridgeSocketAndFailClosed(t *testing.T) {
	env := map[string]string{
		"ASSET_KERNEL_L1_SOCKET": "/run/ak/l1.sock",
		"CUSTOM_SOCK":            "/run/custom/l1.sock",
	}
	get := func(k string) string { return env[k] }

	got, err := resolveBridgeSocket(bridgeFlags{}, get)
	if err != nil || got != "/run/ak/l1.sock" {
		t.Fatalf("default socket env failed: %q %v", got, err)
	}
	got, err = resolveBridgeSocket(bridgeFlags{socketEnv: "CUSTOM_SOCK"}, get)
	if err != nil || got != "/run/custom/l1.sock" {
		t.Fatalf("custom socket env failed: %q %v", got, err)
	}
	got, err = resolveBridgeSocket(bridgeFlags{socket: "/run/direct/l1.sock", socketEnv: "CUSTOM_SOCK"}, get)
	if err != nil || got != "/run/direct/l1.sock" {
		t.Fatalf("--socket must override --socket-env: %q %v", got, err)
	}

	var berr *mcp.BridgeError
	if _, err := resolveBridgeSocket(bridgeFlags{}, func(string) string { return "" }); !errors.As(err, &berr) || berr.Code != mcp.ExitKernelUnavailable {
		t.Fatalf("missing socket env must fail closed with exit 69, got %v", err)
	}

	// Unreachable socket or malformed policy must fail closed with exit 69.
	missingSock := filepath.Join(t.TempDir(), "l1.sock")
	err = runMCPBridge([]string{"--socket", missingSock}, func(string) string { return "" }, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if !errors.As(err, &berr) || berr.Code != mcp.ExitKernelUnavailable {
		t.Fatalf("unreachable socket must return exit 69, got %v", err)
	}

	err = runMCPBridge([]string{"--socket", missingSock, "--policy", "not-valid-base64!!!"}, func(string) string { return "" }, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if !errors.As(err, &berr) || berr.Code != mcp.ExitKernelUnavailable {
		t.Fatalf("invalid policy must return exit 69, got %v", err)
	}
}

func TestHelpMentionsTwoToolSurfaceAndHarvestScope(t *testing.T) {
	var buf bytes.Buffer
	printHelpTo(&buf)
	if strings.Contains(buf.String(), "--sidecar") {
		t.Fatalf("legacy --sidecar flag must be removed from help:\n%s", buf.String())
	}
	for _, kw := range []string{"list_assets", "l2_worker_run", "harvest-scope"} {
		if !strings.Contains(buf.String(), kw) {
			t.Fatalf("help missing %q:\n%s", kw, buf.String())
		}
	}
}
