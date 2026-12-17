package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestStrongAuditBlocksStartupBeforeBinding(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("inner_llm:\n  require_audit: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(llm.TraceFileEnv, "")
	t.Setenv(llm.WitnessDirEnv, "")
	run := filepath.Join(dir, "run")
	err := runMCPServe([]string{"--config", path, "--runtime-dir", run})
	if !errors.Is(err, llm.ErrTraceRequired) {
		t.Fatalf("startup error: %v", err)
	}
	if _, err := os.Stat(run); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime directory created before preflight: %v", err)
	}
}

func shortTestDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" && len(os.TempDir()) > 40 {
		dir, err := os.MkdirTemp("/private/tmp", "ak-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	return t.TempDir()
}

func TestDualSocketPartialStartupReleasesFirstLock(t *testing.T) {
	dir := filepath.Join(shortTestDir(t), "run")
	bindings, err := resolveBindings(serveFlags{runtimeDir: dir}, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	held, err := mcp.ListenUnix(bindings[1].path, tier.L2)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := listenBindings(bindings); err == nil {
		t.Fatal("second listener acquired an existing lock")
	}
	if _, err := os.Lstat(bindings[0].path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial startup leaked first socket: %v", err)
	}
	conn, err := net.Dial("unix", bindings[1].path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	listeners, err := listenBindings(bindings)
	if err != nil {
		t.Fatal(err)
	}
	for _, listener := range listeners {
		defer listener.Close()
	}
	if _, err := listenBindings(bindings); err == nil {
		t.Fatal("duplicate dual startup succeeded")
	}
}

func TestApplyDefaultServeTempRootNormalizesRelativeRuntimeDir(t *testing.T) {
	bindings, err := resolveBindings(serveFlags{runtimeDir: "./rel-runtime-dir"}, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	if err := applyDefaultServeTempRoot(bindings, cfg, func(string) string { return "" }); err != nil {
		t.Fatalf("applyDefaultServeTempRoot: %v", err)
	}
	if !filepath.IsAbs(cfg.Sidecar.TempRoot) {
		t.Fatalf("expected absolute TempRoot for relative --runtime-dir, got %q", cfg.Sidecar.TempRoot)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cwd, "rel-runtime-dir", "l2-tmp")
	if cfg.Sidecar.TempRoot != want {
		t.Fatalf("TempRoot = %q, want %q", cfg.Sidecar.TempRoot, want)
	}
}
