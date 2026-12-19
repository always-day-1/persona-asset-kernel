package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/doctor"
	"os/exec"
)

func TestRunDoctorHealthyConfig(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	body := "version: 1\ndomains:\n  controlled_paths: [\"" + root + "\"]\n  repo_refs:\n    main: \"" + root + "\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runDoctor([]string{"--config", cfg}, &out); err != nil {
		t.Fatalf("healthy doctor should return nil, got %v", err)
	}
	if !strings.Contains(out.String(), "OK") {
		t.Fatalf("expected OK summary: %s", out.String())
	}
}

func TestRunDoctorUnhealthyReturnsSentinel(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	base := t.TempDir()
	cfg := filepath.Join(base, "config.yaml")
	missing := filepath.Join(base, "missing")
	body := "version: 1\ndomains:\n  controlled_paths: [\"" + base + "\"]\n  repo_refs:\n    gone: \"" + missing + "\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runDoctor([]string{"--config", cfg, "--json"}, &out)
	if err != doctor.ErrUnhealthy {
		t.Fatalf("expected ErrUnhealthy, got %v", err)
	}
	if !strings.Contains(out.String(), `"ok": false`) {
		t.Fatalf("expected JSON ok=false: %s", out.String())
	}
}
