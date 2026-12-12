package repokernel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func TestOfflineGateRuntimes(t *testing.T) {
	for _, fixture := range []struct {
		command string
		recipe  string
		files   map[string]string
	}{
		{"go", "go test -count=1 -run TestSelected ./...", map[string]string{
			"check_test.go": `package check
import ("os"; "testing")
func TestSelected(test *testing.T) {
	if os.Getuid() != 65534 || os.Getenv("GATE_PARENT") != "" { test.Fatal("bad environment") }
}
func TestExcluded(test *testing.T) { test.Fatal("selector ignored") }
`,
		}},
		{"pytest", "pytest -q -k test_selected tests/test_sample.py", map[string]string{
			"tests/test_sample.py": `import os
def test_selected():
    assert os.getuid() == 65534
    assert 'GATE_PARENT' not in os.environ
    assert not os.path.exists('.git')
def test_excluded():
    assert False
`,
		}},
		{"npm", "npm run test:unit -- --runInBand", map[string]string{
			"package.json": `{"name":"fixture","version":"1.0.0","scripts":{"test:unit":"node check.js","pretest:unit":"exit 19"}}`,
			"check.js":     `if (process.getuid() !== 65534 || process.env.GATE_PARENT || process.env.npm_config_offline !== "true" || process.argv[2] !== "--runInBand") process.exit(3)`,
		}},
		{"make", "make test-unit", map[string]string{
			"Makefile": "other:\n\texit 1\ntest-unit:\n\t@echo checking\n\ttest -z \"$$GATE_PARENT\" && test ! -d .git && test \"$$HOME\" = /tmp\n",
		}},
	} {
		t.Run(fixture.command, func(t *testing.T) {
			dir := initDocRepo(t)
			cfg := repoTestConfig(dir)
			cfg.Gates.ToolPaths = map[string]string{}
			for _, name := range []string{"bwrap", "go", "git"} {
				if path := os.Getenv("ASSET_KERNEL_TEST_" + strings.ToUpper(name)); path != "" {
					cfg.Gates.ToolPaths[name] = path
				}
			}
			cfg.Gates.AllowedCommands = []string{fixture.command}
			cfg.Gates.Presets = map[string]string{"project_check": fixture.recipe}
			if fixture.command == "pytest" {
				cfg.Gates.PythonHome = os.Getenv("ASSET_KERNEL_TEST_PYTHON_HOME")
				cfg.Gates.PytestPackages = os.Getenv("ASSET_KERNEL_TEST_PYTEST_PACKAGES")
				if _, err := trustedExecutable("pytest"); err != nil && cfg.Gates.PytestPackages == "" {
					t.Skip("set ASSET_KERNEL_TEST_PYTHON_HOME and ASSET_KERNEL_TEST_PYTEST_PACKAGES for an offline pytest installation")
				}
			} else if _, err := trustedExecutable(fixture.command); err != nil && cfg.Gates.ToolPaths[fixture.command] == "" {
				t.Skip(err)
			}
			if err := cfg.NormalizeAndValidate(); err != nil {
				t.Fatal(err)
			}
			for rel, data := range fixture.files {
				full := filepath.Join(dir, rel)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("GATE_PARENT", "must not reach the verification process")
			t.Setenv("PYTHONPATH", "/missing")
			t.Setenv("NODE_OPTIONS", "--invalid")
			t.Setenv("MAKEFLAGS", "--invalid")
			t.Setenv("GOFLAGS", "--invalid")
			kernel := New(cfg, nil, nil)
			result, out, err := kernel.runGate(context.Background(), gateRun{worktree: dir, gate: "project_check"})
			if err != nil || !result.Passed {
				t.Fatalf("offline gate %+v err=%v\n%s", result, err, out)
			}
		})
	}
}

func TestGateRuntimeRejectsUntrustedTools(t *testing.T) {
	dir := initDocRepo(t)
	kernel := New(repoTestConfig(dir), nil, nil)
	cfg := kernel.cfg
	ctx := context.Background()
	fake := t.TempDir()
	for _, tool := range []string{"git", "bwrap", "go", "make"} {
		if err := os.Symlink(filepath.Join(dir, "check.go"), filepath.Join(fake, tool)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fake)
	if _, err := trustedExecutable("bwrap"); err == nil {
		t.Fatal("untrusted launcher accepted")
	}
	if _, err := kernel.gateCommand(ctx, dir, []string{"go", "test", "./..."}); err == nil {
		t.Fatal("missing bwrap must fail closed")
	}
	if err := kernel.gitCommand(ctx, dir, "status").Run(); err == nil {
		t.Fatal("untrusted git accepted")
	}
	cfg.Gates.PythonHome = dir
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(fake, "go"), filepath.Join(dir, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := kernel.pythonRuntime(); err == nil {
		t.Fatal("interpreter symlink escaped the runtime")
	}
}

func TestExplicitToolPathsWithoutHostSearch(t *testing.T) {
	dir := initDocRepo(t)
	installGateFixture(t, dir, "")
	cfg := repoTestConfig(dir)
	cfg.Gates.ToolPaths = map[string]string{}
	for _, name := range []string{"git", "go", "bwrap"} {
		path := os.Getenv("ASSET_KERNEL_TEST_" + strings.ToUpper(name))
		if path == "" {
			var err error
			path, err = trustedExecutable(name)
			if err != nil {
				t.Fatal(err)
			}
		}
		cfg.Gates.ToolPaths[name] = path
	}
	t.Setenv("PATH", "")
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	kernel := New(cfg, nil, nil)
	ctx := context.Background()
	for name, path := range cfg.Gates.ToolPaths {
		want, err := filepath.EvalSymlinks(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := kernel.executable(name)
		if err != nil || got != want {
			t.Fatalf("tool %s skipped explicit path: %s %v", name, got, err)
		}
	}
	result, err := kernel.VerifyGate(ctx, VerifyGateRequest{Worktree: dir, Gate: "go_test"})
	if err != nil || !result.Passed {
		t.Fatalf("explicit tool gate: %+v %v", result, err)
	}
}

func TestExplicitToolPathsRevalidated(t *testing.T) {
	dir := initDocRepo(t)
	tools := t.TempDir()
	binary := filepath.Join(tools, "launcher")
	if err := os.WriteFile(binary, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(tools, "bwrap")
	if err := os.Symlink(binary, alias); err != nil {
		t.Fatal(err)
	}
	cfg := repoTestConfig(dir)
	cfg.Gates.ToolPaths = map[string]string{"bwrap": alias}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	kernel := New(cfg, nil, nil)
	if path, err := kernel.executable("bwrap"); err != nil || path != binary {
		t.Fatalf("expected explicit service-owned tool: %q %v", path, err)
	}
	deny := func() {
		t.Helper()
		if _, err := kernel.executable("bwrap"); err == nil {
			t.Fatal("unsafe explicit tool bypassed validation or used PATH")
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o720, 0o702} {
		if err := os.Chmod(binary, mode); err != nil {
			t.Fatal(err)
		}
		deny()
	}
	if err := os.Chmod(binary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tools, 0o770); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := os.Chmod(tools, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	deny()
	inside := filepath.Join(dir, "launcher")
	if err := os.WriteFile(inside, []byte("fixture"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inside, alias); err != nil {
		t.Fatal(err)
	}
	deny()
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("configuration accepted a symlink into the worktree")
	}
	if err := os.Symlink(binary, filepath.Join(dir, "tool")); err != nil {
		t.Fatal(err)
	}
	cfg.Gates.ToolPaths["bwrap"] = filepath.Join(dir, "tool")
	deny()
	cfg.Gates.ToolPaths = map[string]string{"go": binary}
	if err := cfg.NormalizeAndValidate(); err == nil {
		t.Fatal("non-SDK Go wrapper accepted")
	}
}

func TestGateDiagnosticRequiresMatchingStderr(t *testing.T) {
	snap := &wtSnapshot{files: map[string]fileState{
		"lib/math.go": {exists: true, data: []byte("package lib\nfunc Add() { Missing() }\n")},
		"Makefile":    {exists: true, data: []byte("test:\n\tfalse\n")},
	}}
	for _, test := range []struct{ command, line string }{
		{"go test ./...", "lib/math.go:2:14: undefined: Missing"},
		{"pytest tests/test_math.py", "ERROR: file or directory not found: tests/test_math.py"},
		{"npm test", `npm error Missing script: "test"`},
		{"make test", "make: *** [Makefile:2: test] Error 1"},
	} {
		stdErr := "arbitrary output\n@@ -2 +2 @@\nfunc Hidden() {}\n" + test.line + "\n"
		got := gateDiagnostic(strings.Fields(test.command), snap, stdErr, "exit status 1")
		if got != test.line {
			t.Errorf("expected %q, got %q", test.line, got)
		}
	}
	for _, line := range []string{
		"lib/math.go:2:14: undefined: Fake", "lib/math.go:8:1: missing return",
		"other.go:1:1: unreachable code", "lib/math.go:2:14: undefined: Missing\n+diff",
		"lib/math.go:2:14: missing return: func Hidden() {}", "func Source() {}", "diff --git a/main b/main",
	} {
		got := gateDiagnostic([]string{"go", "test"}, snap, line, "exit status 1")
		if strings.Contains(got, "diff") || !strings.Contains(line, "\n") && got != "exit status 1" {
			t.Fatalf("untrusted diagnostic %q returned as %q", line, got)
		}
	}
}

func TestGateFailureDiagnosticsForPacketAndBundle(t *testing.T) {
	dir := initDocRepo(t)
	makefile := "check:\n\t@true && :\ntest:\n\t@echo 'make: *** [Makefile:1: test] Error 7'; echo 'func Hidden() {}' >&2; echo 'diff --git a/main b/main' >&2; exit 3\n"
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(makefile), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := repoTestConfig(dir)
	cfg.Gates.AllowedCommands = []string{"make"}
	cfg.Gates.Presets = map[string]string{"ok": "make check", "fails": "make test"}
	kernel := New(cfg, nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	ctx := context.Background()
	direct, err := kernel.VerifyGate(ctx, VerifyGateRequest{Worktree: dir, Gate: "fails"})
	raw, _ := json.Marshal(direct)
	if err != nil || direct.Passed || direct.DiagnosticExcerpt == "" || !strings.Contains(string(raw), `"diagnostic_excerpt"`) || strings.Contains(string(raw), "Hidden") || strings.Contains(string(raw), "diff --git") {
		t.Fatalf("unsafe gate diagnostic: %s %v", raw, err)
	}
	req := RepoExecPacketRequest{
		Intent: "update", Worktree: dir, TaskID: "check", AllowedPaths: []string{"docs/runbook.md"},
		MaxTurns: 1, RequiredGates: []string{"fails"},
	}
	check := func(result receipt.ControlPlaneReceipt) {
		t.Helper()
		raw, _ := json.Marshal(result)
		if result.Status != receipt.StatusGateFailed || result.DiagnosticExcerpt != "make: *** [Makefile:4: test] Error 3" ||
			strings.Contains(string(raw), "Hidden") || strings.Contains(string(raw), "diff --git") {
			t.Fatalf("unsafe or missing diagnostic: %s", raw)
		}
		mustValid(t, result)
	}
	check(kernel.ExecPacket(ctx, req))
	req.BundleID, req.RequiredGates = "bundle", []string{"ok"}
	if result := kernel.ExecPacket(ctx, req); result.Status != receipt.StatusOK || result.DiagnosticExcerpt != "" {
		t.Fatalf("clean packet: %+v", result)
	}
	check(kernel.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{
		BundleID: req.BundleID, RequiredPackets: []string{req.TaskID},
		JointGates: []packet.ExecutableGate{{ID: "final", Command: "fails"}},
	}}))
}
