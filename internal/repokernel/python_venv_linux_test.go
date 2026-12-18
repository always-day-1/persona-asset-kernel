//go:build linux

package repokernel

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func TestLinuxPythonVenvMountCollisionsAndFallback(t *testing.T) {
	// 1. Unit assertions on selectLinuxPythonMountTargets for reserved sandbox prefixes.
	for _, badPrefix := range []string{
		"/work", "/work/py", "/opt/kernel", "/opt/kernel/py",
		"/opt/claude", "/opt/node", "/etc/agent", "/etc/alternatives", "/etc/fonts",
		"/sdk", "/rust", "/browser",
		"/home/agent", "/run/agent", "/tmp/gocache", "/tmp/cargo-home",
	} {
		if target, err := selectLinuxPythonMountTargets(badPrefix, nil, nil); err == nil {
			t.Fatalf("basePrefix %q colliding with reserved mount was accepted (target=%q)", badPrefix, target)
		}
	}
	// basePrefix colliding with /opt/python/venv falls back cleanly to /runtime/python-venv.
	if target, err := selectLinuxPythonMountTargets("/opt/python", nil, nil); err != nil || target != sandboxPythonVenvFallback {
		t.Fatalf("expected fallback target %q when basePrefix=/opt/python, got (%q, %v)", sandboxPythonVenvFallback, target, err)
	}

	// 2. End-to-end launcher test: extra_ro_mounts occupies /opt/python/venv -> falls back to /runtime/python-venv.
	ctrlDir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}
	venvDir, customPrefix := makeValidTestVenv(t, realBase)
	extraDir1 := filepath.Join(realBase, "extra1")
	extraDir2 := filepath.Join(realBase, "extra2")
	for _, d := range []string{extraDir1, extraDir2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := repoTestConfig(ctrlDir)
	cfg.Gates.PythonVenv = venvDir
	cfg.Gates.ExtraROMounts = map[string]string{
		sandboxPythonVenv: extraDir1,
	}
	k := New(cfg, nil)
	requireSandboxBinary(t, k)

	work := t.TempDir()
	script := `set -eu
test "$VIRTUAL_ENV" = "/runtime/python-venv"
test "$(command -v python3)" = "/runtime/python-venv/bin/python3"
test "$(python3)" = "ok"
echo FALLBACK_MOUNT_OK
`
	cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"PATH=/usr/bin:/bin"})
	if err != nil {
		t.Fatalf("expected fallback launch to succeed, got %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "FALLBACK_MOUNT_OK") {
		t.Fatalf("fallback bwrap run failed: %v\n%s", err, out)
	}

	// 3. Both primary and fallback mount targets occupied -> fail closed with SANDBOX_FAILED.
	cfgBoth := repoTestConfig(ctrlDir)
	cfgBoth.Gates.PythonVenv = venvDir
	cfgBoth.Gates.ExtraROMounts = map[string]string{
		sandboxPythonVenv:         extraDir1,
		sandboxPythonVenvFallback: extraDir2,
	}
	kBoth := New(cfgBoth, nil)
	if _, err := kBoth.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/true"}, nil); err == nil || !strings.Contains(err.Error(), "SANDBOX_FAILED") {
		t.Fatalf("expected SANDBOX_FAILED when both venv targets collide, got %v", err)
	}

	// 4. Caller mount colliding with basePrefix -> fail closed with SANDBOX_FAILED.
	cfgBaseCollision := repoTestConfig(ctrlDir)
	cfgBaseCollision.Gates.PythonVenv = venvDir
	kBase := New(cfgBaseCollision, nil)
	mounts := []llm.AgentMount{{Source: extraDir1, Target: customPrefix, Writable: false}}
	if _, err := kBase.AgentLauncher(work, "")(context.Background(), mounts, []string{"/bin/true"}, nil); err == nil || !strings.Contains(err.Error(), "SANDBOX_FAILED") {
		t.Fatalf("expected SANDBOX_FAILED when mount collides with basePrefix, got %v", err)
	}
}

func TestLinuxPythonVenvSymlinkOverlayInBwrap(t *testing.T) {
	pyHost := findHostPythonForVenv(t)
	ctrlDir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}

	// Build a custom non-/usr base prefix and an intermediate symlink directory
	// `current -> real-py` that is NOT mounted inside bwrap.
	realPyPrefix := filepath.Join(realBase, "real-py")
	if err := os.MkdirAll(filepath.Join(realPyPrefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realPyPrefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	realCustomPy := filepath.Join(realPyPrefix, "bin", "python3")
	if err := os.WriteFile(realCustomPy, []byte("#!/bin/sh\necho OVERLAY_CUSTOM_OK\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	currentLink := filepath.Join(realBase, "current")
	if err := os.Symlink("real-py", currentLink); err != nil {
		t.Fatal(err)
	}

	// Case (a): venv created via intermediate non-/usr symlink (`/tmp/.../current/bin/python3 -> ../real-py/bin/python3`).
	t.Run("intermediate non-usr symlink", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-intermediate")
		if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(currentLink, "bin", "python3"), filepath.Join(venvDir, "bin", "python3")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("python3", filepath.Join(venvDir, "bin", "python")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(venvDir, "bin", "sibling-tool"), []byte("#!/bin/sh\necho SIBLING_OK\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte("home = "+filepath.Join(currentLink, "bin")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := repoTestConfig(ctrlDir)
		cfg.Gates.PythonVenv = venvDir
		k := New(cfg, nil)
		requireSandboxBinary(t, k)

		work := t.TempDir()
		script := `set -eu
test "$(command -v python3)" = "/opt/python/venv/bin/python3"
test "$(python3)" = "OVERLAY_CUSTOM_OK"
test "$(python)" = "OVERLAY_CUSTOM_OK"
test "$(sibling-tool)" = "SIBLING_OK"
if touch /opt/python/venv/bin/tamper 2>/dev/null; then
  echo bin-writable
  exit 1
fi
if rm /opt/python/venv/bin/python3 2>/dev/null; then
  echo bin-removable
  exit 1
fi
echo INTERMEDIATE_SYMLINK_BWRAP_OK
`
		cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("intermediate symlink launch failed: %v", err)
		}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "INTERMEDIATE_SYMLINK_BWRAP_OK") {
			t.Fatalf("intermediate symlink bwrap run failed: %v\n%s", err, out)
		}
	})

	// Case (b): relative escaping symlink (`../../../../real-py/bin/python3`) AND
	// real Python interpreter via intermediate symlink verifying sys.prefix and site-packages.
	t.Run("relative escaping symlink", func(t *testing.T) {
		nestedDir := filepath.Join(realBase, "a", "b", "c")
		venvDir := filepath.Join(nestedDir, "venv-rel")
		if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Relative from <realBase>/a/b/c/venv-rel/bin -> ../../../../../real-py/bin/python3
		if err := os.Symlink("../../../../../real-py/bin/python3", filepath.Join(venvDir, "bin", "python3")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("python3", filepath.Join(venvDir, "bin", "python")); err != nil {
			t.Fatal(err)
		}

		cfg := repoTestConfig(ctrlDir)
		cfg.Gates.PythonVenv = venvDir
		k := New(cfg, nil)
		requireSandboxBinary(t, k)

		work := t.TempDir()
		script := `set -eu
test "$(command -v python3)" = "/opt/python/venv/bin/python3"
test "$(python3)" = "OVERLAY_CUSTOM_OK"
test "$(python)" = "OVERLAY_CUSTOM_OK"
if touch /opt/python/venv/bin/tamper 2>/dev/null; then
  echo bin-writable
  exit 1
fi
echo RELATIVE_ESCAPING_SYMLINK_BWRAP_OK
`
		cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("relative escaping symlink launch failed: %v", err)
		}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "RELATIVE_ESCAPING_SYMLINK_BWRAP_OK") {
			t.Fatalf("relative escaping symlink bwrap run failed: %v\n%s", err, out)
		}
	})

	// Case (c): Real CPython venv whose bin/python3 points through an unmounted
	// intermediate symlink AND real CPython `--copies` venv inside bwrap.
	t.Run("real cpython intermediate symlink preserves sys.prefix and site-packages", func(t *testing.T) {
		shimDir := filepath.Join(realBase, "py-shim", "bin")
		if err := os.MkdirAll(shimDir, 0o755); err != nil {
			t.Fatal(err)
		}
		shimPy := filepath.Join(shimDir, "python3")
		if err := os.Symlink(pyHost, shimPy); err != nil {
			t.Fatal(err)
		}
		venvDir := filepath.Join(realBase, "real-venv-shim")
		if out, err := exec.Command(pyHost, "-m", "venv", "--without-pip", venvDir).CombinedOutput(); err != nil {
			t.Fatalf("create real venv: %v\n%s", err, out)
		}
		// Replace venv/bin/python3 with symlink pointing through unmounted shimDir.
		if err := os.Remove(filepath.Join(venvDir, "bin", "python3")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(shimPy, filepath.Join(venvDir, "bin", "python3")); err != nil {
			t.Fatal(err)
		}
		siteMatches, err := filepath.Glob(filepath.Join(venvDir, "lib", "python*", "site-packages"))
		if err != nil || len(siteMatches) == 0 {
			t.Fatalf("failed to locate site-packages: %v %v", siteMatches, err)
		}
		if err := os.WriteFile(filepath.Join(siteMatches[0], "ak_overlay_canary.py"), []byte("TOKEN = 'overlay-site-ok'\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := repoTestConfig(ctrlDir)
		cfg.Gates.PythonVenv = venvDir
		k := New(cfg, nil)
		requireSandboxBinary(t, k)

		work := t.TempDir()
		script := `set -eu
python3 - <<'PY'
import os, sys, ak_overlay_canary
assert sys.prefix == "/opt/python/venv", f"sys.prefix={sys.prefix!r}"
assert ak_overlay_canary.TOKEN == "overlay-site-ok"
assert os.path.realpath(ak_overlay_canary.__file__).startswith("/opt/python/venv/"), ak_overlay_canary.__file__
try:
    with open("/opt/python/venv/bin/tamper", "w") as f:
        f.write("bad")
    raise AssertionError("bin unexpectedly writable")
except OSError:
    pass
print("REAL_CPYTHON_OVERLAY_OK")
PY
`
		cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("real cpython overlay launch failed: %v", err)
		}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "REAL_CPYTHON_OVERLAY_OK") {
			t.Fatalf("real cpython overlay bwrap run failed: %v\n%s", err, out)
		}
	})

	t.Run("real cpython --copies venv inside bwrap", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "real-venv-copies")
		if out, err := exec.Command(pyHost, "-m", "venv", "--without-pip", "--copies", venvDir).CombinedOutput(); err != nil {
			t.Fatalf("create real --copies venv: %v\n%s", err, out)
		}
		siteMatches, err := filepath.Glob(filepath.Join(venvDir, "lib", "python*", "site-packages"))
		if err != nil || len(siteMatches) == 0 {
			t.Fatalf("failed to locate site-packages: %v %v", siteMatches, err)
		}
		if err := os.WriteFile(filepath.Join(siteMatches[0], "ak_copies_real.py"), []byte("VALUE = 'real-copies-ok'\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := repoTestConfig(ctrlDir)
		cfg.Gates.PythonVenv = venvDir
		k := New(cfg, nil)
		requireSandboxBinary(t, k)

		work := t.TempDir()
		script := `set -eu
python3 - <<'PY'
import sys, ak_copies_real
assert sys.prefix == "/opt/python/venv", f"sys.prefix={sys.prefix!r}"
assert ak_copies_real.VALUE == "real-copies-ok"
print("REAL_CPYTHON_COPIES_OK")
PY
`
		cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"PATH=/usr/bin:/bin"})
		if err != nil {
			t.Fatalf("real cpython --copies launch failed: %v", err)
		}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "REAL_CPYTHON_COPIES_OK") {
			t.Fatalf("real cpython --copies bwrap run failed: %v\n%s", err, out)
		}
	})
}
