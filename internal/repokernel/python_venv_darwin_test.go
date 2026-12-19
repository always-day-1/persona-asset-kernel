//go:build darwin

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

func TestDarwinPythonVenvRejectsWriteDirOverlap(t *testing.T) {
	ctrlDir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}
	venvDir, basePrefix := makeValidTestVenv(t, realBase)
	venvSubDir := filepath.Join(venvDir, "sub")
	if err := os.MkdirAll(venvSubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	venvRegFile := filepath.Join(venvDir, "pyvenv.cfg")
	if err := os.WriteFile(venvRegFile, []byte("home = "+filepath.Join(basePrefix, "bin")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := repoTestConfig(ctrlDir)
	cfg.Gates.PythonVenv = venvDir
	k := New(cfg, nil)
	requireSandboxBinary(t, k)

	work := t.TempDir()
	cases := []struct {
		name   string
		work   string
		mounts []llm.AgentMount
	}{
		{
			name: "realWork encloses venvDir",
			work: realBase,
		},
		{
			name: "realWork equals venvDir",
			work: venvDir,
		},
		{
			name: "writable mount encloses venvDir",
			work: work,
			mounts: []llm.AgentMount{
				{Source: realBase, Target: "/tmp", Writable: true},
			},
		},
		{
			name: "writable mount inside venvDir (bidirectional)",
			work: work,
			mounts: []llm.AgentMount{
				{Source: venvSubDir, Target: "/tmp", Writable: true},
			},
		},
		{
			name: "writable mount equals basePrefix",
			work: work,
			mounts: []llm.AgentMount{
				{Source: basePrefix, Target: "/tmp", Writable: true},
			},
		},
		{
			name: "writable file inside venvDir",
			work: work,
			mounts: []llm.AgentMount{
				{Source: venvRegFile, Target: "/tmp/venv-file", Writable: true},
			},
		},
		{
			name: "writable file inside basePrefix",
			work: work,
			mounts: []llm.AgentMount{
				{Source: filepath.Join(basePrefix, "bin", "python3.12"), Target: "/tmp/base-file", Writable: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := k.AgentLauncher(tc.work, "")(context.Background(), tc.mounts, []string{"/bin/true"}, nil); err == nil || !strings.Contains(err.Error(), "SANDBOX_FAILED") {
				t.Fatalf("%s: expected SANDBOX_FAILED, got %v", tc.name, err)
			}
		})
	}
}

func TestDarwinAgentSettingsUnderKernelConfigDirRemainsReadable(t *testing.T) {
	base, err := os.MkdirTemp("/private/tmp", "ak-rk-settings-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(realBase, "work")
	fakeHome := filepath.Join(realBase, "home")
	akCfgDir := filepath.Join(fakeHome, ".config", "persona-asset-kernel")
	sandboxHome := filepath.Join(realBase, "sbhome")
	sandboxTmp := filepath.Join(realBase, "sbtmp")
	for _, d := range []string{workDir, akCfgDir, sandboxHome, sandboxTmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	agentSettingsFile := filepath.Join(akCfgDir, "agent-settings.json")
	if err := os.WriteFile(agentSettingsFile, []byte(`{"sandbox_settings":"SETTINGS_OK"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	siblingConfigFile := filepath.Join(akCfgDir, "config.yaml")
	if err := os.WriteFile(siblingConfigFile, []byte("secret: KERNEL_CONFIG_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", fakeHome)
	k := New(repoTestConfig(workDir), nil)
	requireSandboxBinary(t, k)
	launch := k.AgentLauncher(workDir, "")

	baseMounts := []llm.AgentMount{
		{Source: sandboxHome, Target: "/home/agent", Writable: true},
		{Source: sandboxTmp, Target: "/tmp", Writable: true},
	}
	extractProfile := func(cmd *exec.Cmd) string {
		t.Helper()
		for i := 0; i+1 < len(cmd.Args); i++ {
			if cmd.Args[i] == "-p" {
				return cmd.Args[i+1]
			}
		}
		t.Fatalf("sandbox-exec args missing -p profile: %v", cmd.Args)
		return ""
	}
	akDeny := `(deny file-read* file-write* file-read-metadata file-test-existence (subpath "` + akCfgDir + `"))`
	allowFor := func(p string) string {
		return `(allow file-read* file-read-metadata file-test-existence (literal "` + p + `"))`
	}
	afterAKDeny := func(prof string) string {
		t.Helper()
		idx := strings.Index(prof, akDeny)
		if idx < 0 {
			t.Fatalf("profile missing ~/.config/persona-asset-kernel deny %s", akDeny)
		}
		return prof[idx+len(akDeny):]
	}

	// 1. Legitimate read-only regular file at llm.AgentSettingsTarget stays
	//    readable (never writable!) under real sandbox-exec while sibling
	//    config.yaml remains denied (EPERM).
	script := `set -eu
test "$(cat "$SETTINGS_FILE")" = '{"sandbox_settings":"SETTINGS_OK"}'
if (echo bad >> "$SETTINGS_FILE") 2>/dev/null; then
  echo settings-writable
  exit 1
fi
if cat "$SIBLING_CFG" >/dev/null 2>&1; then
  echo sibling-leaked
  exit 1
fi
echo AGENT_SETTINGS_SCOPED_OK
`
	cmd, err := launch(
		context.Background(),
		append(append([]llm.AgentMount(nil), baseMounts...),
			llm.AgentMount{Source: agentSettingsFile, Target: llm.AgentSettingsTarget, Writable: false},
			llm.AgentMount{Source: siblingConfigFile, Target: "/etc/agent/other.yaml", Writable: false},
		),
		[]string{"/bin/bash", "-c", script},
		[]string{
			"HOME=/home/agent",
			"SETTINGS_FILE=" + agentSettingsFile,
			"SIBLING_CFG=" + siblingConfigFile,
		},
	)
	if err != nil {
		t.Fatalf("AgentLauncher with AgentSettingsTarget failed: %v", err)
	}
	tail := afterAKDeny(extractProfile(cmd))
	if !strings.Contains(tail, allowFor(agentSettingsFile)) {
		t.Fatalf("missing post-deny literal read exception for %s:\n%s", agentSettingsFile, tail)
	}
	if strings.Contains(tail, allowFor(siblingConfigFile)) {
		t.Fatalf("sibling config.yaml unexpectedly received post-deny exception:\n%s", tail)
	}
	out, runErr := cmd.CombinedOutput()
	if runErr != nil || !strings.Contains(string(out), "AGENT_SETTINGS_SCOPED_OK") {
		t.Fatalf("sandbox-exec AgentSettingsTarget check failed: %v\n%s", runErr, out)
	}

	// 2. Writable mount at llm.AgentSettingsTarget MUST NOT receive the exception.
	cmdWritable, err := launch(
		context.Background(),
		append(append([]llm.AgentMount(nil), baseMounts...),
			llm.AgentMount{Source: agentSettingsFile, Target: llm.AgentSettingsTarget, Writable: true},
		),
		[]string{"/bin/true"},
		[]string{"HOME=/home/agent"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if tail := afterAKDeny(extractProfile(cmdWritable)); strings.Contains(tail, allowFor(agentSettingsFile)) {
		t.Fatalf("writable AgentSettingsTarget received post-deny exception:\n%s", tail)
	}

	// 3. Wrong target MUST NOT receive the exception.
	cmdWrongTarget, err := launch(
		context.Background(),
		append(append([]llm.AgentMount(nil), baseMounts...),
			llm.AgentMount{Source: agentSettingsFile, Target: "/etc/agent/wrong.json", Writable: false},
		),
		[]string{"/bin/true"},
		[]string{"HOME=/home/agent"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if tail := afterAKDeny(extractProfile(cmdWrongTarget)); strings.Contains(tail, allowFor(agentSettingsFile)) {
		t.Fatalf("wrong target received post-deny exception:\n%s", tail)
	}
}

func TestDarwinPythonVenvVirtualEnvPreservedWithMatchingMountPrefix(t *testing.T) {
	ctrlDir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}
	venvDir, _ := makeValidTestVenv(t, realBase)
	otherDir := filepath.Join(realBase, "other-ro")
	if err := os.MkdirAll(otherDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := repoTestConfig(ctrlDir)
	cfg.Gates.PythonVenv = venvDir
	// Also register an extra_ro_mount on sandboxPythonVenv to verify it is not
	// overwritten by python_venv's sbPathMap entry.
	cfg.Gates.ExtraROMounts = map[string]string{
		sandboxPythonVenv: otherDir,
	}
	k := New(cfg, nil)
	requireSandboxBinary(t, k)

	work := t.TempDir()
	// Pass a caller mount whose virtual target matches a prefix of venvDir
	// (filepath.Dir(venvDir)) -> translateEnvEntry would corrupt VIRTUAL_ENV if
	// VIRTUAL_ENV were appended before env translation.
	mounts := []llm.AgentMount{
		{Source: otherDir, Target: filepath.Dir(venvDir), Writable: false},
	}
	cmd, err := k.AgentLauncher(work, "")(
		context.Background(),
		mounts,
		[]string{"/bin/sh", "-c", "printf '%s' \"$VIRTUAL_ENV\""},
		[]string{"PATH=/usr/bin:/bin"},
	)
	if err != nil {
		t.Fatalf("AgentLauncher failed: %v", err)
	}
	foundVirtualEnv := ""
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, "VIRTUAL_ENV=") {
			foundVirtualEnv = strings.TrimPrefix(e, "VIRTUAL_ENV=")
		}
	}
	if foundVirtualEnv != venvDir {
		t.Fatalf("VIRTUAL_ENV was corrupted to %q, want %q", foundVirtualEnv, venvDir)
	}
	// Verify extra_ro_mounts mapping for sandboxPythonVenv stays mapped to otherDir.
	cmdArgCheck, err := k.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/echo", sandboxPythonVenv + "/marker"},
		[]string{"PATH=/usr/bin:/bin"},
	)
	if err != nil {
		t.Fatal(err)
	}
	wantTranslated := filepath.Join(otherDir, "marker")
	if got := cmdArgCheck.Args[len(cmdArgCheck.Args)-1]; got != wantTranslated {
		t.Fatalf("extra_ro_mounts mapping for %s was clobbered: got %q, want %q", sandboxPythonVenv, got, wantTranslated)
	}
	// Verify fallback mapping /runtime/python-venv translates to venvDir when
	// /opt/python/venv is already occupied by extra_ro_mounts.
	cmdFallbackCheck, err := k.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/echo", sandboxPythonVenvFallback + "/bin/python3"},
		[]string{"PATH=/usr/bin:/bin"},
	)
	if err != nil {
		t.Fatal(err)
	}
	wantFallback := filepath.Join(venvDir, "bin", "python3")
	if got := cmdFallbackCheck.Args[len(cmdFallbackCheck.Args)-1]; got != wantFallback {
		t.Fatalf("fallback mapping for %s did not resolve to venvDir: got %q, want %q", sandboxPythonVenvFallback, got, wantFallback)
	}

	// Prefix-overlapping extra_ro_mounts (e.g. /opt/python) must also preserve
	// the parent mapping and fall back to /runtime/python-venv.
	cfgPrefix := repoTestConfig(ctrlDir)
	cfgPrefix.Gates.PythonVenv = venvDir
	cfgPrefix.Gates.ExtraROMounts = map[string]string{
		"/opt/python": otherDir,
	}
	kPrefix := New(cfgPrefix, nil)
	cmdParentCheck, err := kPrefix.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/echo", sandboxPythonVenv + "/marker"},
		[]string{"PATH=/usr/bin:/bin"},
	)
	if err != nil {
		t.Fatal(err)
	}
	wantParent := filepath.Join(otherDir, "venv", "marker")
	if got := cmdParentCheck.Args[len(cmdParentCheck.Args)-1]; got != wantParent {
		t.Fatalf("prefix-overlapping extra_ro_mounts /opt/python was clobbered: got %q, want %q", got, wantParent)
	}
}

func TestDarwinPythonVenvRejectsXcodeLayoutBeforeSandboxLaunch(t *testing.T) {
	// Verify helper classification of unsupported /Applications (Xcode.app) paths
	// vs supported macOS Python installations.
	for _, unsupported := range []string{
		"/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
		"/applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9",
	} {
		if !isUnsupportedXcodePythonPath(unsupported) {
			t.Fatalf("expected %q to be classified as unsupported Xcode path", unsupported)
		}
	}
	for _, supported := range []string{
		"/opt/homebrew/Cellar/python-3.14/3.14.7/Frameworks/Python.framework/Versions/3.14/bin/python3.14",
		"/Library/Frameworks/Python.framework/Versions/3.12/bin/python3.12",
		"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9",
	} {
		if isUnsupportedXcodePythonPath(supported) {
			t.Fatalf("expected %q to be classified as supported macOS Python path", supported)
		}
	}

	ctrlDir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}

	appsDir := filepath.Join(realBase, "Applications")
	xcodeRoot := filepath.Join(appsDir, "Xcode.app", "Contents", "Developer")
	xcodeUsrBin := filepath.Join(xcodeRoot, "usr", "bin")
	xcodeFwVer := filepath.Join(xcodeRoot, "Library", "Frameworks", "Python3.framework", "Versions", "3.9")
	xcodeFwBin := filepath.Join(xcodeFwVer, "bin")
	for _, d := range []string{xcodeUsrBin, xcodeFwBin, filepath.Join(xcodeFwVer, "lib", "python3.9")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(xcodeFwBin, "python3.9"), []byte("#!/bin/sh\necho xcode\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9", filepath.Join(xcodeUsrBin, "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(appsDir, 0o775); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(appsDir, 0o755) })

	xcodeVenv := filepath.Join(realBase, "xcode-venv")
	if err := os.MkdirAll(filepath.Join(xcodeVenv, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(xcodeUsrBin, "python3"), filepath.Join(xcodeVenv, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xcodeVenv, "pyvenv.cfg"), []byte("home = "+xcodeUsrBin+"\nversion = 3.9.6\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := repoTestConfig(ctrlDir)
	cfg.Gates.PythonVenv = xcodeVenv
	k := New(cfg, nil)
	requireSandboxBinary(t, k)
	if k.HasPythonVenvConfigured() {
		t.Fatal("HasPythonVenvConfigured() must be false for Xcode layout under 0775 Applications")
	}

	work := t.TempDir()
	cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/true"}, nil)
	if err == nil {
		t.Fatalf("expected SANDBOX_FAILED for Xcode layout, got cmd=%v", cmd.Args)
	}
	if !strings.Contains(err.Error(), "SANDBOX_FAILED") || !strings.Contains(err.Error(), "traverses group- or world-writable directory") {
		t.Fatalf("unexpected Xcode layout launch error: %v", err)
	}
}
