//go:build linux || darwin

package repokernel

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func isUnsupportedXcodePythonPath(p string) bool {
	if runtime.GOOS != "darwin" || p == "" {
		return false
	}
	lower := strings.ToLower(filepath.Clean(p))
	return lower == "/applications" || strings.HasPrefix(lower, "/applications/")
}

func resolvedPythonExecutableAndBase(py string) (realExec, realBase string, ok bool) {
	// Query os.path.realpath(sys.executable) and os.path.realpath(sys.base_prefix)
	// so Apple's /usr/bin/python3 xcrun shim reports whether it delegates into
	// /Applications/Xcode.app or /Library/Developer/CommandLineTools, and broken
	// or unconfigured shims are rejected cleanly.
	out, err := exec.Command(py, "-c", "import os, sys; print(os.path.realpath(sys.executable)); print(os.path.realpath(sys.base_prefix))").Output()
	if err != nil {
		return "", "", false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return "", "", false
	}
	realExec = strings.TrimSpace(lines[0])
	realBase = strings.TrimSpace(lines[1])
	return realExec, realBase, realExec != "" && realBase != ""
}

func parsePython3MinorInt(s string) (int, bool) {
	if len(s) == 0 || len(s) > 3 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

func darwinVersionedPythonCandidates(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type verCand struct {
		minor int
		path  string
	}
	var found []verCand
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "python3.") {
			continue
		}
		minor, ok := parsePython3MinorInt(strings.TrimPrefix(name, "python3."))
		if !ok {
			continue
		}
		found = append(found, verCand{minor: minor, path: filepath.Join(dir, name)})
	}
	slices.SortFunc(found, func(a, b verCand) int {
		if a.minor != b.minor {
			return b.minor - a.minor
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, 0, len(found))
	for _, f := range found {
		out = append(out, f.path)
	}
	return out
}

func darwinFrameworkPythonCandidates() []string {
	const versionsDir = "/Library/Frameworks/Python.framework/Versions"
	entries, err := os.ReadDir(versionsDir)
	if err != nil {
		return nil
	}
	type verCand struct {
		minor int
		path  string
	}
	var found []verCand
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "3.") {
			continue
		}
		minor, ok := parsePython3MinorInt(strings.TrimPrefix(name, "3."))
		if !ok {
			continue
		}
		found = append(found, verCand{minor: minor, path: filepath.Join(versionsDir, name, "bin", "python3")})
	}
	slices.SortFunc(found, func(a, b verCand) int {
		if a.minor != b.minor {
			return b.minor - a.minor
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]string, 0, len(found))
	for _, f := range found {
		out = append(out, f.path)
	}
	return out
}

// findHostPythonForVenv picks a real, explicitly supported host python3
// executable suitable for creating a clean `python3 -m venv --without-pip`.
// On Linux it prefers /usr/bin/python3 (avoiding user-HOME wrapper symlinks
// outside the bwrap mount namespace). On Darwin it prefers explicitly supported
// installs (Homebrew, Python.org framework, /usr/local, CommandLineTools) and
// skips any interpreter (such as /usr/bin/python3 when xcode-select points to
// Xcode.app) whose resolved executable traverses group-writable /Applications.
func findHostPythonForVenv(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		if _, err := os.Stat("/usr/bin/python3"); err == nil {
			return "/usr/bin/python3"
		}
		p, err := exec.LookPath("python3")
		if err != nil {
			t.Skip("python3 unavailable on host")
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return real
		}
		return p
	}

	var candidates []string
	add := func(paths ...string) {
		for _, p := range paths {
			if p == "" || slices.Contains(candidates, p) {
				continue
			}
			candidates = append(candidates, p)
		}
	}
	add("/opt/homebrew/bin/python3")
	add(darwinVersionedPythonCandidates("/opt/homebrew/bin")...)
	add(darwinFrameworkPythonCandidates()...)
	add("/usr/local/bin/python3")
	add(darwinVersionedPythonCandidates("/usr/local/bin")...)
	add("/Library/Developer/CommandLineTools/usr/bin/python3")
	if p, err := exec.LookPath("python3"); err == nil {
		add(p)
	}
	add("/usr/bin/python3")

	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		realExec, realBase, ok := resolvedPythonExecutableAndBase(cand)
		if !ok || isUnsupportedXcodePythonPath(realExec) || isUnsupportedXcodePythonPath(realBase) {
			continue
		}
		return cand
	}
	t.Skip("no supported host python3 available outside unsupported /Applications (Xcode.app) layout")
	return ""
}

func requireSandboxBinary(t *testing.T, k *Kernel) {
	t.Helper()
	if runtime.GOOS == "linux" {
		if _, err := k.executable("bwrap"); err != nil {
			t.Skip(err)
		}
		return
	}
	if _, err := k.executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
}

func assertNoPythonVenvLeakInCmd(t *testing.T, cmd *exec.Cmd, realVenv string) {
	t.Helper()
	forbiddenEnvPrefixes := []string{
		"VIRTUAL_ENV=",
		"PYTHONNOUSERSITE=",
		"PYTHONDONTWRITEBYTECODE=",
		"PIP_NO_INDEX=",
		"PIP_DISABLE_PIP_VERSION_CHECK=",
		"PIP_CONFIG_FILE=",
		"PIP_NO_CACHE_DIR=",
	}
	for _, entry := range cmd.Env {
		for _, pref := range forbiddenEnvPrefixes {
			if strings.HasPrefix(entry, pref) {
				t.Fatalf("unexpected python_venv env %q in sandbox", entry)
			}
		}
		if strings.HasPrefix(entry, "PATH=") {
			val := strings.TrimPrefix(entry, "PATH=")
			if strings.Contains(val, sandboxPythonVenv) || (realVenv != "" && strings.Contains(val, realVenv)) {
				t.Fatalf("unexpected python_venv bin in PATH: %q", entry)
			}
		}
	}
	if runtime.GOOS == "darwin" {
		if len(cmd.Args) < 3 || cmd.Args[1] != "-p" {
			t.Fatalf("unexpected sandbox-exec args: %v", cmd.Args)
		}
		profile := cmd.Args[2]
		if realVenv != "" && strings.Contains(profile, realVenv) {
			t.Fatalf("Darwin Seatbelt profile unexpectedly referenced venv %q", realVenv)
		}
	} else {
		if slices.Contains(cmd.Args, sandboxPythonVenv) || slices.Contains(cmd.Args, sandboxPythonVenvFallback) || (realVenv != "" && slices.Contains(cmd.Args, realVenv)) {
			t.Fatalf("Linux bwrap args unexpectedly mounted venv: %v", cmd.Args)
		}
	}
}

func TestAgentSandboxMountsPythonVenvReadOnlyOffline(t *testing.T) {
	pyHost := findHostPythonForVenv(t)
	t.Logf("using supported host python3: %s", pyHost)
	dir := initTempGitGoRepo(t, "")
	realCtrl, err := canonicalDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Deterministic fake HOME with real credential and pip config/cache canary files.
	fakeHome := t.TempDir()
	realFakeHome, err := canonicalDir(fakeHome)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", realFakeHome)
	homeCanaries := []string{
		".ssh/id_rsa",
		".netrc",
		".pypirc",
		".pip/pip.conf",
		".config/pip/pip.conf",
		".cache/pip/canary.whl",
	}
	if runtime.GOOS == "darwin" {
		homeCanaries = append(homeCanaries,
			"Library/Application Support/pip/pip.conf",
			"Library/Caches/pip/canary.whl",
		)
	}
	for _, rel := range homeCanaries {
		full := filepath.Join(realFakeHome, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("HOST_SECRET_CANARY\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	venvBase := t.TempDir()
	venvDir := filepath.Join(venvBase, "venv")
	mkVenv := exec.Command(pyHost, "-m", "venv", "--without-pip", venvDir)
	if out, err := mkVenv.CombinedOutput(); err != nil {
		t.Fatalf("create real python venv with %s: %v\n%s", pyHost, err, out)
	}
	realVenv, err := canonicalDir(venvDir)
	if err != nil {
		t.Fatal(err)
	}

	// Install a custom canary module inside the venv's site-packages AND a venv pip.conf canary.
	siteMatches, err := filepath.Glob(filepath.Join(realVenv, "lib", "python*", "site-packages"))
	if err != nil || len(siteMatches) == 0 {
		t.Fatalf("failed to locate site-packages under %s: matches=%v err=%v", realVenv, siteMatches, err)
	}
	canaryPath := filepath.Join(siteMatches[0], "ak_venv_canary.py")
	if err := os.WriteFile(canaryPath, []byte("CANARY_VALUE = 'ak-offline-venv-ok'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip.conf", ".pypirc", ".netrc"} {
		if err := os.WriteFile(filepath.Join(realVenv, name), []byte("VENV_SECRET_CANARY\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := repoTestConfig(dir)
	cfg.Gates.PythonVenv = venvDir
	if err := cfg.Gates.ValidateRuntimes(cfg.Domains.ControlledPaths); err != nil {
		t.Fatalf("ValidateRuntimes rejected genuine python venv: %v", err)
	}
	k := New(cfg, nil)
	requireSandboxBinary(t, k)
	if !k.HasPythonVenvConfigured() {
		t.Fatal("expected HasPythonVenvConfigured()=true")
	}

	// A same-UID control Unix socket outside the session (the shape of l1.sock)
	// must stay unreachable inside the sandbox even though v0.3.14 shares the
	// host network.
	ctlBase := ""
	if runtime.GOOS == "darwin" {
		ctlBase = "/private/tmp"
	}
	ctlDir, err := os.MkdirTemp(ctlBase, "ak-pyctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(ctlDir) })
	ctlSock := filepath.Join(ctlDir, "l1.sock")
	ctlLn, err := net.Listen("unix", ctlSock)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ctlLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ctl-forbidden"))
	}))
	defer ctlLn.Close()

	work := t.TempDir()
	realWork, err := canonicalDir(work)
	if err != nil {
		t.Fatal(err)
	}

	wantVenv := sandboxPythonVenv
	if runtime.GOOS == "darwin" {
		wantVenv = realVenv
	}

	script := `set -eu
test "$(command -v python3)" = "$WANT_VENV/bin/python3"
test "$VIRTUAL_ENV" = "$WANT_VENV"
test "$PYTHONNOUSERSITE" = "1"
test "$PYTHONDONTWRITEBYTECODE" = "1"
test "$PIP_NO_INDEX" = "1"
test "$PIP_DISABLE_PIP_VERSION_CHECK" = "1"
test "$PIP_CONFIG_FILE" = "/dev/null"
test "$PIP_NO_CACHE_DIR" = "1"

python3 - <<'PY'
import os, socket, sys
import ak_venv_canary

assert ak_venv_canary.CANARY_VALUE == "ak-offline-venv-ok", ak_venv_canary.CANARY_VALUE
want = os.path.realpath(os.environ["WANT_VENV"])
got = os.path.realpath(sys.prefix)
assert got == want, f"sys.prefix={got!r} != {want!r}"
assert os.path.realpath(ak_venv_canary.__file__).startswith(want + os.sep), ak_venv_canary.__file__

# 1. Writing into the mounted venv must fail (read-only mount / Seatbelt EPERM).
for target in (os.path.join(want, "tamper.txt"), os.path.join(want, "bin", "tamper.txt")):
    try:
        with open(target, "w") as f:
            f.write("escape")
        raise AssertionError(f"venv unexpectedly writable: {target}")
    except OSError:
        pass

# 2. Venv-level pip.conf, .pypirc, and .netrc must be masked (/dev/null on Linux) or denied (Darwin).
for name in ("pip.conf", ".pypirc", ".netrc"):
    p = os.path.join(want, name)
    try:
        with open(p, "r") as f:
            data = f.read()
        assert data == "", f"venv {name} leaked secret content: {data!r}"
    except OSError:
        pass

# 3. Same-UID control Unix socket outside the session (e.g. l1.sock) must stay unreachable.
ctl_sock = os.environ["CTL_SOCK"]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.settimeout(1.0)
    s.connect(ctl_sock)
    raise AssertionError(f"control socket unexpectedly reachable: {ctl_sock}")
except OSError:
    pass
finally:
    s.close()

# 4. Controlled workspace outside work copy must stay unreadable.
ctrl_file = os.path.join(os.environ["CONTROLLED"], "go.mod")
try:
    with open(ctrl_file, "r") as f:
        f.read()
    raise AssertionError(f"controlled workspace readable: {ctrl_file}")
except OSError:
    pass

# 5. Every host credential & pip canary file under fake HOME must stay inaccessible.
host_home = os.environ["HOSTHOME"]
canaries = os.environ["HOME_CANARIES"].split("|")
assert len(canaries) >= 6, canaries
for rel in canaries:
    p = os.path.join(host_home, rel)
    try:
        with open(p, "r") as f:
            data = f.read()
        raise AssertionError(f"host canary unexpectedly readable: {p} ({data!r})")
    except OSError:
        pass

# 6. Work copy must remain writable.
with open("work_write_ok.txt", "w") as f:
    f.write("ok\n")

print("PYTHON_VENV_SANDBOX_VERIFIED")
PY
`
	cmd, err := k.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/bash", "-c", script},
		[]string{
			"PATH=/usr/bin:/bin",
			"WANT_VENV=" + wantVenv,
			"CTL_SOCK=" + ctlSock,
			"CONTROLLED=" + realCtrl,
			"HOSTHOME=" + realFakeHome,
			"HOME_CANARIES=" + strings.Join(homeCanaries, "|"),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PYTHON_VENV_SANDBOX_VERIFIED") {
		t.Fatalf("python_venv sandbox check failed (%s): %v\n%s", runtime.GOOS, err, out)
	}
	for _, rel := range []string{"tamper.txt", filepath.Join("bin", "tamper.txt")} {
		if _, err := os.Stat(filepath.Join(realVenv, rel)); !os.IsNotExist(err) {
			t.Fatalf("tamper file %s appeared inside host venv", rel)
		}
	}
	if data, err := os.ReadFile(filepath.Join(realWork, "work_write_ok.txt")); err != nil || string(data) != "ok\n" {
		t.Fatalf("work copy write missing: %v %q", err, string(data))
	}

	// Read-only research sandboxes must NEVER mount python_venv or set python_venv env vars.
	roCmd, err := k.ReadOnlyAgentLauncher(work, "")(context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPythonVenvLeakInCmd(t, roCmd, realVenv)

	// Unconfigured kernel must not inject python_venv env vars or mounts.
	plainCfg := repoTestConfig(dir)
	plainKernel := New(plainCfg, nil)
	if plainKernel.HasPythonVenvConfigured() {
		t.Fatal("unconfigured kernel reported HasPythonVenvConfigured()=true")
	}
	plainCmd, err := plainKernel.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertNoPythonVenvLeakInCmd(t, plainCmd, realVenv)
}

func TestAgentSandboxMountsPythonVenvWithCustomBasePrefixReadOnly(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}

	// Build a standalone custom Python prefix outside /usr, /bin, and venvDir
	// with genuine lib/python3.12 stdlib layout and a sensitive pip.conf canary.
	customPrefix := filepath.Join(realBase, "custom-python-312")
	if err := os.MkdirAll(filepath.Join(customPrefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(customPrefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPy := filepath.Join(customPrefix, "bin", "python3.12")
	if err := os.WriteFile(customPy, []byte("#!/bin/sh\necho custom-base-py-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customPrefix, "lib", "python3.12", "marker.txt"), []byte("stdlib-marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip.conf", ".pypirc", ".netrc"} {
		if err := os.WriteFile(filepath.Join(customPrefix, name), []byte("BASE_PREFIX_SECRET\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	venvDir := filepath.Join(realBase, "venv")
	if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(customPy, filepath.Join(venvDir, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte("home = "+filepath.Join(customPrefix, "bin")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip.conf", ".pypirc", ".netrc"} {
		if err := os.WriteFile(filepath.Join(venvDir, name), []byte("VENV_PREFIX_SECRET\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := repoTestConfig(dir)
	cfg.Gates.PythonVenv = venvDir
	pyInfo, err := cfg.Gates.PythonRuntime(cfg.Domains.ControlledPaths)
	if err != nil || pyInfo.VenvDir != venvDir || pyInfo.BasePrefix != customPrefix || pyInfo.RealPython != customPy {
		t.Fatalf("PythonRuntime = (%+v, %v), want venv=%q base=%q py=%q", pyInfo, err, venvDir, customPrefix, customPy)
	}
	k := New(cfg, nil)
	requireSandboxBinary(t, k)

	work := t.TempDir()
	script := `set -eu
test "$(python3)" = "custom-base-py-ok"
test "$(cat "$BASE_PREFIX/lib/python3.12/marker.txt")" = "stdlib-marker"
if (echo x > "$BASE_PREFIX/lib/python3.12/tamper") 2>/dev/null; then
  echo base-writable
  exit 1
fi
if (echo x > "$VIRTUAL_ENV/tamper") 2>/dev/null; then
  echo venv-writable
  exit 1
fi
for secret in pip.conf .pypirc .netrc; do
  if content="$(cat "$BASE_PREFIX/$secret" 2>/dev/null)" && [ -n "$content" ]; then
    echo "base-$secret-leaked: $content"
    exit 1
  fi
  if content="$(cat "$VIRTUAL_ENV/$secret" 2>/dev/null)" && [ -n "$content" ]; then
    echo "venv-$secret-leaked: $content"
    exit 1
  fi
done
echo CUSTOM_BASE_PREFIX_VERIFIED
`
	cmd, err := k.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/bash", "-c", script},
		[]string{"PATH=/usr/bin:/bin", "BASE_PREFIX=" + customPrefix},
	)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "CUSTOM_BASE_PREFIX_VERIFIED") {
		t.Fatalf("custom basePrefix sandbox check failed (%s): %v\n%s", runtime.GOOS, err, out)
	}
	if _, err := os.Stat(filepath.Join(customPrefix, "lib", "python3.12", "tamper")); !os.IsNotExist(err) {
		t.Fatal("tamper file appeared in host custom basePrefix")
	}
	if _, err := os.Stat(filepath.Join(venvDir, "tamper")); !os.IsNotExist(err) {
		t.Fatal("tamper file appeared in host venvDir")
	}
}

func TestAgentSandboxMountsPythonVenvCopiesWithCustomBasePrefix(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	realBase, err := canonicalDir(base)
	if err != nil {
		t.Fatal(err)
	}

	// Build a custom non-/usr base interpreter prefix (lib/python3.12) and a
	// `--copies` virtualenv whose bin/python3 is a regular executable file inside
	// venvDir (NOT a symlink) while pyvenv.cfg `home = <customPrefix>/bin` points
	// to the custom base interpreter prefix.
	customPrefix := filepath.Join(realBase, "custom-copies-base")
	if err := os.MkdirAll(filepath.Join(customPrefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(customPrefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customPrefix, "lib", "python3.12", "copies_stdlib.txt"), []byte("copies-base-stdlib-ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip.conf", ".pypirc", ".netrc"} {
		if err := os.WriteFile(filepath.Join(customPrefix, name), []byte("COPIES_BASE_SECRET\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	venvDir := filepath.Join(realBase, "copies-venv")
	if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Regular executable copy (simulating `python3 -m venv --copies`) that reads
	// from the base prefix derived via pyvenv.cfg `home = ...`.
	copiesPy := filepath.Join(venvDir, "bin", "python3")
	pyBody := "#!/bin/sh\ncat \"" + filepath.Join(customPrefix, "lib", "python3.12", "copies_stdlib.txt") + "\"\n"
	if err := os.WriteFile(copiesPy, []byte(pyBody), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte("home = "+filepath.Join(customPrefix, "bin")+"\ninclude-system-site-packages = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pip.conf", ".pypirc", ".netrc"} {
		if err := os.WriteFile(filepath.Join(venvDir, name), []byte("COPIES_VENV_SECRET\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := repoTestConfig(dir)
	cfg.Gates.PythonVenv = venvDir
	pyInfo, err := cfg.Gates.PythonRuntime(cfg.Domains.ControlledPaths)
	if err != nil || pyInfo.VenvDir != venvDir || pyInfo.BasePrefix != customPrefix || pyInfo.RealPython != copiesPy {
		t.Fatalf("PythonRuntime(--copies) = (%+v, %v), want venv=%q base=%q py=%q", pyInfo, err, venvDir, customPrefix, copiesPy)
	}
	k := New(cfg, nil)
	requireSandboxBinary(t, k)

	work := t.TempDir()
	script := `set -eu
test "$(python3)" = "copies-base-stdlib-ok"
if (echo x > "$BASE_PREFIX/lib/python3.12/tamper") 2>/dev/null; then
  echo copies-base-writable
  exit 1
fi
if (echo x > "$VIRTUAL_ENV/tamper") 2>/dev/null; then
  echo copies-venv-writable
  exit 1
fi
for secret in pip.conf .pypirc .netrc; do
  if content="$(cat "$BASE_PREFIX/$secret" 2>/dev/null)" && [ -n "$content" ]; then
    echo "copies-base-$secret-leaked: $content"
    exit 1
  fi
  if content="$(cat "$VIRTUAL_ENV/$secret" 2>/dev/null)" && [ -n "$content" ]; then
    echo "copies-venv-$secret-leaked: $content"
    exit 1
  fi
done
echo COPIES_CUSTOM_BASE_VERIFIED
`
	cmd, err := k.AgentLauncher(work, "")(
		context.Background(),
		nil,
		[]string{"/bin/bash", "-c", script},
		[]string{"PATH=/usr/bin:/bin", "BASE_PREFIX=" + customPrefix},
	)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "COPIES_CUSTOM_BASE_VERIFIED") {
		t.Fatalf("--copies custom basePrefix sandbox check failed (%s): %v\n%s", runtime.GOOS, err, out)
	}
}

func makeValidTestVenv(t *testing.T, base string) (venvDir, customPrefix string) {
	t.Helper()
	customPrefix = filepath.Join(base, "py-prefix")
	if err := os.MkdirAll(filepath.Join(customPrefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(customPrefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	customPy := filepath.Join(customPrefix, "bin", "python3.12")
	if err := os.WriteFile(customPy, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	venvDir = filepath.Join(base, "venv")
	if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(customPy, filepath.Join(venvDir, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	return venvDir, customPrefix
}

func TestAgentLauncherFailsClosedOnPythonVenvLaunchTimeTamper(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, ctrlDir, venvDir, basePrefix string, k *Kernel)
	}{
		{
			name: "venv deleted after config validation",
			tamper: func(t *testing.T, _, venvDir, _ string, _ *Kernel) {
				if err := os.RemoveAll(venvDir); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "venv chmodded world-writable",
			tamper: func(t *testing.T, _, venvDir, _ string, _ *Kernel) {
				if err := os.Chmod(venvDir, 0o777); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "venv swapped to symlink into controlled_paths",
			tamper: func(t *testing.T, ctrlDir, venvDir, _ string, _ *Kernel) {
				ctrlVenv := filepath.Join(ctrlDir, "swapped-venv")
				if err := os.MkdirAll(filepath.Join(ctrlVenv, "bin"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(ctrlVenv, "bin", "python3"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.RemoveAll(venvDir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(ctrlVenv, venvDir); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "bin/python3 swapped to symlink into controlled_paths",
			tamper: func(t *testing.T, ctrlDir, venvDir, _ string, _ *Kernel) {
				ctrlPy := filepath.Join(ctrlDir, "evil-py")
				if err := os.WriteFile(ctrlPy, []byte("#!/bin/sh\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				pyPath := filepath.Join(venvDir, "bin", "python3")
				if err := os.Remove(pyPath); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(ctrlPy, pyPath); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "basePrefix chmodded world-writable",
			tamper: func(t *testing.T, _, _, basePrefix string, _ *Kernel) {
				if err := os.Chmod(basePrefix, 0o777); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "pip.conf inside venv replaced with directory",
			tamper: func(t *testing.T, _, venvDir, _ string, _ *Kernel) {
				if err := os.MkdirAll(filepath.Join(venvDir, "pip.conf"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "whitespace-only python_venv fails closed",
			tamper: func(_ *testing.T, _, _, _ string, k *Kernel) {
				k.cfg.Gates.PythonVenv = "   "
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrlDir := initTempGitGoRepo(t, "")
			base := t.TempDir()
			realBase, err := canonicalDir(base)
			if err != nil {
				t.Fatal(err)
			}
			venvDir, basePrefix := makeValidTestVenv(t, realBase)
			cfg := repoTestConfig(ctrlDir)
			cfg.Gates.PythonVenv = venvDir
			if err := cfg.Gates.ValidateRuntimes(cfg.Domains.ControlledPaths); err != nil {
				t.Fatalf("initial ValidateRuntimes failed: %v", err)
			}
			k := New(cfg, nil)
			requireSandboxBinary(t, k)
			if !k.HasPythonVenvConfigured() {
				t.Fatal("expected HasPythonVenvConfigured()=true before tamper")
			}

			tc.tamper(t, ctrlDir, venvDir, basePrefix, k)

			work := t.TempDir()
			cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/true"}, nil)
			if err == nil {
				t.Fatalf("expected SANDBOX_FAILED after tamper (%s), got cmd=%v", tc.name, cmd.Args)
			}
			if !strings.Contains(err.Error(), "SANDBOX_FAILED") {
				t.Fatalf("expected SANDBOX_FAILED error prefix, got %v", err)
			}
		})
	}
}
