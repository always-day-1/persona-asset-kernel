//go:build darwin

package repokernel

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func TestDarwinSeatbeltSandboxIsolation(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	if _, err := k.executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	realCtrl, err := canonicalDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("host")) }))
	defer listener.Close()

	work := t.TempDir()
	realWork, err := canonicalDir(work)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	script := `set -u
echo ok > ./written
test -e "$CONTROLLED/go.mod" && echo controlled-exists
test -r "$CONTROLLED/go.mod" && echo controlled-readable
ls "$CONTROLLED" >/dev/null 2>&1 && echo controlled-listable
ls "$HOSTHOME" >/dev/null 2>&1 && echo home-listable
test -r "$HOSTHOME/.ssh" && echo ssh-readable
test -r /etc/hosts && echo hosts-readable
test -r /etc/resolv.conf && echo resolv-readable
ln ./written ./written_hl 2>/dev/null && echo file-link-allowed
cp -c ./written ./written_cl 2>/dev/null && echo file-clone-allowed
ps eww "$PPID" 2>/dev/null | grep -q "host-only" && echo parent-env-leaked
/usr/bin/pbpaste >/dev/null 2>&1 && echo pbpaste-allowed
/usr/bin/open -h >/dev/null 2>&1 && echo open-allowed
/bin/launchctl help >/dev/null 2>&1 && echo launchctl-allowed
/usr/bin/mdfind -count test >/dev/null 2>&1 && echo mdfind-allowed
/usr/bin/security find-generic-password -a test >/dev/null 2>&1 && echo security-allowed
/usr/bin/security dump-keychain >/dev/null 2>&1 && echo keychain-dumped
/usr/bin/osascript -e 'return 1' >/dev/null 2>&1 && echo osascript-allowed
(exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && echo loopback-open
(exec 3<>/dev/tcp/198.51.100.1/80) 2>/dev/null && echo internet-open
test -z "${SECRET-}" || echo env-leaked
exit 0`
	cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script},
		[]string{"CONTROLLED=" + realCtrl, "HOSTHOME=" + home, "PORT=" + strings.TrimPrefix(listener.Addr().String(), "127.0.0.1:")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cmd.Args, "--") {
		t.Fatalf("expected -- separator before wrapped command in sandbox-exec args: %v", cmd.Args)
	}
	t.Setenv("SECRET", "host-only")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("Darwin Seatbelt sandbox escaped: %v\n%s", err, out)
	}
	if data, err := os.ReadFile(filepath.Join(realWork, "written")); err != nil || string(data) != "ok\n" {
		t.Fatalf("work copy not writable: %v %q", err, string(data))
	}
}

func TestDarwinSeatbeltReadOnlyResearchRejectsWrites(t *testing.T) {
	parent := t.TempDir()
	realParent, err := canonicalDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	repoA := filepath.Join(realParent, "repoA")
	repoB := filepath.Join(realParent, "repoB")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoA, "go.mod"), []byte("module example.com/a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoB, "secret.go"), []byte("package secret\n"), 0o644)
	k := New(repoTestConfig(realParent), nil)
	if _, err := k.executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	script := `set -u
pwd >/dev/null || echo pwd-failed
cat go.mod >/dev/null || echo read-failed
test -e "$SIBLING/secret.go" && echo sibling-exists
stat "$SIBLING/secret.go" >/dev/null 2>&1 && echo sibling-stat
cat "$SIBLING/secret.go" >/dev/null 2>&1 && echo sibling-read
(echo tamper > ./tampered) 2>/dev/null && echo write-allowed
(echo tamper >> ./go.mod) 2>/dev/null && echo append-allowed
exit 0`
	cmd, err := k.ReadOnlyAgentLauncher(repoA, "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, []string{"SIBLING=" + repoB})
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("ReadOnly Seatbelt violated: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(repoA, "tampered")); !os.IsNotExist(err) {
		t.Fatal("read-only Seatbelt allowed creating a file")
	}
}

func TestDarwinSeatbeltProtectedOverlayAndBrowserReadOnly(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	runtimeBase := t.TempDir()
	browserDir := filepath.Join(runtimeBase, "browser")
	if err := os.MkdirAll(browserDir, 0o755); err != nil {
		t.Fatal(err)
	}
	browserBin := filepath.Join(browserDir, "chrome-headless-shell")
	if err := os.WriteFile(browserBin, []byte("#!/bin/sh\necho browser-ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := repoTestConfig(dir)
	cfg.Gates.BrowserBinary = browserBin
	k := New(cfg, nil)
	if _, err := k.executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	if !k.HasBrowserConfigured() {
		t.Fatal("expected HasBrowserConfigured()=true")
	}

	work := t.TempDir()
	secDir := filepath.Join(work, "sections")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	protFile := filepath.Join(secDir, "protected.md")
	editFile := filepath.Join(secDir, "editable.md")
	_ = os.WriteFile(protFile, []byte("immutable"), 0o600)
	_ = os.WriteFile(editFile, []byte("before"), 0o600)

	overlay := []llm.AgentMount{
		{Source: protFile, Target: "/work/sections/protected.md", Writable: false},
	}
	script := `set -e
test "$("$CHROME")" = "browser-ok"
(echo hacked > "$(dirname "$CHROME")/tamper") 2>/dev/null && echo browser-writable && exit 1 || true
(echo hacked > ./sections/protected.md) 2>/dev/null && echo prot-writable && exit 1 || true
(mv ./sections ./sections_moved) 2>/dev/null && echo rename-bypassed && exit 1 || true
(ln ./sections/protected.md ./sections/pwn_hl.md) 2>/dev/null && echo hardlink-bypassed && exit 1 || true
(cp -c ./sections/protected.md ./sections/pwn_cl.md) 2>/dev/null && echo clone-bypassed && exit 1 || true
echo after > ./sections/editable.md
`
	cmd, err := k.AgentLauncher(work, "")(context.Background(), overlay, []string{"/bin/bash", "-c", script}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Darwin Seatbelt overlay/browser check failed: %v\n%s", err, string(out))
	}
	if got, _ := os.ReadFile(protFile); string(got) != "immutable" {
		t.Fatalf("protected file mutated: %q", string(got))
	}
	if got, _ := os.ReadFile(editFile); strings.TrimSpace(string(got)) != "after" {
		t.Fatalf("editable file not updated: %q", string(got))
	}
}

func TestDarwinSeatbeltRelayAllowsOnlyPinnedLoopbackPort(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	if _, err := k.executable("sandbox-exec"); err != nil {
		t.Skip(err)
	}

	// Build a tiny helper binary that forwards to llm.RelayMain.
	helperDir, err := os.MkdirTemp("/private/tmp", "ak-relay-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(helperDir) })
	helperBin := filepath.Join(helperDir, "persona-asset-kernel")
	build := exec.Command("go", "build", "-o", helperBin, "../../cmd/persona-asset-kernel")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kernel binary: %v\n%s", err, string(out))
	}

	runDir := filepath.Join(helperDir, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(runDir, "llm.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(unixLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("relayed-ok"))
	}))
	defer unixLn.Close()

	forbiddenLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(forbiddenLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer forbiddenLn.Close()
	forbiddenPort := strings.TrimPrefix(forbiddenLn.Addr().String(), "127.0.0.1:")

	work := t.TempDir()
	mounts := []llm.AgentMount{
		{Source: helperBin, Target: "/opt/kernel/persona-asset-kernel"},
		{Source: runDir, Target: "/run/agent", Writable: true},
	}
	script := `set -u
echo "relay=$(curl -sS --max-time 3 "$ANTHROPIC_BASE_URL/v1/messages" || echo FAIL)"
echo "forbidden=$(curl -sS --max-time 2 "http://127.0.0.1:$FORBIDDEN_PORT/" 2>/dev/null || echo BLOCKED)"
`
	argv := []string{
		"/opt/kernel/persona-asset-kernel", llm.AgentRelayCommand,
		"--listen", "127.0.0.1:17080", "--socket", "/run/agent/llm.sock",
		"--", "/bin/bash", "-c", script,
	}
	env := []string{
		"ANTHROPIC_BASE_URL=http://127.0.0.1:17080",
		"FORBIDDEN_PORT=" + forbiddenPort,
	}
	cmd, err := k.AgentLauncher(work, "")(context.Background(), mounts, argv, env)
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("relay sandbox run failed: %v\n%s", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "relay=relayed-ok") {
		t.Fatalf("expected relay success, got:\n%s", text)
	}
	if !strings.Contains(text, "forbidden=BLOCKED") {
		t.Fatalf("expected forbidden host loopback port blocked, got:\n%s", text)
	}

	// Host-bound IPv4 relay (--no-relay): allows ONLY outbound IPv4 tcp4 to pinned port,
	// blocks IPv6 [::1]:<port> bind & connect, and ignores --socket after "--".
	hostLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(hostLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("host-relay-ok"))
	}))
	defer hostLn.Close()
	hostPort := strings.TrimPrefix(hostLn.Addr().String(), "127.0.0.1:")

	hostScript := `set -u
echo "host=$(curl -sS --max-time 3 "$ANTHROPIC_BASE_URL/v1/messages" || echo FAIL)"
echo "forbidden=$(curl -sS --max-time 2 "http://127.0.0.1:$FORBIDDEN_PORT/" 2>/dev/null || echo BLOCKED)"
python3 -c "import socket; s=socket.socket(socket.AF_INET6); s.bind(('::1', int('$HOST_PORT'))); print('v6bind=LEAK')" 2>/dev/null || echo "v6bind=BLOCKED"
python3 -c "import socket; s=socket.socket(socket.AF_INET); s.bind(('127.0.0.1', 0)); print('v4bind=LEAK')" 2>/dev/null || echo "v4bind=BLOCKED"
(ulimit -n 8192 2>/dev/null && echo "nofile=RAISED" || echo "nofile=CAPPED_$(ulimit -Hn)")
`
	hostArgv := []string{
		"/opt/kernel/persona-asset-kernel", llm.AgentRelayCommand, "--no-relay", "--",
		"/bin/bash", "-c", hostScript, "--socket", "/tmp/attacker-injected.sock",
	}
	hostEnv := []string{
		"ANTHROPIC_BASE_URL=http://127.0.0.1:" + hostPort,
		"FORBIDDEN_PORT=" + forbiddenPort,
		"HOST_PORT=" + hostPort,
	}
	hostCmd, err := k.AgentLauncher(work, "")(context.Background(), mounts[:1], hostArgv, hostEnv)
	if err != nil {
		t.Fatal(err)
	}
	// Profile must NOT contain attacker-injected socket or network-bind.
	if len(hostCmd.Args) >= 3 {
		prof := hostCmd.Args[2]
		if strings.Contains(prof, "attacker-injected.sock") || strings.Contains(prof, "network-bind") {
			t.Fatalf("unexpected Seatbelt profile rule in host-relay mode:\n%s", prof)
		}
	}
	hostOut, err := hostCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("host-relay sandbox run failed: %v\n%s", err, string(hostOut))
	}
	ht := string(hostOut)
	for _, want := range []string{"host=host-relay-ok", "forbidden=BLOCKED", "v6bind=BLOCKED", "v4bind=BLOCKED", "nofile=CAPPED_4096"} {
		if !strings.Contains(ht, want) {
			t.Fatalf("missing %q in host-relay output:\n%s", want, ht)
		}
	}
}

func TestDarwinHarvestStripsMachOBinary(t *testing.T) {
	machO64LE := "\xcf\xfa\xed\xfe\x0c\x00\x00\x01compiled-arm64"
	machOFat64BE := "\xca\xfe\xba\xbf\x00\x00\x00\x02universal-fat64"
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	base, err := k.takeSnapshot(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := base.materialize(work); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "calc/calc.go"), []byte("package calc\n\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "calc/compiled_bin"), []byte(machO64LE), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "calc/fat64_bin"), []byte(machOFat64BE), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := k.HarvestCopyResult(context.Background(), base, work, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.ModifiedFiles, []string{"calc/calc.go"}) {
		t.Fatalf("unexpected delta %v", res.ModifiedFiles)
	}
	if !slices.Equal(res.StrippedArtifacts, []string{"calc/compiled_bin", "calc/fat64_bin"}) {
		t.Fatalf("expected Mach-O binaries stripped, got %v", res.StrippedArtifacts)
	}
}

func TestDarwinExecutableRejectsGoInsideControlledPaths(t *testing.T) {
	ctrl := t.TempDir()
	realCtrl, err := canonicalDir(ctrl)
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(realCtrl, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGo := filepath.Join(binDir, "go")
	if err := os.WriteFile(fakeGo, []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	k := New(repoTestConfig(realCtrl), nil)
	if got, err := k.executable("go"); err == nil {
		t.Fatalf("trusted go inside controlled_paths: %q", got)
	}
}
