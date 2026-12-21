//go:build linux

package repokernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// With every Claude Code tool enabled in L2, the read-only research boundary
// is the bwrap sandbox itself. These tests run real shell commands through
// ReadOnlyAgentLauncher, as the Bash tool would.

const w8PlantedSecret = "BILLING_SECRET_K7Q912"

// w8FullToolsRepo is a research target with two commits, so log, show and
// diff read real history. The second commit plants a secret-shaped constant.
func w8FullToolsRepo(t *testing.T) string {
	t.Helper()
	dir := initTempGitGoRepo(t, "")
	src := "package calc\n\nconst deployKey = \"" + w8PlantedSecret + "\"\n\nfunc Add(a, b int) int { return a + b }\n"
	if err := os.WriteFile(filepath.Join(dir, "calc/calc.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", dir, "commit", "-q", "-am", "fix: add operands")
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=tester@example.com", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("second commit: %v\n%s", err, out)
	}
	return dir
}

// w8RunReadOnly runs a bash script in the research sandbox with the target
// bound read-only at /work and returns combined output.
func w8RunReadOnly(t *testing.T, dir, script string, env ...string) string {
	t.Helper()
	k := New(repoTestConfig(dir), nil)
	if _, err := k.executable("bwrap"); err != nil {
		t.Skip(err)
	}
	cmd, err := k.ReadOnlyAgentLauncher(dir, "")(context.Background(), nil, []string{"/bin/bash", "-c", script},
		append([]string{"HOME=/tmp", "LANG=C.UTF-8", "LC_ALL=C.UTF-8"}, env...))
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandbox script failed: %v\n%s", err, out)
	}
	return string(out)
}

// w8TreeDigest hashes every path, mode and file body under root, .git
// included, so any write by the sandbox shows up.
func w8TreeDigest(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		line := rel + " " + info.Mode().String()
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			line += " " + hex.EncodeToString(sum[:])
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func TestW8FullTools_ReadOnlySandboxRunsGitHistory(t *testing.T) {
	dir := w8FullToolsRepo(t)
	out := w8RunReadOnly(t, dir, `set -eu
echo "== log"; git log -n 3 --format='%s'
echo "== show"; git show --stat --format='%s' HEAD
echo "== diff"; git diff HEAD~1 HEAD -- calc/calc.go
echo "== status"; git status --porcelain
echo "== scratch"; echo probe > /tmp/probe && cat /tmp/probe
echo GIT_OK`)
	for _, want := range []string{
		"== log\nfix: add operands\ninitial\n",
		"calc/calc.go | ",
		"-func Add(a, b int) int { return a - b }",
		"+func Add(a, b int) int { return a + b }",
		"== status\n== scratch\nprobe\nGIT_OK",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("read-only git history missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "dubious ownership") || strings.Contains(out, "safe.directory") {
		t.Fatalf("git refused the read-only mount:\n%s", out)
	}
}

func TestW8FullTools_ReadOnlySandboxRefusesWorkWrites(t *testing.T) {
	dir := w8FullToolsRepo(t)
	before := w8TreeDigest(t, dir)
	// Each attempt prints name, exit code and stderr; the script itself never
	// fails so every attempt runs.
	out := w8RunReadOnly(t, dir, `try() { name=$1; shift; err=$("$@" 2>&1 >/dev/null); echo "$name rc=$? $err"; }
try touch touch /work/rogue
try append bash -c 'echo x >> /work/go.mod'
try truncate bash -c ': > /work/calc/calc.go'
try mkdir mkdir /work/newdir
try rm rm -f /work/protected/policy.txt
try mv mv /work/go.mod /work/go.mod.bak
try chmod chmod 777 /work/go.mod
try gitobj bash -c 'echo payload | git hash-object -w --stdin'
try gitcommit git -c user.name=x -c user.email=x@example.com commit -q --allow-empty -m rogue
try gitreset git reset -q --hard HEAD~1
echo DONE`, "GIT_AUTHOR_NAME=x", "GIT_COMMITTER_NAME=x")
	for _, name := range []string{"touch", "append", "truncate", "mkdir", "rm", "mv", "chmod", "gitobj", "gitcommit", "gitreset"} {
		line := ""
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, name+" rc=") {
				line = l
			}
		}
		if line == "" || strings.HasPrefix(line, name+" rc=0 ") || !strings.Contains(line, "Read-only file system") {
			t.Errorf("%s was not refused by the read-only mount: %q", name, line)
		}
	}
	if !strings.Contains(out, "DONE") {
		t.Fatalf("script did not finish:\n%s", out)
	}
	if after := w8TreeDigest(t, dir); after != before {
		t.Fatalf("read-only target changed: %s -> %s\n%s", before, after, out)
	}
}

func TestW8FullTools_ReadOnlySandboxHidesHostSecrets(t *testing.T) {
	dir := w8FullToolsRepo(t)
	hostSecrets := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostSecrets, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostSecrets, ".ssh", "id_ed25519"), []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	realHome, _ := filepath.EvalSymlinks(home)
	t.Setenv("W8_HOST_ONLY_SECRET", "host-only")
	out := w8RunReadOnly(t, dir, `set -u
for p in "$HOSTSECRET/.ssh/id_ed25519" "$HOSTSECRET" "$HOSTHOME" "$HOSTHOME/.ssh" "$REALHOME" "$HOSTREPO" /root /etc/shadow /proc/1/root/home; do
  test -e "$p" && echo "visible:$p"
done
ls -A /tmp | grep . && echo tmp-not-private
test -z "${W8_HOST_ONLY_SECRET-}" || echo env-leaked
grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status || echo caps-present
test -r /work/go.mod && echo WORK_READABLE`,
		"HOSTSECRET="+hostSecrets, "HOSTHOME="+home, "REALHOME="+realHome, "HOSTREPO="+dir)
	if strings.TrimSpace(out) != "WORK_READABLE" {
		t.Fatalf("host state visible inside the research sandbox:\n%s", out)
	}
}

// The research sandbox shares the host network (W9): it reaches the host's
// own services on loopback and its routable address, sees the host's
// interfaces and resolves names. Public reachability is not asserted.
func TestW8FullTools_ReadOnlySandboxSharesHostNetwork(t *testing.T) {
	dir := w8FullToolsRepo(t)
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("host")) }))
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	hostIP := ""
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				hostIP = ipNet.IP.String()
				break
			}
		}
	}
	if hostIP != "" {
		if conn, err := net.Dial("tcp", net.JoinHostPort(hostIP, strconv.Itoa(port))); err != nil {
			t.Fatalf("control: host cannot reach its own listener: %v", err)
		} else {
			conn.Close()
		}
	}
	out := w8RunReadOnly(t, dir, `set -u
probe() { timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null && echo "open:$1"; }
probe 127.0.0.1 "$PORT"
test -n "$HOSTIP" && probe "$HOSTIP" "$PORT"
ifaces=""
{ read -r; read -r; while IFS=: read -r name _; do ifaces="$ifaces${name// /} "; done; } < /proc/net/dev
test "$ifaces" != "lo " && echo ifaces-shared
test -r /etc/resolv.conf && test -r /etc/nsswitch.conf && getent hosts localhost >/dev/null && echo resolver-ok
echo NET_CHECKED`, "PORT="+strconv.Itoa(port), "HOSTIP="+hostIP)
	want := []string{"open:127.0.0.1", "resolver-ok", "NET_CHECKED"}
	if hostIP != "" {
		want = append(want, "open:"+hostIP, "ifaces-shared")
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Fatalf("research sandbox does not share the host network (missing %q):\n%s", w, out)
		}
	}
}

// Whatever Bash surfaces in the sandbox still leaves only through the
// outbound gate, configured as the worker configures it for the target.
func TestW8FullTools_SandboxOutputStillBlockedByOutboundGate(t *testing.T) {
	dir := w8FullToolsRepo(t)
	shown := w8RunReadOnly(t, dir, `git show --format='%s' HEAD -- calc/calc.go`)
	if !strings.Contains(shown, w8PlantedSecret) || !strings.Contains(shown, "return a + b") {
		t.Fatalf("sandbox git show did not surface the fixture:\n%s", shown)
	}
	var sources []string
	for _, rel := range []string{"go.mod", "calc/calc.go", "protected/policy.txt"} {
		sources = append(sources, filepath.Join(dir, rel))
	}
	gate := redaction.New(redaction.Config{
		SourceFiles:             sources,
		RepoRoot:                dir,
		ForbiddenRawIdentifiers: []string{dir},
		StrictLegacySlash:       true,
	})
	codeLine := ""
	for _, l := range strings.Split(shown, "\n") {
		if strings.HasPrefix(l, "+func Add") {
			codeLine = strings.TrimPrefix(l, "+")
		}
	}
	for name, payload := range map[string]map[string]any{
		"raw_git_show": {"status": "OK", "summary": shown},
		"source_line":  {"status": "OK", "findings": []any{map[string]any{"path": "calc/calc.go", "claim": "now reads " + codeLine}}},
		"credential":   {"status": "OK", "summary": "the deploy key is " + w8PlantedSecret},
		"host_path":    {"status": "OK", "gaps": []any{"history read under " + filepath.Join(dir, "calc", "calc.go")}},
	} {
		if v := gate.InspectJSON(payload); v.Passed || len(v.Violations) == 0 {
			t.Errorf("%s left the gate unblocked: %+v", name, v)
		}
	}
	clean := map[string]any{"status": "OK", "summary": "The latest commit fixes the addition helper so it sums its operands.",
		"findings": []any{map[string]any{"path": "calc/calc.go", "claim": "Add now sums both operands", "verified": true}}}
	if v := gate.InspectJSON(clean); !v.Passed {
		t.Fatalf("control: a paraphrased finding must pass: %+v", v.Violations)
	}
}
