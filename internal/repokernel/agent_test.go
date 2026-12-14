package repokernel

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func initTempGitGoRepo(t *testing.T, remoteURL string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	if remoteURL != "" {
		runGit("remote", "add", "origin", remoteURL)
	}
	files := map[string]string{
		"go.mod":               "module demo\n\ngo 1.23\n",
		"calc/calc.go":         "package calc\n\nfunc Add(a, b int) int { return a - b }\n",
		"protected/policy.txt": "IMMUTABLE_POLICY_V1\n",
	}
	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial")
	return dir
}

func repoTestConfig(dir string) *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{dir}
	return cfg
}

func TestAgentHarvestKeepsOnlyScopedDelta(t *testing.T) {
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
	write := func(rel, data string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, rel), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("calc/calc.go", "package calc\n\nfunc Add(a, b int) int { return a + b }\n")
	write("calc/extra_test.go", "package calc\n")
	write("protected/policy.txt", "TAMPERED\n")
	write("rogue.txt", "x")
	write("coverage.out", "mode: set\n")
	if err := os.Remove(filepath.Join(work, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(work, "calc/link")); err != nil {
		t.Fatal(err)
	}
	turn, err := k.harvestAgent(work, base, []string{"calc"})
	if err != nil {
		t.Fatal(err)
	}
	if turn.reverted != 4 {
		t.Fatalf("reverted %d, want protected edit, rogue file, go.mod removal and link", turn.reverted)
	}
	view := repoSnapshotView{before: base, after: turn.next}
	var changed []string
	for _, change := range view.changes() {
		changed = append(changed, change.Path)
	}
	if strings.Join(changed, ",") != "calc/calc.go,calc/extra_test.go" {
		t.Fatalf("unexpected delta %v", changed)
	}
}

func TestAgentSandboxIsolation(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	if _, err := k.executable("bwrap"); err != nil {
		t.Skip(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("host")) }))
	defer listener.Close()
	work := t.TempDir()
	home, _ := os.UserHomeDir()
	script := `set -u
echo ok > /work/written
test -e "$CONTROLLED" && echo controlled-visible
test -e "$HOSTHOME" && echo home-visible
(exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && echo network-open
grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status || echo caps-present
test -z "${SECRET-}" || echo env-leaked
exit 0`
	cmd, err := k.AgentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script},
		[]string{"CONTROLLED=" + dir, "HOSTHOME=" + home, "PORT=" + strings.TrimPrefix(listener.Addr().String(), "127.0.0.1:")})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET", "host-only")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("sandbox escaped: %v %s", err, out)
	}
	if data, err := os.ReadFile(filepath.Join(work, "written")); err != nil || string(data) != "ok\n" {
		t.Fatal("work copy is not writable")
	}
}
