package repokernel

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

// scriptAgent stands in for the session: it runs a shell script through the
// kernel's real sandbox launcher.
type scriptAgent struct {
	scripts []string
	calls   int
	prompts []string
}

func (a *scriptAgent) AgentPool(string) bool { return true }

func (a *scriptAgent) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	if req.Agent == nil {
		return llm.CompletionResponse{}, nil
	}
	script := a.scripts[min(a.calls, len(a.scripts)-1)]
	a.calls++
	a.prompts = append(a.prompts, req.UserPrompt)
	cmd, err := req.Agent.Launch(ctx, nil, []string{"/bin/sh", "-c", script}, []string{"HOME=/tmp"})
	if err != nil {
		return llm.CompletionResponse{}, err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return llm.CompletionResponse{}, &sessionError{string(out)}
	}
	return llm.CompletionResponse{Content: "完成", Attempts: 1}, nil
}

type sessionError struct{ out string }

func (e *sessionError) Error() string { return "session failed: " + e.out }

func TestAgentHarvestKeepsOnlyScopedDelta(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil, nil)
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
	k := New(repoTestConfig(dir), nil, nil)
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
	cmd, err := k.agentLauncher(work, "")(context.Background(), nil, []string{"/bin/bash", "-c", script},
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

// TestAgentSessionCountFollowsTheBudget pins how many sessions a packet may
// spend: enough to fill the transport budget and no more, so raising the
// session timeout costs sessions instead of handing the caller a truncated
// frame. A verdict that repeats is deliberately not a reason to stop early,
// because one coarse gate code can cover real progress between turns.
func TestAgentSessionCountFollowsTheBudget(t *testing.T) {
	for _, want := range []struct{ timeout, sessions int }{{900, 2}, {480, 3}, {2500, 1}, {0, 3}} {
		dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
		cfg := repoTestConfig(dir)
		cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
			"worker": {Mode: "worktree_agent", AgentTimeoutSeconds: want.timeout},
		}
		// Every session reports the same failing gate, so only the budget
		// decides where the packet stops.
		agent := &scriptAgent{scripts: []string{`echo "// no fix" >> calc/calc.go`}}
		k := New(cfg, nil, agent)
		if _, err := k.executable("bwrap"); err != nil {
			t.Skip(err)
		}
		r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
			TaskID: "budget-1", Intent: "Fix Add in calc", Worktree: dir, Pool: "worker",
			AllowedPaths: []string{"calc"}, RequiredGates: []string{"go_test"}, MaxTurns: 3,
		})
		if agent.calls != want.sessions || r.Metrics.Turns != want.sessions {
			t.Fatalf("timeout %d: spent %d sessions and reported %d turns, wanted %d",
				want.timeout, agent.calls, r.Metrics.Turns, want.sessions)
		}
		if r.Status == receipt.StatusOK {
			t.Fatalf("timeout %d: a failing gate was sealed", want.timeout)
		}
	}
}

func TestExecPacketWorktreeAgentSession(t *testing.T) {
	dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
	cfg := repoTestConfig(dir)
	agent := &scriptAgent{scripts: []string{
		// The first session leaves the bug and tampers outside scope.
		`echo TAMPERED > protected/policy.txt; echo junk > coverage.out`,
		`sed -i 's/a - b/a + b/' calc/calc.go`,
	}}
	k := New(cfg, nil, agent)
	if _, err := k.executable("bwrap"); err != nil {
		t.Skip(err)
	}
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "agent-1", Intent: "Fix Add in calc", Worktree: dir,
		AllowedPaths: []string{"calc"}, RequiredGates: []string{"go_test"}, MaxTurns: 3,
	})
	if r.Status != receipt.StatusOK || agent.calls != 2 || r.Metrics.Turns != 2 || !strings.Contains(r.GateSummary, "reverted=1") {
		t.Fatalf("unexpected receipt %+v after %d sessions", r, agent.calls)
	}
	if !strings.Contains(agent.prompts[1], "previous_gate_feedback") || !strings.Contains(agent.prompts[1], "GATE_FAILED") {
		t.Fatal("repair session did not receive the kernel verdict")
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go")); !strings.Contains(string(data), "a + b") {
		t.Fatal("scoped fix was not published")
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "protected/policy.txt")); string(data) != "IMMUTABLE_POLICY_V1\n" {
		t.Fatal("out-of-scope edit reached the worktree")
	}
	if _, err := os.Stat(filepath.Join(dir, "coverage.out")); !os.IsNotExist(err) {
		t.Fatal("byproduct reached the worktree")
	}
}
