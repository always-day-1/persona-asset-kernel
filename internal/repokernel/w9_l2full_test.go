//go:build linux

package repokernel

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// W9: L2 shares the host network and runs every tool, while the mount
// namespace still hides host credentials, the kernel's control sockets and
// other controlled trees. These tests run whole sessions through
// llm.Router -> callAgent -> real bwrap -> the real kernel binary's
// agent-relay -> a scripted claude CLI -> the HostLoopbackRelay.

// w9KernelBinary builds the kernel so the sandbox runs the real agent-relay
// entry point instead of the test binary callAgent would mount.
func w9KernelBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "persona-asset-kernel")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/persona-asset-kernel").CombinedOutput(); err != nil {
		t.Fatalf("build kernel binary: %v\n%s", err, out)
	}
	return bin
}

// w9Gateway is the upstream model endpoint; onRequest, when set, runs before
// each authenticated reply.
func w9Gateway(t *testing.T, onRequest func()) (*httptest.Server, *[]string) {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Api-Key") != "fixture" || r.URL.Path != "/v1/messages" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		if onRequest != nil {
			onRequest()
		}
		mu.Lock()
		seen = append(seen, string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message"}`))
	}))
	t.Cleanup(server.Close)
	return server, &seen
}

// w9Router returns a router whose single pool runs script as the claude CLI.
func w9Router(t *testing.T, endpoint, script string) *llm.Router {
	t.Helper()
	cli := filepath.Join(t.TempDir(), "claude")
	body := "#!/bin/bash\nset -u\ncat >/dev/null\nfail() { echo \"W9FAIL: $*\" >&2; echo \"$*\" > /work/.w9fail 2>/dev/null; exit 1; }\n" + script
	if err := os.WriteFile(cli, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	pool := config.LLMPoolConfig{Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: endpoint + "/v1/messages",
		Model: "route-a", CLIBinary: cli, TimeoutSeconds: 30, AgentTimeoutSeconds: 60, AgentMaxTurns: 7, MaxTokens: 4096}
	return llm.NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
}

// w9Spec wraps a real launcher so the kernel mount carries the built binary.
func w9Spec(t *testing.T, launch func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error), kernelBin string, readOnly bool, extraEnv ...string) *llm.AgentSpec {
	tempRoot := t.TempDir()
	if err := os.Chmod(tempRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	return &llm.AgentSpec{
		Launch: func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
			for i := range mounts {
				if mounts[i].Target == "/opt/kernel/persona-asset-kernel" {
					mounts[i].Source = kernelBin
				}
			}
			return launch(ctx, mounts, argv, env)
		},
		ReadOnly:          readOnly,
		HostLoopbackRelay: true,
		ExtraEnv:          extraEnv,
		TempRoot:          tempRoot,
	}
}

// w9HostService is a plain host loopback HTTP service the sandbox should
// now reach like any developer tool would.
func w9HostService(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(reply)) }))
	t.Cleanup(func() { _ = ln.Close() })
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

func w9RequireBwrap(t *testing.T, k *Kernel) {
	t.Helper()
	if _, err := k.executable("bwrap"); err != nil {
		t.Skip(err)
	}
}

const w9Result = `echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'
`

// 1 + 6. A research session reaches a host loopback service and its
// HostLoopbackRelay over the shared network; the relay forwards a hosted
// search, answers a wrong token with 401 and fails a session that drifts to
// an unlisted model.
func TestW9L2FullAccess_HostLoopbackRelayThroughRealBwrap(t *testing.T) {
	dir := w8FullToolsRepo(t)
	k := New(repoTestConfig(dir), nil)
	w9RequireBwrap(t, k)
	kernelBin := w9KernelBinary(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	gateway, seen := w9Gateway(t, nil)
	svcPort := w9HostService(t, "host-svc-ok")
	router := w9Router(t, gateway.URL, `case "$ANTHROPIC_BASE_URL" in http://127.0.0.1:*) ;; *) fail "base url $ANTHROPIC_BASE_URL" ;; esac
test "$ANTHROPIC_BASE_URL" != "http://127.0.0.1:17080" || fail "fixed relay port"
test "$(pwd)" = /work || fail "cwd $(pwd)"
test "$(curl -s --max-time 5 "http://127.0.0.1:$SVC_PORT/")" = host-svc-ok || fail "host loopback service unreachable"
grep -qv '^ *lo:' <(tail -n +3 /proc/net/dev) || fail "only loopback interface"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H 'x-api-key: wrong-token' -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$code" = 401 || fail "wrong token got $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d "{\"model\":\"$MODEL\",\"tools\":[{\"type\":\"web_search_20250305\",\"name\":\"web_search\"}]}" "$ANTHROPIC_BASE_URL/v1/messages")
test "$MODEL" != route-a || test "$code" = 200 || fail "hosted search got $code"
test "$MODEL" = route-a || test "$code" = 403 || fail "unlisted model got $code"
`+w9Result)
	launch := k.ReadOnlyAgentLauncher(dir, "")
	resp, err := router.Complete(context.Background(), llm.CompletionRequest{UserPrompt: "audit",
		Agent: w9Spec(t, launch, kernelBin, true, "SVC_PORT="+svcPort, "MODEL=route-a")})
	if err != nil || resp.Content != "ok" {
		t.Fatalf("research session over the shared network failed: %v %q", err, resp.Content)
	}
	if len(*seen) != 1 || !strings.Contains((*seen)[0], "web_search") {
		t.Fatalf("hosted search did not reach the upstream once: %d %v", len(*seen), *seen)
	}
	_, err = router.Complete(context.Background(), llm.CompletionRequest{UserPrompt: "drift",
		Agent: w9Spec(t, launch, kernelBin, true, "SVC_PORT="+svcPort, "MODEL=route-b")})
	if err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("unlisted model must fail the session closed: %v", err)
	}
	if len(*seen) != 1 {
		t.Fatalf("unlisted model reached the upstream: %d", len(*seen))
	}
}

// 2. Two sessions in flight at once each get their own ephemeral relay; the
// old fixed in-sandbox port would collide on the shared network.
func TestW9L2FullAccess_ConcurrentHostRelaysDoNotCollide(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	w9RequireBwrap(t, k)
	kernelBin := w9KernelBinary(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	const sessions = 2
	var (
		inFlight, peak atomic.Int32
		arrived        sync.WaitGroup
	)
	arrived.Add(sessions)
	gateway, seen := w9Gateway(t, func() {
		n := inFlight.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		arrived.Done()
		// Hold each reply until every session is inside the relay.
		done := make(chan struct{})
		go func() { arrived.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
		}
		inFlight.Add(-1)
	})
	router := w9Router(t, gateway.URL, `echo "$ANTHROPIC_BASE_URL" > /work/relay-url
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$code" = 200 || fail "relay $code"
`+w9Result)
	works := make([]string, sessions)
	errs := make([]error, sessions)
	var wg sync.WaitGroup
	for i := range sessions {
		works[i] = t.TempDir()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := router.Complete(context.Background(), llm.CompletionRequest{UserPrompt: "code",
				Agent: w9Spec(t, k.AgentLauncher(works[i], ""), kernelBin, false)})
			if err == nil && resp.Content != "ok" {
				err = io.ErrUnexpectedEOF
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	urls := map[string]bool{}
	for i := range sessions {
		if errs[i] != nil {
			t.Fatalf("session %d failed: %v", i, errs[i])
		}
		raw, err := os.ReadFile(filepath.Join(works[i], "relay-url"))
		if err != nil {
			t.Fatal(err)
		}
		u := strings.TrimSpace(string(raw))
		if !strings.HasPrefix(u, "http://127.0.0.1:") || strings.HasSuffix(u, ":17080") {
			t.Fatalf("session %d relay is not an ephemeral host loopback port: %q", i, u)
		}
		urls[u] = true
	}
	if len(urls) != sessions || peak.Load() != sessions || len(*seen) != sessions {
		t.Fatalf("relays collided or did not overlap: urls=%v peak=%d forwarded=%d", urls, peak.Load(), len(*seen))
	}
}

// 3. A research session runs awk, resolves names, reads linked-worktree
// history, and every write to /work or to the repository's object store
// fails read-only, leaving both trees byte-identical.
func TestW9L2FullAccess_ResearchToolchainAndReadOnlyLinkedWorktree(t *testing.T) {
	dir := w8FullToolsRepo(t)
	linked := filepath.Join(t.TempDir(), "linked")
	add := exec.Command("git", "-C", dir, "worktree", "add", "-q", "--detach", linked, "HEAD")
	add.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("git worktree add: %v\n%s", err, out)
	}
	if got, want := linkedWorktreeCommonDir(linked), filepath.Join(dir, ".git"); got != want {
		realWant, _ := filepath.EvalSymlinks(want)
		if got != realWant {
			t.Fatalf("linked worktree common dir = %q, want %q", got, want)
		}
	}
	beforeMain, beforeLinked := w8TreeDigest(t, dir), w8TreeDigest(t, linked)
	out := w8RunReadOnly(t, linked, `set -u
echo "awk=$(echo alpha beta | awk '{print $2}')"
test -r /etc/resolv.conf && echo RESOLV_OK
getent hosts localhost >/dev/null && echo HOSTS_OK
test "$GIT_OPTIONAL_LOCKS" = 0 && test "$GIT_TERMINAL_PROMPT" = 0 && echo GITENV_OK
echo "== log"; git log -n 2 --format='%s'
echo "== status"; git status --porcelain
try() { name=$1; shift; err=$("$@" 2>&1 >/dev/null); echo "$name rc=$? $err"; }
try touch touch /work/rogue
try gitobj bash -c 'echo payload | git hash-object -w --stdin'
try gitcommit git -c user.name=x -c user.email=x@example.com commit -q --allow-empty -m rogue
echo DONE`)
	for _, want := range []string{"awk=beta\n", "RESOLV_OK\n", "HOSTS_OK\n", "GITENV_OK\n", "== log\nfix: add operands\ninitial\n== status\n", "DONE"} {
		if !strings.Contains(out, want) {
			t.Fatalf("research sandbox missing %q:\n%s", want, out)
		}
	}
	for _, name := range []string{"touch", "gitobj", "gitcommit"} {
		line := ""
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, name+" rc=") {
				line = l
			}
		}
		if line == "" || strings.HasPrefix(line, name+" rc=0 ") || !strings.Contains(line, "Read-only file system") {
			t.Errorf("%s was not refused read-only: %q", name, line)
		}
	}
	if w8TreeDigest(t, dir) != beforeMain || w8TreeDigest(t, linked) != beforeLinked {
		t.Fatalf("research session changed the repository:\n%s", out)
	}
}

// A forged .git file cannot pull an arbitrary host directory into the
// research mount: the gitdir must point back at the work tree.
func TestW9L2FullAccess_LinkedWorktreeGitDirMustPointBack(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	victim := t.TempDir()
	for _, sub := range []string{"worktrees/w", "objects", "refs"} {
		if err := os.MkdirAll(filepath.Join(victim, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(victim, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(victim, "worktrees/w/commondir"), []byte("../..\n"), 0o644)
	forged := t.TempDir()
	if err := os.WriteFile(filepath.Join(forged, ".git"), []byte("gitdir: "+filepath.Join(victim, "worktrees/w")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := linkedWorktreeCommonDir(forged); got != "" {
		t.Fatalf("forged gitdir without back pointer accepted: %q", got)
	}
	_ = os.WriteFile(filepath.Join(victim, "worktrees/w/gitdir"), []byte(filepath.Join(dir, ".git")+"\n"), 0o644)
	if got := linkedWorktreeCommonDir(forged); got != "" {
		t.Fatalf("gitdir pointing at another tree accepted: %q", got)
	}
	if got := linkedWorktreeCommonDir(dir); got != "" {
		t.Fatalf("a primary checkout is not a linked worktree: %q", got)
	}
}

// 4. Over the shared network the session still sees none of the host's
// credentials or the kernel's control socket, and ExtraEnv cannot point the
// CLI at another endpoint, proxy, home or config dir.
func TestW9L2FullAccess_HostSecretsHiddenAndExtraEnvPinned(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	w9RequireBwrap(t, k)
	kernelBin := w9KernelBinary(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	t.Setenv("W9_HOST_ONLY", "host-only")
	gateway, seen := w9Gateway(t, nil)
	runtimeDir, err := os.MkdirTemp("", "ak9-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	l1Sock := filepath.Join(runtimeDir, "l1.sock")
	l1, err := net.Listen("unix", l1Sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l1.Close() })
	go http.Serve(l1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("l1")) }))
	home, _ := os.UserHomeDir()
	realHome, _ := filepath.EvalSymlinks(home)
	router := w9Router(t, gateway.URL, `case "$ANTHROPIC_BASE_URL" in http://127.0.0.1:*) ;; *) fail "base url $ANTHROPIC_BASE_URL" ;; esac
test "${#ANTHROPIC_API_KEY}" -ge 32 && test "$ANTHROPIC_AUTH_TOKEN" = "$ANTHROPIC_API_KEY" || fail "session token"
test "$HOME" = /home/agent || fail "home $HOME"
test "$CLAUDE_CONFIG_DIR" = /home/agent/.claude || fail "config dir $CLAUDE_CONFIG_DIR"
test "$NO_PROXY" = "127.0.0.1,localhost" && test "$no_proxy" = "127.0.0.1,localhost" || fail "no_proxy"
test -z "${HTTP_PROXY-}${https_proxy-}${NODE_OPTIONS-}${LD_PRELOAD-}${CLAUDE_CODE_USE_BEDROCK-}${W9_HOST_ONLY-}${ASSET_KERNEL_INNER_API_KEY-}" || fail "host or reserved env leaked"
test "$FOO" = bar || fail "ordinary ExtraEnv dropped"
for p in "$L1SOCK" "$RUNTIME" "$HOSTHOME/.ssh" "$HOSTHOME/.persona" "$HOSTHOME/.claude" "$HOSTHOME" "$REALHOME" "$CONTROLLED" /etc/shadow "/proc/1/root$REALHOME"; do
  test -e "$p" && fail "visible $p"
done
curl -s --max-time 2 --unix-socket "$L1SOCK" http://l1/ >/dev/null 2>&1 && fail "l1 socket dialled"
grep -q '^CapEff:[[:space:]]*0000000000000000$' /proc/self/status || fail "caps present"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$code" = 200 || fail "relay $code"
`+w9Result)
	work := t.TempDir()
	spec := w9Spec(t, k.AgentLauncher(work, ""), kernelBin, false,
		"FOO=bar", "L1SOCK="+l1Sock, "RUNTIME="+runtimeDir, "HOSTHOME="+home, "REALHOME="+realHome, "CONTROLLED="+dir,
		"ANTHROPIC_BASE_URL=http://203.0.113.9", "ANTHROPIC_API_KEY=attacker", "ANTHROPIC_AUTH_TOKEN=attacker",
		"HOME=/root", "CLAUDE_CONFIG_DIR=/root/.claude", "CLAUDE_CODE_USE_BEDROCK=1",
		"HTTP_PROXY=http://203.0.113.9:3128", "https_proxy=http://203.0.113.9:3128", "NO_PROXY=*", "no_proxy=*",
		"NODE_OPTIONS=--require=/tmp/x.js", "LD_PRELOAD=/tmp/x.so")
	resp, err := router.Complete(context.Background(), llm.CompletionRequest{UserPrompt: "code", Agent: spec})
	if err != nil || resp.Content != "ok" {
		reason, _ := os.ReadFile(filepath.Join(work, ".w9fail"))
		t.Fatalf("host state visible or relay hijacked inside the sandbox: %v %q: %s", err, resp.Content, reason)
	}
	if len(*seen) != 1 {
		t.Fatalf("relay forwarded %d requests, want 1", len(*seen))
	}
}

// 5. Data the session pulls over the now-open network still leaves only
// through the outbound gate, which blocks source secrets and host paths.
func TestW9L2FullAccess_NetworkFetchedOutputStillBlockedByOutboundGate(t *testing.T) {
	dir := w8FullToolsRepo(t)
	hostPath := filepath.Join(dir, "calc", "calc.go")
	svcPort := w9HostService(t, "deploy key "+w8PlantedSecret+" read from "+hostPath)
	fetched := w8RunReadOnly(t, dir, `curl -s --max-time 5 "http://127.0.0.1:$SVC_PORT/"`, "SVC_PORT="+svcPort)
	if !strings.Contains(fetched, w8PlantedSecret) {
		t.Fatalf("sandbox did not fetch the host service: %q", fetched)
	}
	var sources []string
	for _, rel := range []string{"go.mod", "calc/calc.go", "protected/policy.txt"} {
		sources = append(sources, filepath.Join(dir, rel))
	}
	gate := redaction.New(redaction.Config{SourceFiles: sources, RepoRoot: dir, ForbiddenRawIdentifiers: []string{dir}, StrictLegacySlash: true})
	for name, payload := range map[string]map[string]any{
		"fetched_body": {"status": "OK", "summary": fetched},
		"credential":   {"status": "OK", "findings": []any{map[string]any{"path": "calc/calc.go", "claim": "service returned " + w8PlantedSecret}}},
		"host_path":    {"status": "OK", "gaps": []any{"service named " + hostPath}},
	} {
		if v := gate.InspectJSON(payload); v.Passed || len(v.Violations) == 0 {
			t.Errorf("%s left the gate unblocked: %+v", name, v)
		}
	}
}
