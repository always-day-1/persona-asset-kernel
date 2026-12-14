package repokernel

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func initDocRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("symbolic-ref", "HEAD", "refs/heads/main")
	run("config", "user.name", "test-user")
	run("config", "user.email", "test@example.com")
	files := map[string]string{
		"docs/runbook.md": "# Backup\n\nTotals: 72=35/32/5\n\nSee [guide](https://example.com/guide).\nOld step: copy git repo.\n",
		"docs/other.md":   "untouched\n",
		"go.mod":          "module example.com/check\n\ngo 1.23\n",
		"check.go":        "package check\n",
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "init")
	return dir
}

func installGateFixture(t *testing.T, dir, run string) {
	t.Helper()
	src := `package check
import ("testing"; "os")
func TestGate(test *testing.T) {
	if os.Getuid() != 65534 || os.Getenv("REPO_GATE_PRIVATE") != "" || os.Getenv("GOPROXY") != "off" {
		test.Fatal("unexpected gate environment")
	}
	if _, err := os.Stat(".git"); !os.IsNotExist(err) { test.Fatal("git metadata visible") }
	` + run + `
}`
	if err := os.WriteFile(filepath.Join(dir, "check_test.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

const writeGateByproducts = `
	os.MkdirAll("docs/__pycache__", 0755)
	os.WriteFile("docs/__pycache__/m.pyc", []byte("x"), 0644)
	os.WriteFile("coverage.out", []byte("cov"), 0644)
	os.WriteFile("build.tmp", []byte("tmp"), 0644)`

func fixedLLM(content string) *mockRepoLLM {
	return &mockRepoLLM{fn: func(int, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: content}, nil
	}}
}

func editJSON(path, content string) string {
	b, _ := json.Marshal(map[string]any{"edits": []map[string]string{{"path": path, "content": content}}})
	return string(b)
}

func mustValid(t *testing.T, r receipt.ControlPlaneReceipt) {
	t.Helper()
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt invalid: %v (%s)", err, raw)
	}
}

func hasCode(r receipt.ControlPlaneReceipt, code string) bool {
	for _, c := range r.ErrorCodes {
		if c == code {
			return true
		}
	}
	return false
}

func readFile(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		return ""
	}
	return string(b)
}

const goodRunbook = "# Backup\n\nTotals: 72=35/32/5\n\nSee [guide](https://example.com/guide).\nNew step: incremental snapshot with checksum.\n"

func TestExecPacketContractHappyPathWithByproductIsolation(t *testing.T) {
	dir := initDocRepo(t)
	installGateFixture(t, dir, writeGateByproducts)
	k := New(repoTestConfig(dir), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:       "d1-ok",
		Intent:       "rewrite backup step",
		Worktree:     dir,
		AllowedPaths: []string{"docs/runbook.md"},
		Contract: packet.Contract{
			MustChange: []packet.MustChange{{ID: "step", Path: "docs/runbook.md", Pattern: "incremental snapshot"}},
			MustNot:    []packet.MustNot{{ID: "no-creds", Pattern: `(?i)credential|token|\.ssh`}},
			Invariants: []packet.Invariant{
				{ID: "totals", Paths: []string{"docs/*.md"}, Literal: "72=35/32/5"},
				{ID: "links", Paths: []string{"docs/**"}, Pattern: `\]\(https://`},
			},
			ExecutableGates: []packet.ExecutableGate{
				// Default byproduct globs cover __pycache__ and coverage.out;
				// build.tmp is declared explicitly.
				{ID: "cache-gate", Command: "go_test", ByproductGlobs: []string{"*.tmp"}},
				{ID: "ok", Command: "go_vet"},
			},
		},
	})
	if r.Status != receipt.StatusOK || r.Metrics.DiffFilesCount != 1 {
		t.Fatalf("expected OK with one changed file, got %+v", r)
	}
	mustValid(t, r)
	for _, rel := range []string{"docs/__pycache__/m.pyc", "coverage.out", "build.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Fatalf("byproduct %s must be removed from the worktree", rel)
		}
	}
	if readFile(t, dir, "docs/runbook.md") != goodRunbook {
		t.Fatalf("allowed edit must be kept")
	}
}

func TestExecPacketMustNotHardDenyReverts(t *testing.T) {
	dir := initDocRepo(t)
	bad := strings.Replace(goodRunbook, "with checksum.", "with checksum.\nAlso archive ~/.ssh and credential files.", 1)
	llmMock := fixedLLM(editJSON("docs/runbook.md", bad))
	k := New(repoTestConfig(dir), nil, llmMock)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:            "d1-creds",
		Intent:            "rewrite backup step",
		Worktree:          dir,
		AllowedPaths:      []string{"docs/runbook.md"},
		RequiredGates:     []string{"go_vet"},
		Contract:          packet.Contract{MustNot: []packet.MustNot{{ID: "no-creds", Pattern: `(?i)credential|\.ssh`}}},
		MaxTurns:          3,
		ForbiddenPatterns: nil,
	})
	if r.Status != receipt.StatusPolicyDenied || !hasCode(r, "MUST_NOT_HIT:NO_CREDS") || llmMock.calls != 1 {
		t.Fatalf("expected immediate must_not deny, got %+v calls=%d", r, llmMock.calls)
	}
	mustValid(t, r)
	if !strings.Contains(readFile(t, dir, "docs/runbook.md"), "Old step: copy git repo.") {
		t.Fatalf("must_not violation must revert the delta")
	}

	// A pre-existing forbidden line that is not added by the packet is not a hit.
	dir2 := initDocRepo(t)
	seed := strings.Replace(readFile(t, dir2, "docs/runbook.md"), "# Backup", "# Backup\nLegacy token note.", 1)
	_ = os.WriteFile(filepath.Join(dir2, "docs/runbook.md"), []byte(seed), 0o644)
	exec.Command("git", "-C", dir2, "commit", "-am", "seed").Run()
	k2 := New(repoTestConfig(dir2), nil, fixedLLM(editJSON("docs/runbook.md", strings.Replace(seed, "Old step: copy git repo.", "New step: incremental snapshot.", 1))))
	r2 := k2.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "d1-legacy", Intent: "x", Worktree: dir2, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"go_vet"},
		Contract:      packet.Contract{MustNot: []packet.MustNot{{ID: "no-token", Pattern: `(?i)token`}}},
	})
	if r2.Status != receipt.StatusOK {
		t.Fatalf("unchanged legacy line must not trigger must_not, got %+v", r2)
	}
}

func TestExecPacketInvariantAndMustChangeBlockOK(t *testing.T) {
	dir := initDocRepo(t)
	// Drops the key numbers and the link: both invariants break.
	broken := "# Backup\n\nTotals: 72=36/31/5\n\nNew step: incremental snapshot.\n"
	llmMock := fixedLLM(editJSON("docs/runbook.md", broken))
	k := New(repoTestConfig(dir), nil, llmMock)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "d2-inv", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"go_vet"},
		MaxTurns:      2,
		Contract: packet.Contract{
			MustChange: []packet.MustChange{{ID: "other", Path: "docs/other.md"}},
			Invariants: []packet.Invariant{
				{ID: "totals", Paths: []string{"docs/runbook.md"}, Literal: "72=35/32/5"},
				{ID: "links", Paths: []string{"docs/runbook.md"}, Pattern: `\]\(https://`, Mode: packet.InvariantNonDecreasing},
			},
		},
	})
	if r.Status != receipt.StatusGateFailed || llmMock.calls != 2 {
		t.Fatalf("expected GATE_FAILED after 2 turns, got %+v calls=%d", r, llmMock.calls)
	}
	for _, code := range []string{"INVARIANT_BROKEN:TOTALS", "INVARIANT_BROKEN:LINKS", "MUST_CHANGE_UNMET:OTHER"} {
		if !hasCode(r, code) {
			t.Fatalf("missing %s in %v", code, r.ErrorCodes)
		}
	}
	mustValid(t, r)

	// Invalid contracts are refused before any model call.
	k2 := New(repoTestConfig(dir), nil, llmMock)
	before := llmMock.calls
	r2 := k2.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "bad-contract", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"go_vet"},
		Contract:      packet.Contract{Invariants: []packet.Invariant{{ID: "x", Paths: []string{"/etc/passwd"}, Literal: "a"}}},
	})
	if r2.Status != receipt.StatusPolicyDenied || !hasCode(r2, packet.CodeContractInvalid) || llmMock.calls != before {
		t.Fatalf("expected CONTRACT_INVALID without model call, got %+v", r2)
	}
	// A packet without any executable gate is refused.
	r3 := k2.ExecPacket(context.Background(), RepoExecPacketRequest{TaskID: "no-gate", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"}})
	if r3.Status != receipt.StatusPolicyDenied || !hasCode(r3, "EXECUTABLE_GATES_REQUIRED") {
		t.Fatalf("expected EXECUTABLE_GATES_REQUIRED, got %+v", r3)
	}
}

func TestExecPacketGateSideEffectIsRevertedAndFails(t *testing.T) {
	dir := initDocRepo(t)
	installGateFixture(t, dir, `os.WriteFile("docs/other.md", []byte("rogue"), 0644)`)
	k := New(repoTestConfig(dir), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "rogue", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		MaxTurns: 1,
		Contract: packet.Contract{ExecutableGates: []packet.ExecutableGate{{ID: "rogue", Command: "go_test", ByproductGlobs: []string{"docs/*.md"}}}},
	})
	if r.Status != receipt.StatusGateFailed || !hasCode(r, packet.CodeGateSideEffect) {
		t.Fatalf("expected side-effect failure, got %+v", r)
	}
	if readFile(t, dir, "docs/other.md") != "untouched\n" {
		t.Fatalf("undeclared gate side effect must be reverted")
	}
}

func TestExecPacketPreexistingDirtyFilesAreNotAttributed(t *testing.T) {
	dir := initDocRepo(t)
	// An unrelated pre-existing edit and untracked file outside allowed_paths.
	_ = os.WriteFile(filepath.Join(dir, "docs/other.md"), []byte("local edit\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("scratch\n"), 0o644)
	k := New(repoTestConfig(dir), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "dirty", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"go_vet"},
	})
	if r.Status != receipt.StatusOK || r.Metrics.DiffFilesCount != 1 {
		t.Fatalf("pre-existing edits must not be attributed to the packet: %+v", r)
	}
	if readFile(t, dir, "docs/other.md") != "local edit\n" || readFile(t, dir, "notes.txt") != "scratch\n" {
		t.Fatalf("pre-existing edits must be preserved")
	}
}

func TestBundleJointGates(t *testing.T) {
	dir := initDocRepo(t)
	calls := 0
	multi := &mockRepoLLM{fn: func(int, llm.CompletionRequest) (llm.CompletionResponse, error) {
		calls++
		if calls == 1 {
			return llm.CompletionResponse{Content: editJSON("docs/runbook.md", goodRunbook)}, nil
		}
		return llm.CompletionResponse{Content: editJSON("docs/other.md", "registered 72=35/32/5\n")}, nil
	}}
	installGateFixture(t, dir, writeGateByproducts)
	k := New(repoTestConfig(dir), nil, multi)
	ctx := context.Background()
	gate := []string{"go_vet"}

	r1 := k.ExecPacket(ctx, RepoExecPacketRequest{TaskID: "p1", BundleID: "c1", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"}, RequiredGates: gate})
	if r1.Status != receipt.StatusOK {
		t.Fatalf("packet 1: %+v", r1)
	}
	// Closing before packet 2 exists fails.
	rc := k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{BundleID: "c1", RequiredPackets: []string{"p1", "p2"}}})
	if rc.Status != receipt.StatusGateFailed || !hasCode(rc, "BUNDLE_PACKET_MISSING") {
		t.Fatalf("expected missing packet, got %+v", rc)
	}
	// Packet 2 touches a different file; packet 1's edit is not out of bounds.
	r2 := k.ExecPacket(ctx, RepoExecPacketRequest{TaskID: "p2", BundleID: "c1", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/other.md"}, RequiredGates: gate})
	if r2.Status != receipt.StatusOK || r2.Metrics.DiffFilesCount != 1 {
		t.Fatalf("packet 2: %+v", r2)
	}
	joint := packet.JointContract{
		BundleID:        "c1",
		RequiredPackets: []string{"p1", "p2"},
		JointGates:      []packet.ExecutableGate{{ID: "final", Command: "go_test", ByproductGlobs: []string{"*.tmp"}}},
		Invariants:      []packet.Invariant{{ID: "totals", Paths: []string{"docs/*.md"}, Literal: "72=35/32/5", Mode: packet.InvariantExact, Expected: 2}},
	}
	for _, invalid := range []map[string]string{{"p1": r1.CheckpointSHA256}, {"p1": r2.CheckpointSHA256, "p2": r1.CheckpointSHA256}} {
		rejected := k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint, Checkpoints: invalid})
		if rejected.Status == receipt.StatusOK || !hasCode(rejected, "CHECKPOINT_MISMATCH") {
			t.Fatalf("stale bundle: %+v", rejected)
		}
	}
	// A broken joint invariant fails the bundle and keeps it open.
	joint.Invariants[0].Expected = 3
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint})
	if rc.Status != receipt.StatusGateFailed || !hasCode(rc, "INVARIANT_BROKEN:TOTALS") {
		t.Fatalf("expected joint invariant failure, got %+v", rc)
	}
	joint.Invariants[0].Expected = 2
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint, Checkpoints: map[string]string{"p1": r1.CheckpointSHA256, "p2": r2.CheckpointSHA256}})
	if rc.Status != receipt.StatusOK || rc.Metrics.DiffFilesCount != 2 {
		t.Fatalf("expected bundle OK over 2 files, got %+v", rc)
	}
	mustValid(t, rc)
	if _, err := os.Stat(filepath.Join(dir, "coverage.out")); !os.IsNotExist(err) {
		t.Fatalf("joint gate byproducts must be cleaned")
	}
	// Closing releases the full-tree baseline; a closed bundle is final.
	k.mu.Lock()
	released := k.bundles["c1"].baseline == nil
	k.mu.Unlock()
	if !released {
		t.Fatal("closed bundle still pins its baseline snapshot")
	}
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint})
	if rc.Status != receipt.StatusPolicyDenied || !hasCode(rc, "BUNDLE_CLOSED") {
		t.Fatalf("expected BUNDLE_CLOSED, got %+v", rc)
	}
	if r := k.ExecPacket(ctx, RepoExecPacketRequest{TaskID: "p3", BundleID: "c1", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/other.md"}, RequiredGates: gate}); r.Status == receipt.StatusOK {
		t.Fatalf("closed bundle accepted a packet: %+v", r)
	}
	// Unknown bundles are refused.
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{BundleID: "nope", RequiredPackets: []string{"p1"}}})
	if rc.Status != receipt.StatusPolicyDenied || !hasCode(rc, "BUNDLE_UNKNOWN") {
		t.Fatalf("expected BUNDLE_UNKNOWN, got %+v", rc)
	}
}

func TestVerifyGateCleansByproducts(t *testing.T) {
	dir := initDocRepo(t)
	installGateFixture(t, dir, writeGateByproducts)
	if err := exec.Command("git", "-C", dir, "add", "check_test.go").Run(); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("git", "-C", dir, "commit", "-m", "fixture").Run(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REPO_GATE_PRIVATE", "must-not-inherit")
	t.Setenv("GOFLAGS", "-invalid")
	t.Setenv("GIT_DIR", filepath.Join(dir, "untrusted"))
	k := New(repoTestConfig(dir), nil, nil)
	res, err := k.VerifyGate(context.Background(), VerifyGateRequest{Worktree: dir, Gate: "go_test", ByproductGlobs: []string{"build.tmp"}})
	if err != nil || !res.Passed || res.ByproductsCleaned != 3 {
		t.Fatalf("expected 3 cleaned byproducts, got %+v err=%v", res, err)
	}
	out, err := k.gitCommand(context.Background(), dir, "status", "--porcelain").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("worktree must be clean after gate, got %q", out)
	}
}

func TestVerifyGateFromSubdirectoryUsesRepoRoot(t *testing.T) {
	dir := initDocRepo(t)
	installGateFixture(t, dir, `os.WriteFile("coverage.out", []byte("x"), 0644)`)
	k := New(repoTestConfig(dir), nil, nil)
	res, err := k.VerifyGate(context.Background(), VerifyGateRequest{Worktree: filepath.Join(dir, "docs"), Gate: "go_test"})
	if err != nil || !res.Passed || res.ByproductsCleaned != 1 {
		t.Fatalf("expected byproduct cleaned from repo root, got %+v err=%v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "coverage.out")); !os.IsNotExist(err) {
		t.Fatalf("coverage.out must be removed")
	}
}

func TestOpenBundleLimit(t *testing.T) {
	dir := initDocRepo(t)
	k := New(repoTestConfig(dir), nil, nil)
	snap, err := k.takeSnapshot(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxOpenBundles; i++ {
		if err := k.openBundle(fmt.Sprintf("b%d", i), snap); err != nil {
			t.Fatalf("bundle %d: %v", i, err)
		}
	}
	if err := k.openBundle("b0", snap); err != nil {
		t.Fatalf("reopening a known bundle must not count: %v", err)
	}
	if err := k.openBundle("extra", snap); err == nil {
		t.Fatal("open bundle limit not enforced")
	}
	k.mu.Lock()
	k.bundles["b0"].closed, k.bundles["b0"].baseline = true, nil
	k.mu.Unlock()
	if err := k.openBundle("extra", snap); err != nil {
		t.Fatalf("closed bundles must free a slot: %v", err)
	}
}
