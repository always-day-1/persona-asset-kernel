package repokernel

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

// initDocRepo creates a git repo with a runbook and gate scripts. The scripts
// simulate gates that leave cache byproducts or undeclared side effects.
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
		"docs/runbook.md":    "# Backup\n\nTotals: 72=35/32/5\n\nSee [guide](https://example.com/guide).\nOld step: copy git repo.\n",
		"docs/other.md":      "untouched\n",
		"scripts/ok.sh":      "exit 0\n",
		"scripts/pycache.sh": "mkdir -p docs/__pycache__ && echo x > docs/__pycache__/m.pyc && echo cov > coverage.out && echo tmp > build.tmp\n",
		"scripts/rogue.sh":   "echo rogue > docs/other.md\n",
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
	k := New(config.Default(), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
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
				{ID: "cache-gate", Command: "sh scripts/pycache.sh", ByproductGlobs: []string{"*.tmp"}},
				{ID: "ok", Command: "sh scripts/ok.sh"},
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
	k := New(config.Default(), nil, llmMock)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:            "d1-creds",
		Intent:            "rewrite backup step",
		Worktree:          dir,
		AllowedPaths:      []string{"docs/runbook.md"},
		RequiredGates:     []string{"sh scripts/ok.sh"},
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
	k2 := New(config.Default(), nil, fixedLLM(editJSON("docs/runbook.md", strings.Replace(seed, "Old step: copy git repo.", "New step: incremental snapshot.", 1))))
	r2 := k2.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "d1-legacy", Intent: "x", Worktree: dir2, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"sh scripts/ok.sh"},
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
	k := New(config.Default(), nil, llmMock)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "d2-inv", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"sh scripts/ok.sh"},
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
	k2 := New(config.Default(), nil, llmMock)
	before := llmMock.calls
	r2 := k2.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "bad-contract", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"sh scripts/ok.sh"},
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
	k := New(config.Default(), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "rogue", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		MaxTurns: 1,
		Contract: packet.Contract{ExecutableGates: []packet.ExecutableGate{{ID: "rogue", Command: "sh scripts/rogue.sh"}}},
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
	k := New(config.Default(), nil, fixedLLM(editJSON("docs/runbook.md", goodRunbook)))
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID: "dirty", Intent: "x", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"sh scripts/ok.sh"},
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
	k := New(config.Default(), nil, multi)
	ctx := context.Background()
	gate := []string{"sh scripts/ok.sh"}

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
		JointGates:      []packet.ExecutableGate{{ID: "final", Command: "sh scripts/pycache.sh", ByproductGlobs: []string{"*.tmp"}}},
		Invariants:      []packet.Invariant{{ID: "totals", Paths: []string{"docs/*.md"}, Literal: "72=35/32/5", Mode: packet.InvariantExact, Expected: 2}},
	}
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint})
	if rc.Status != receipt.StatusOK || rc.Metrics.DiffFilesCount != 2 {
		t.Fatalf("expected bundle OK over 2 files, got %+v", rc)
	}
	mustValid(t, rc)
	if _, err := os.Stat(filepath.Join(dir, "coverage.out")); !os.IsNotExist(err) {
		t.Fatalf("joint gate byproducts must be cleaned")
	}
	// A broken joint invariant fails the bundle.
	joint.Invariants[0].Expected = 3
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: joint})
	if rc.Status != receipt.StatusGateFailed || !hasCode(rc, "INVARIANT_BROKEN:TOTALS") {
		t.Fatalf("expected joint invariant failure, got %+v", rc)
	}
	// Unknown bundles are refused.
	rc = k.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{BundleID: "nope", RequiredPackets: []string{"p1"}}})
	if rc.Status != receipt.StatusPolicyDenied || !hasCode(rc, "BUNDLE_UNKNOWN") {
		t.Fatalf("expected BUNDLE_UNKNOWN, got %+v", rc)
	}
}

func TestVerifyGateCleansByproducts(t *testing.T) {
	dir := initDocRepo(t)
	k := New(config.Default(), nil, nil)
	res, err := k.VerifyGate(context.Background(), VerifyGateRequest{Worktree: dir, Gate: "sh scripts/pycache.sh", ByproductGlobs: []string{"build.tmp"}})
	if err != nil || !res.Passed || res.ByproductsCleaned != 3 {
		t.Fatalf("expected 3 cleaned byproducts, got %+v err=%v", res, err)
	}
	out, _ := exec.Command("git", "-C", dir, "status", "--porcelain").Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("worktree must be clean after gate, got %q", out)
	}
}

func TestVerifyGateFromSubdirectoryUsesRepoRoot(t *testing.T) {
	dir := initDocRepo(t)
	_ = os.WriteFile(filepath.Join(dir, "docs/mk.sh"), []byte("echo x > ../coverage.out\n"), 0o644)
	exec.Command("git", "-C", dir, "add", ".").Run()
	exec.Command("git", "-C", dir, "commit", "-m", "mk").Run()
	k := New(config.Default(), nil, nil)
	res, err := k.VerifyGate(context.Background(), VerifyGateRequest{Worktree: filepath.Join(dir, "docs"), Gate: "sh mk.sh"})
	if err != nil || !res.Passed || res.ByproductsCleaned != 1 {
		t.Fatalf("expected byproduct cleaned from repo root, got %+v err=%v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "coverage.out")); !os.IsNotExist(err) {
		t.Fatalf("coverage.out must be removed")
	}
}
