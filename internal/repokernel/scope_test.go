package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestGatePolicyRejectsUntrustedRecipes(t *testing.T) {
	dir := initDocRepo(t)
	ctx := context.Background()
	cfg := repoTestConfig(dir)
	cfg.Gates.AllowedCommands = []string{"sh", "go", "make"}
	model := fixedLLM(editJSON("docs/runbook.md", "denied"))
	kernel := New(cfg, nil, model)
	for _, cmd := range []string{
		"go test ./...", "go_test ./...", "go_test\n", "go test ../...", "/tmp/go test ./...",
		"go test -exec=runner ./...", "go vet -vettool=runner ./...", "go run .", "sh scripts/run.sh", "make",
	} {
		res, err := kernel.VerifyGate(ctx, VerifyGateRequest{Worktree: dir, Gate: cmd})
		if err == nil || res.Passed || !slices.Contains(res.RuleCodes, "GATE_COMMAND_DENIED") {
			t.Errorf("accepted direct command %q: %+v %v", cmd, res, err)
		}
		cfg.Gates.Presets["go_vet"] = cmd
		if _, err := kernel.recipe("go_vet", 1); err == nil {
			t.Errorf("accepted incorrectly configured preset %q", cmd)
		}
	}
	for _, timeout := range []int{-1, 181, 1 << 30} {
		if _, err := kernel.recipe("go_test", timeout); err == nil {
			t.Errorf("unbounded timeout %d", timeout)
		}
	}
	cfg.Gates.AllowedCommands = []string{"sh"}
	if _, err := kernel.recipe("go_test", 0); err == nil {
		t.Fatal("ignored executable allowlist")
	}
	res := kernel.ExecPacket(ctx, RepoExecPacketRequest{
		TaskID: "denied", Intent: "update", Worktree: dir, AllowedPaths: []string{"docs/runbook.md"},
		RequiredGates: []string{"go_test"},
	})
	if res.Status != receipt.StatusPolicyDenied || !hasCode(res, "GATE_COMMAND_DENIED") || model.calls != 0 {
		t.Fatalf("packet must reject before requesting edits: %+v", res)
	}
	joint := kernel.CloseBundle(ctx, BundleCloseRequest{Worktree: dir, JointContract: packet.JointContract{
		BundleID: "denied", RequiredPackets: []string{"denied"}, JointGates: []packet.ExecutableGate{{ID: "gate", Command: "make"}},
	}})
	if !hasCode(joint, "GATE_COMMAND_DENIED") {
		t.Fatalf("joint gate bypassed policy: %+v", joint)
	}
}

func TestRepositoryAuthorizationBeforeProviderOrModel(t *testing.T) {
	ctx := context.Background()
	dir := initTempGitGoRepo(t, "https://example.com/project/repo.git")
	other := initDocRepo(t)
	provider := &mockVCS{}
	model := fixedLLM(editJSON("docs/runbook.md", "denied"))
	kernel := New(repoTestConfig(dir), provider, model)
	if _, err := New(config.Default(), nil, nil).authorizedDir(dir); err == nil {
		t.Fatal("empty root list must deny access")
	}
	for _, req := range []DraftPRRequest{
		{Worktree: other, Title: "outside"},
		{Worktree: dir, Title: "wrong repo", RepoSlug: "unrelated/repo"},
		{Worktree: dir, Title: "wrong head", HeadBranch: "other"},
		{Worktree: dir, Title: "invalid base", BaseBranch: "-option"},
	} {
		if _, err := kernel.DraftPR(ctx, req); err == nil || provider.last.Title != "" {
			t.Fatalf("unauthorized draft reached provider: %+v", req)
		}
	}
	if _, err := kernel.VerifyGate(ctx, VerifyGateRequest{Worktree: other, Gate: "go_vet"}); err == nil {
		t.Fatal("gate outside configured roots")
	}
	if _, err := kernel.Tree(ctx, TreeRequest{Worktree: other}); err == nil {
		t.Fatal("tree outside configured roots")
	}
	if _, err := kernel.Slice(ctx, tier.L2, SliceRequest{Worktree: other, File: "docs/runbook.md"}); err == nil {
		t.Fatal("slice outside configured roots")
	}
	res := kernel.ExecPacket(ctx, RepoExecPacketRequest{
		Intent: "update", Worktree: other, AllowedPaths: []string{"docs/runbook.md"}, RequiredGates: []string{"go_test"},
	})
	if !hasCode(res, "WORKTREE_DENIED") || model.calls != 0 {
		t.Fatalf("unauthorized root reached model: %+v", res)
	}
}

func TestObjectScopeRejectsLinksAndTraversal(t *testing.T) {
	dir := initDocRepo(t)
	other := writeTree(t, map[string]string{"target.go": "outside"})
	ctx := context.Background()
	model := fixedLLM(editJSON("linked/target.go", "denied"))
	kernel := New(repoTestConfig(dir), nil, model)
	for name, target := range map[string]string{
		"linked": other, "dangling": filepath.Join(other, "new"), "alias": filepath.Join(dir, "docs"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(other, "target.go"), filepath.Join(dir, "hard.go")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"linked/target.go", "linked/missing/child", "dangling", "alias/other.md", "../escape", "docs/../go.mod", ".git/config", "/tmp"} {
		if _, err := safeJoin(dir, path); err == nil {
			t.Errorf("unsafe join %q", path)
		}
		files, _ := loadAllowedFileContextWithAudit(dir, []string{path}, "", 512, 512)
		if len(files) != 0 {
			t.Errorf("unsafe context %q", path)
		}
		if _, err := kernel.Slice(ctx, tier.L2, SliceRequest{Worktree: dir, File: path}); err == nil {
			t.Errorf("unsafe slice %q", path)
		}
		res := kernel.ExecPacket(ctx, RepoExecPacketRequest{
			Intent: "update", Worktree: dir, AllowedPaths: []string{path}, RequiredGates: []string{"go_test"},
		})
		if res.Status != receipt.StatusPolicyDenied || model.calls != 0 {
			t.Errorf("unsafe prompt %q: %+v", path, res)
		}
	}
	if _, err := kernel.Tree(ctx, TreeRequest{Worktree: dir, Subpath: "linked"}); err == nil {
		t.Fatal("tree followed link")
	}
	if result := kernel.ExecPacket(ctx, RepoExecPacketRequest{Intent: "update", Worktree: dir, AllowedPaths: []string{"hard.go"}, RequiredGates: []string{"go_test"}}); result.Status != receipt.StatusPolicyDenied || model.calls != 0 {
		t.Fatal("hard link write target reached model")
	}
	snap, err := kernel.takeSnapshot(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	copyDir := t.TempDir()
	if err := snap.materialize(copyDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(copyDir, "linked")); !os.IsNotExist(err) {
		t.Fatal("external symlink reached gate")
	}
	if info, err := os.Stat(filepath.Join(copyDir, "hard.go")); err != nil || !regularFile(info) {
		t.Fatal("gate retained hard link")
	}
	if readFile(t, other, "target.go") != "outside" {
		t.Fatal("outside object changed")
	}
}

func TestEditRevalidatesScopeAfterModel(t *testing.T) {
	dir := initDocRepo(t)
	other := writeTree(t, map[string]string{"other.md": "outside"})
	model := &mockRepoLLM{fn: func(int, llm.CompletionRequest) (llm.CompletionResponse, error) {
		if err := os.Rename(filepath.Join(dir, "docs"), filepath.Join(dir, "previous")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(other, filepath.Join(dir, "docs")); err != nil {
			t.Fatal(err)
		}
		return llm.CompletionResponse{Content: editJSON("docs/other.md", "denied")}, nil
	}}
	res := New(repoTestConfig(dir), nil, model).ExecPacket(context.Background(), RepoExecPacketRequest{
		Intent: "edit", Worktree: dir, AllowedPaths: []string{"docs"}, RequiredGates: []string{"go_vet"},
	})
	if !hasCode(res, "PATH_TRAVERSAL_DENIED") || readFile(t, other, "other.md") != "outside" {
		t.Fatalf("path changed after prompt: %+v", res)
	}
}

func TestPublishRollbackReadbackAndUncertainty(t *testing.T) {
	ctx := context.Background()
	dir := initDocRepo(t)
	path := filepath.Join(dir, "docs/other.md")
	if err := os.WriteFile(path, []byte("local"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o750); err != nil {
		t.Fatal(err)
	}
	before, err := New(repoTestConfig(dir), nil, nil).takeSnapshot(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	view := repoSnapshotView{before: before, after: before.edit()}
	for _, rel := range []string{"docs/other.md", "docs/new.md", "new/nested/created.md"} {
		view.after.files[rel] = fileState{exists: true, mode: 0o644, data: []byte("changed")}
	}
	changes := view.changes()
	sealErr := errors.New("audit failed")
	err = view.publish(ctx, changes, func() error { return sealErr })
	if !errors.Is(err, sealErr) || !before.matches(ctx) {
		t.Fatalf("dirty state and mode were not restored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Fatal("rollback left newly created directories")
	}
	other := writeTree(t, map[string]string{"target": "outside"})
	err = view.publish(ctx, changes, func() error {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(other, "target"), path); err != nil {
			t.Fatal(err)
		}
		return sealErr
	})
	if !errors.Is(err, errUncertain) || readFile(t, other, "target") != "outside" {
		t.Fatalf("unsafe rollback not reported: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs/new.md")); !os.IsNotExist(err) {
		t.Fatal("other rollback steps were skipped")
	}
	kernel := New(repoTestConfig(dir), nil, fixedLLM("{}"))
	kernel.quarantine(dir)
	res := kernel.ExecPacket(ctx, RepoExecPacketRequest{
		Intent: "update", Worktree: dir, AllowedPaths: []string{"docs/new.md"}, RequiredGates: []string{"go_vet"},
	})
	if res.Status != receipt.StatusError || !hasCode(res, "REPO_STATE_UNCERTAIN") {
		t.Fatalf("uncertain repository accepted: %+v", res)
	}
	mustValid(t, res)
}

func TestPublishRefusesChangedBaseline(t *testing.T) {
	ctx := context.Background()
	dir := initDocRepo(t)
	before, err := New(repoTestConfig(dir), nil, nil).takeSnapshot(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	view := repoSnapshotView{before: before, after: before.edit()}
	view.after.files["docs/other.md"] = fileState{data: []byte("proposal"), exists: true, mode: 0o644}
	if err := os.WriteFile(filepath.Join(dir, "docs/other.md"), []byte("concurrent edit"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = view.publish(ctx, view.changes(), func() error { return nil })
	if !errors.Is(err, errBaseChanged) || readFile(t, dir, "docs/other.md") != "concurrent edit" {
		t.Fatalf("concurrent edit lost: %v", err)
	}
}

func TestSubdirectoryRefCannotClimbToRepository(t *testing.T) {
	ctx := context.Background()
	dir := initDocRepo(t)
	sub := filepath.Join(dir, "docs")
	cfg := repoTestConfig(dir)
	cfg.Domains.RepoRefs = map[string]string{"sub": sub}
	kernel := New(cfg, nil, fixedLLM(`{"issues":[]}`))
	if _, err := kernel.authorizedRepo(ctx, sub); err == nil {
		t.Fatal("subdirectory ref widened to its repository")
	}
	if r := kernel.ReviewPacket(ctx, ReviewPacketRequest{Worktree: sub, Intent: "review", Paths: []string{"runbook.md"}}); r.Status != receipt.StatusPolicyDenied {
		t.Fatalf("review through subdirectory ref: %+v", r)
	}
	cfg.Domains.RepoRefs["whole"] = dir
	if root, err := kernel.authorizedRepo(ctx, sub); err != nil || root != dir {
		t.Fatalf("repository ref refused: %q %v", root, err)
	}
	delete(cfg.Domains.RepoRefs, "sub")
	if root, err := kernel.authorizedRepo(ctx, dir); err != nil || root != dir {
		t.Fatalf("repository root ref refused: %q %v", root, err)
	}
	cfg.Domains.RepoRefs = map[string]string{}
	if _, err := kernel.authorizedRepo(ctx, sub); err != nil {
		t.Fatalf("unregistered controlled worktree refused: %v", err)
	}
}
