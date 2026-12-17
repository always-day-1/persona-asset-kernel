package sidecar

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

type refusingExecutor struct{ t *testing.T }

func (e refusingExecutor) Execute(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	e.t.Fatal("worker must not execute code on a read-only handle")
	return SessionOutput{}, nil
}

func TestWorkerRefusesCodeOnReadOnlyRef(t *testing.T) {
	cfg := config.Default()
	cfg.Domains.ReadOnlyRefs = []string{"kb"}
	w := NewWorker(cfg, nil, nil, nil, refusingExecutor{t})
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "kb", AssetType: "repo", TargetPath: t.TempDir(), TaskBrief: "edit",
	})
	if err == nil || err.Error() != "MODE_DENIED" {
		t.Fatalf("want MODE_DENIED, got %v", err)
	}
}

func TestWorkerRefusesCodeOnReadOnlyAliasAndPrePublishShift(t *testing.T) {
	base := t.TempDir()
	roRepo := filepath.Join(base, "ReadOnlyRepo")
	workRepo := filepath.Join(base, "WritableRepo")
	for _, repo := range []string{roRepo, workRepo} {
		if err := os.MkdirAll(repo, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "main.txt"), []byte("v1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"init", "-q"},
			{"config", "user.email", "test@example.com"},
			{"config", "user.name", "Test"},
			{"add", "main.txt"},
			{"commit", "-q", "-m", "init"},
		} {
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
		}
	}

	// 1. Symlink or APFS mixed-case alias pointing at ReadOnlyRepo under a
	//    different handle name MUST be refused by Worker.Run.
	symAlias := filepath.Join(base, "alias_link")
	if err := os.Symlink(roRepo, symAlias); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{base}
	cfg.Domains.RepoRefs = map[string]string{"ro": roRepo, "alias": symAlias}
	cfg.Domains.ReadOnlyRefs = []string{"ro"}
	w := NewWorker(cfg, nil, repokernel.New(cfg, nil), nil, refusingExecutor{t})
	if _, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "alias", AssetType: "repo", TargetPath: symAlias, TaskBrief: "edit",
	}); err == nil || err.Error() != "MODE_DENIED" {
		t.Fatalf("symlink alias to read-only repo accepted: %v", err)
	}

	lowerRO := filepath.Join(base, strings.ToLower(filepath.Base(roRepo)))
	if _, err := os.Stat(lowerRO); err == nil {
		cfg.Domains.RepoRefs["case_alias"] = lowerRO
		if _, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
			Mode: "code", AssetRef: "case_alias", AssetType: "repo", TargetPath: lowerRO, TaskBrief: "edit",
		}); err == nil || err.Error() != "MODE_DENIED" {
			t.Fatalf("APFS mixed-case alias to read-only repo accepted: %v", err)
		}
	}

	// 2. Pre-publication revalidation: destination starts as a symlink to a
	//    distinct writable worktree, then flips to ReadOnlyRepo mid-execution;
	//    publication MUST fail closed with MODE_DENIED and leave ReadOnlyRepo intact.
	flipLink := filepath.Join(base, "active_work")
	if err := os.Symlink(workRepo, flipLink); err != nil {
		t.Fatal(err)
	}
	flipCfg := config.Default()
	flipCfg.Domains.ControlledPaths = []string{base}
	flipCfg.Domains.RepoRefs = map[string]string{"ro": roRepo, "active": flipLink}
	flipCfg.Domains.ReadOnlyRefs = []string{"ro"}
	flipExec := fnExecutor(func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		_ = os.Remove(flipLink)
		if err := os.Symlink(roRepo, flipLink); err != nil {
			t.Fatal(err)
		}
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "done"}}, nil
	})
	wFlip := NewWorker(flipCfg, nil, repokernel.New(flipCfg, nil), nil, flipExec)
	if _, err := wFlip.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "active", AssetType: "repo", TargetPath: flipLink, TaskBrief: "edit",
	}); err == nil || err.Error() != "MODE_DENIED" {
		t.Fatalf("pre-publish flip to read-only repo accepted: %v", err)
	}

	// 3. Pre-publication target identity shift to a DIFFERENT writable repo MUST
	//    also fail closed (WORKTREE_BASE_CHANGED) instead of publishing across repos.
	otherWritable := filepath.Join(base, "OtherWritableRepo")
	if err := os.MkdirAll(otherWritable, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherWritable, "main.txt"), []byte("other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"add", "main.txt"},
		{"commit", "-q", "-m", "init"},
	} {
		cmd := exec.Command("git", append([]string{"-C", otherWritable}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	_ = os.Remove(flipLink)
	if err := os.Symlink(workRepo, flipLink); err != nil {
		t.Fatal(err)
	}
	shiftExec := fnExecutor(func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		_ = os.Remove(flipLink)
		if err := os.Symlink(otherWritable, flipLink); err != nil {
			t.Fatal(err)
		}
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "done"}}, nil
	})
	wShift := NewWorker(flipCfg, nil, repokernel.New(flipCfg, nil), nil, shiftExec)
	if _, err := wShift.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "active", AssetType: "repo", TargetPath: flipLink, TaskBrief: "edit",
	}); err == nil || !strings.Contains(err.Error(), "WORKTREE_BASE_CHANGED") {
		t.Fatalf("pre-publish shift to different writable repo accepted: %v", err)
	}
}

type fnExecutor func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error)

func (f fnExecutor) Execute(ctx context.Context, req mcp.SidecarWorkerRequest, snap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
	return f(ctx, req, snap)
}
