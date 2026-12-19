package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func configDefaultControlled(path string) *config.Config {
	c := config.Default()
	c.Domains.ControlledPaths = []string{path}
	return c
}

func TestWP04InPlaceGuardedRefusesPreexistingDirtyTracked(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := configDefaultControlled(filepath.Dir(dir))
	k := New(cfg, nil)
	ctx := context.Background()

	// User already has an uncommitted out-of-scope edit before the session.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# user pre-existing work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseline, err := k.CaptureInPlaceBaseline(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !baseline.dirtyTracked["README.md"] {
		t.Fatal("baseline must record pre-existing README.md dirt")
	}

	// Executor then also edits the in-scope file.
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err = k.HarvestWorktreeInPlaceGuarded(ctx, dir, "", []string{"scripts/"}, nil, baseline)
	if !errors.Is(err, errPreexistingDirty) || !strings.Contains(err.Error(), "README.md") {
		t.Fatalf("expected REPO_PREEXISTING_DIRTY naming README.md, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if string(got) != "# user pre-existing work\n" {
		t.Fatalf("pre-existing user change must be untouched, got %q", got)
	}
	// In-scope executor edit is also left in place because the whole harvest
	// fails closed before any mutation.
	shot, _ := os.ReadFile(filepath.Join(dir, "scripts", "shot.mjs"))
	if string(shot) != "export const v = 2;\n" {
		t.Fatalf("guard must fail before any mutation, shot=%q", shot)
	}
}

func TestWP04InPlaceGuardedRefusesPreexistingUntracked(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := configDefaultControlled(filepath.Dir(dir))
	k := New(cfg, nil)
	ctx := context.Background()

	userFile := filepath.Join(dir, "user_notes.txt")
	if err := os.WriteFile(userFile, []byte("my notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseline, err := k.CaptureInPlaceBaseline(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	_, err = k.HarvestWorktreeInPlaceGuarded(ctx, dir, "", []string{"scripts/"}, nil, baseline)
	if !errors.Is(err, errPreexistingDirty) {
		t.Fatalf("expected REPO_PREEXISTING_DIRTY for untracked file, got %v", err)
	}
	if got, err := os.ReadFile(userFile); err != nil || string(got) != "my notes\n" {
		t.Fatalf("pre-existing untracked file must survive, got %q err=%v", got, err)
	}
}

func TestWP04InPlaceGuardedAllowsSessionChanges(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := configDefaultControlled(filepath.Dir(dir))
	k := New(cfg, nil)
	ctx := context.Background()

	// Clean baseline: anything the executor changes afterwards is fair game.
	baseline, err := k.CaptureInPlaceBaseline(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# agent out of scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := k.HarvestWorktreeInPlaceGuarded(ctx, dir, "", []string{"scripts/"}, nil, baseline)
	if err != nil {
		t.Fatalf("session-only changes must be harvested: %v", err)
	}
	if len(res.ModifiedFiles) != 1 || res.ModifiedFiles[0] != "scripts/shot.mjs" {
		t.Fatalf("unexpected modified: %+v", res.ModifiedFiles)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if string(got) != "# demo\n" {
		t.Fatalf("agent out-of-scope edit should be reverted, got %q", got)
	}
}

func TestWP04InPlaceUnguardedKeepsOperatorRestoreSemantics(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := configDefaultControlled(filepath.Dir(dir))
	k := New(cfg, nil)
	// Explicit operator/CLI path (nil baseline) still restores dirty files.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# arbitrary dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := k.HarvestWorktreeInPlace(context.Background(), dir, "", []string{"scripts/"}, nil); err != nil {
		t.Fatalf("unguarded harvest should keep legacy semantics: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if string(got) != "# demo\n" {
		t.Fatalf("legacy operator harvest expected restore, got %q", got)
	}
}
