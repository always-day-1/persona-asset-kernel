package repokernel

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func w4Kernel(t *testing.T) (*Kernel, string) {
	t.Helper()
	dir, _ := initHarvestGitRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(dir)}
	return New(cfg, nil), dir
}

func TestW4_CumulativeDiffStatRevertAndContentFree(t *testing.T) {
	k, dir := w4Kernel(t)
	// Pre-existing session work on disk: one tracked edit, one new file.
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\nexport const w = 3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "secret_name.mjs"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	onDisk := k.CumulativeDiffStat(context.Background(), dir)
	if onDisk == nil || *onDisk != (CumulativeDiffStat{Scope: DiffScopeSessionBase, FilesChanged: 2, Insertions: 5, Deletions: 1}) {
		t.Fatalf("on-disk cumulative %+v", onDisk)
	}
	// This call restores the tracked file to HEAD and deletes the new file:
	// both leave the session total, while the last-call delta still counts them.
	base, copyDir, cleanup, err := k.MaterializeIsolatedCopy(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := os.WriteFile(filepath.Join(copyDir, "scripts", "shot.mjs"), []byte("export const v = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(copyDir, "scripts", "secret_name.mjs")); err != nil {
		t.Fatal(err)
	}
	plan, err := k.PlanCopyHarvest(context.Background(), base, copyDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if last := plan.Result().DiffStat; last == nil || last.Scope != DiffScopeLastCall || last.FilesChanged != 2 {
		t.Fatalf("last-call delta %+v", last)
	}
	cum := plan.CumulativeDiffStat(context.Background(), true)
	if cum == nil || cum.FilesChanged != 0 || cum.Insertions != 0 || cum.Deletions != 0 || cum.Approximate {
		t.Fatalf("revert to HEAD must leave nothing: %+v", cum)
	}
	// Not applying the pending delta reports the target as it is.
	if before := plan.CumulativeDiffStat(context.Background(), false); before == nil || *before != *onDisk {
		t.Fatalf("pending=false %+v != on-disk %+v", before, onDisk)
	}
	encoded, _ := json.Marshal(onDisk)
	var keys map[string]any
	_ = json.Unmarshal(encoded, &keys)
	got := make([]string, 0, len(keys))
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"approximate", "deletions", "files_changed", "insertions", "scope"}) {
		t.Fatalf("cumulative receipt must carry totals only: %s", encoded)
	}
	if strings.Contains(string(encoded), "secret_name") || strings.Contains(string(encoded), "export") || strings.Contains(string(encoded), dir) {
		t.Fatalf("cumulative receipt leaked a path or content: %s", encoded)
	}
}

func TestW4_CumulativeDiffStatBoundedScan(t *testing.T) {
	k, dir := w4Kernel(t)
	// More untracked files than the read bound: every file still counts,
	// lines are read for the first maxCumulativeReads only and the total is
	// marked approximate instead of scanning without limit.
	n := maxCumulativeReads + 25
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("gen_%03d.txt", i)), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cum := k.CumulativeDiffStat(context.Background(), dir)
	if cum == nil || !cum.Approximate || cum.FilesChanged != n || cum.Insertions != maxCumulativeReads {
		t.Fatalf("bounded scan %+v (files=%d)", cum, n)
	}
	// Ignored build output is never read or counted.
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("gen_*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cum := k.CumulativeDiffStat(context.Background(), dir); cum == nil || cum.FilesChanged != 1 || cum.Approximate {
		t.Fatalf("ignored files must be skipped: %+v", cum)
	}
	// Not a repository, an empty root or a cancelled context: no receipt.
	if k.CumulativeDiffStat(context.Background(), t.TempDir()) != nil || k.CumulativeDiffStat(context.Background(), " ") != nil {
		t.Fatal("non-repository must yield no cumulative receipt")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if k.CumulativeDiffStat(ctx, dir) != nil {
		t.Fatal("cancelled context must yield no cumulative receipt")
	}
	var nilPlan *CopyHarvestPlan
	if nilPlan.CumulativeDiffStat(context.Background(), true) != nil {
		t.Fatal("nil plan must yield nil")
	}
}

func TestW4_CumulativeDiffStatSymlinkedRootKeepsNoFollowBoundary(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{dir}
	k := New(cfg, nil)
	ctx := context.Background()

	// A symlinked repo root resolving inside controlled_paths (and macOS
	// /var -> /private/var) must canonicalize cleanly so untracked regular files
	// are counted accurately.
	alias := filepath.Join(t.TempDir(), "repo-alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\nexport const w = 3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "added.mjs"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cum := k.CumulativeDiffStat(ctx, alias)
	if cum == nil || *cum != (CumulativeDiffStat{Scope: DiffScopeSessionBase, FilesChanged: 2, Insertions: 5, Deletions: 1, Approximate: false}) {
		t.Fatalf("symlinked repo root cumulative = %+v", cum)
	}
	prior := k.PriorChanges(ctx, alias, 10)
	if prior == nil || prior.FilesChanged != 2 || prior.Insertions != 5 || prior.Deletions != 1 || len(prior.Files) != 2 ||
		prior.Files[0] != (PriorChangedFile{Path: "scripts/added.mjs", Added: 3}) ||
		prior.Files[1] != (PriorChangedFile{Path: "scripts/shot.mjs", Added: 2, Deleted: 1}) {
		t.Fatalf("symlinked repo root prior changes = %+v", prior)
	}

	// Untracked symlinks INSIDE the repo must still be rejected by readObject's
	// safeJoin/O_NOFOLLOW boundary and never read outside targets.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("s1\ns2\ns3\ns4\ns5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(dir, "scripts", "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linked_dir")); err != nil {
		t.Fatal(err)
	}
	cumWithEscape := k.CumulativeDiffStat(ctx, alias)
	if cumWithEscape == nil || !cumWithEscape.Approximate || cumWithEscape.Insertions != 5 || cumWithEscape.Deletions != 1 {
		t.Fatalf("symlink escape inside repo must stay rejected (approximate, no outside lines): %+v", cumWithEscape)
	}
	priorWithEscape := k.PriorChanges(ctx, alias, 10)
	if priorWithEscape == nil {
		t.Fatal("expected prior changes with escape entries")
	}
	for _, f := range priorWithEscape.Files {
		if (f.Path == "scripts/escape.txt" || f.Path == "linked_dir") && f.Added != 0 {
			t.Fatalf("symlink escape %q leaked line count %d", f.Path, f.Added)
		}
	}

	// A symlink inside controlled_paths pointing to a repo outside controlled_paths
	// must be refused fail-closed.
	outsideRepo, _ := initHarvestGitRepo(t)
	outsideLink := filepath.Join(dir, "escape-repo")
	if err := os.Symlink(outsideRepo, outsideLink); err != nil {
		t.Fatal(err)
	}
	if got := k.CumulativeDiffStat(ctx, outsideLink); got != nil {
		t.Fatalf("unauthorized symlinked repo root must return nil, got %+v", got)
	}
	if got := k.PriorChanges(ctx, outsideLink, 10); got != nil {
		t.Fatalf("unauthorized symlinked repo root prior changes must return nil, got %+v", got)
	}

	// Empty controlled_paths must fail closed rather than reading arbitrary host directories.
	emptyKernel := New(config.Default(), nil)
	if got := emptyKernel.CumulativeDiffStat(ctx, dir); got != nil {
		t.Fatalf("empty controlled_paths must return nil, got %+v", got)
	}
	if got := emptyKernel.PriorChanges(ctx, dir, 10); got != nil {
		t.Fatalf("empty controlled_paths prior changes must return nil, got %+v", got)
	}

	// A subdirectory repo_ref must not widen to the enclosing repository.
	subCfg := config.Default()
	subCfg.Domains.ControlledPaths = []string{dir}
	sub := filepath.Join(dir, "scripts")
	subCfg.Domains.RepoRefs = map[string]string{"sub_only": sub}
	subKernel := New(subCfg, nil)
	if got := subKernel.CumulativeDiffStat(ctx, sub); got != nil {
		t.Fatalf("subdirectory repo_ref must return nil, got %+v", got)
	}
	if got := subKernel.PriorChanges(ctx, sub, 10); got != nil {
		t.Fatalf("subdirectory repo_ref prior changes must return nil, got %+v", got)
	}
}
