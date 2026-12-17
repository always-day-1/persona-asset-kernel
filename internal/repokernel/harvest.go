package repokernel

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// HarvestScopeResult summarizes a deterministic harvestAgent scope enforcement
// pass on an L2 code worker's edited worktree.
type HarvestScopeResult struct {
	ModifiedFiles      []string `json:"modified_files"`
	RevertedPaths      []string `json:"reverted_paths,omitempty"`
	StrippedByproducts []string `json:"stripped_byproducts,omitempty"`
	RevertedCount      int      `json:"reverted_count"`
	StrippedCount      int      `json:"stripped_count"`
	AllowedPaths       []string `json:"allowed_paths,omitempty"`
	// StrippedArtifacts lists new compiled executables and scratch probe
	// files removed from the delta.
	StrippedArtifacts []string `json:"stripped_artifacts,omitempty"`
	// DiffStat summarises the harvested delta per file as line counts only.
	DiffStat *DiffStat `json:"diff_stat,omitempty"`
}

// SnapshotWorktree captures a read-only baseline snapshot of a controlled git
// worktree before running an isolated L2 code worker session.
func (k *Kernel) SnapshotWorktree(ctx context.Context, worktree string) (*wtSnapshot, string, error) {
	root, err := k.authorizedRepo(ctx, worktree)
	if err != nil {
		return nil, "", err
	}
	snap, err := k.takeSnapshot(ctx, root)
	if err != nil {
		return nil, "", err
	}
	return snap, root, nil
}

// ValidateGitRepo verifies that targetPath is an authorized directory backed
// by a valid git repository root within the configured controlled_paths.
func (k *Kernel) ValidateGitRepo(ctx context.Context, targetPath string) (string, error) {
	return k.authorizedRepo(ctx, targetPath)
}

// MaterializeIsolatedCopy captures a baseline snapshot of targetPath and
// materializes an isolated temporary working copy (without host .git metadata)
// for a sandboxed L2 code worker session. Callers must invoke cleanup.
func (k *Kernel) MaterializeIsolatedCopy(ctx context.Context, targetPath string) (*wtSnapshot, string, func(), error) {
	snap, _, err := k.SnapshotWorktree(ctx, targetPath)
	if err != nil {
		return nil, "", nil, err
	}
	var tempRoot string
	var ctrlPaths []string
	if k != nil && k.cfg != nil {
		tempRoot = k.cfg.Sidecar.TempRoot
		ctrlPaths = k.cfg.Domains.ControlledPaths
	}
	copyDir, err := config.MkdirTempL2(tempRoot, ctrlPaths, "asset-kernel-code-copy-")
	if err != nil {
		return nil, "", nil, err
	}
	cleanup := func() { _ = forceRemoveAll(copyDir) }
	if err := snap.materialize(copyDir); err != nil {
		cleanup()
		return nil, "", nil, err
	}
	return snap, copyDir, cleanup, nil
}

// HarvestWorktreeFromCopy runs harvestAgentWithDeps on editedCopy against base,
// enforces allowedPaths and strips dependency/cache byproducts, and atomically
// publishes ONLY the in-scope delta to the target worktree root.
func (k *Kernel) HarvestWorktreeFromCopy(
	ctx context.Context,
	base *wtSnapshot,
	editedCopy string,
	allowedPaths []string,
	depDirs []string,
) (HarvestScopeResult, error) {
	return k.HarvestCopyResult(ctx, base, editedCopy, allowedPaths, depDirs, true)
}

// HarvestCopyResult runs harvestAgentWithDeps on editedCopy against base,
// enforces allowedPaths and strips dependency/cache byproducts. When publish is
// true, ONLY the in-scope delta is atomically published to base.root; when
// publish is false, base.root stays untouched (zero-mutation isolated mode).
func (k *Kernel) HarvestCopyResult(
	ctx context.Context,
	base *wtSnapshot,
	editedCopy string,
	allowedPaths []string,
	depDirs []string,
	publish bool,
) (HarvestScopeResult, error) {
	return k.HarvestCopyResultForTarget(ctx, base, editedCopy, allowedPaths, depDirs, publish, "", "")
}

// HarvestCopyResultForTarget runs harvestAgentWithDeps on editedCopy against
// base and, when publish is true, acquires the worktree lock and revalidates
// read-only policy and target/snapshot directory identity immediately before
// (and as the seal guard of) publication.
func (k *Kernel) HarvestCopyResultForTarget(
	ctx context.Context,
	base *wtSnapshot,
	editedCopy string,
	allowedPaths []string,
	depDirs []string,
	publish bool,
	assetRef string,
	targetPath string,
) (HarvestScopeResult, error) {
	if base == nil {
		return HarvestScopeResult{}, errors.New("INVALID_BASE_SNAPSHOT")
	}
	allowedNorm, err := normalizeAllowedPaths(allowedPaths)
	if err != nil {
		return HarvestScopeResult{}, err
	}
	turn, err := k.harvestAgentWithDeps(editedCopy, base, allowedNorm, depDirs)
	if err != nil {
		return HarvestScopeResult{}, err
	}
	view := repoSnapshotView{before: base, after: turn.next}
	changes := view.changes()
	if publish {
		unlock := k.lockWorktree(base.root)
		defer unlock()
		if err := k.revalidatePublishTargetLocked(ctx, base, assetRef, targetPath); err != nil {
			return HarvestScopeResult{}, err
		}
		if len(changes) > 0 {
			seal := func() error {
				return k.revalidatePublishTargetLocked(ctx, base, assetRef, targetPath)
			}
			if err := view.publish(ctx, changes, seal); err != nil {
				return HarvestScopeResult{}, err
			}
		}
	}
	modified := make([]string, 0, len(changes))
	for _, ch := range changes {
		modified = append(modified, ch.Path)
	}
	sort.Strings(modified)
	sort.Strings(turn.strippedArtifacts)
	return HarvestScopeResult{
		ModifiedFiles:     modified,
		RevertedCount:     turn.reverted,
		StrippedCount:     turn.strippedByproducts,
		AllowedPaths:      allowedNorm,
		StrippedArtifacts: turn.strippedArtifacts,
		DiffStat:          diffStatOf(changes),
	}, nil
}

// revalidatePublishTargetLocked must be called while holding lockWorktree(base.root).
// It verifies that base.root still has the same directory identity as when
// snapshotted, remains authorized and non-read-only, and (when targetPath is
// provided) that targetPath still resolves to the exact same authorized git
// repository identity (os.SameFile) as base.
func (k *Kernel) revalidatePublishTargetLocked(ctx context.Context, base *wtSnapshot, assetRef, targetPath string) error {
	curBaseInfo, err := os.Lstat(base.root)
	if err != nil || !os.SameFile(curBaseInfo, base.info) {
		return errBaseChanged
	}
	if k != nil && len(k.roots) > 0 {
		authBase, authErr := k.authorizedRepo(ctx, base.root)
		if authErr != nil {
			return authErr
		}
		authInfo, statErr := os.Lstat(authBase)
		if statErr != nil || !os.SameFile(authInfo, base.info) {
			return errBaseChanged
		}
	}
	if strings.TrimSpace(targetPath) != "" && k != nil {
		// Check read-only policy on targetPath/base.root first so a symlink shift
		// onto a read-only repo fails closed with MODE_DENIED deterministically.
		if k.cfg != nil && k.cfg.Domains.IsReadOnlyTarget(assetRef, targetPath, base.root) {
			return errors.New("MODE_DENIED")
		}
		curTargetRoot, valErr := k.ValidateGitRepo(ctx, targetPath)
		if valErr != nil {
			return valErr
		}
		if k.cfg != nil && k.cfg.Domains.IsReadOnlyTarget(assetRef, targetPath, curTargetRoot, base.root) {
			return errors.New("MODE_DENIED")
		}
		curTargetInfo, statErr := os.Lstat(curTargetRoot)
		if statErr != nil || !os.SameFile(curTargetInfo, base.info) || !os.SameFile(curTargetInfo, curBaseInfo) {
			return errBaseChanged
		}
	} else if k != nil && k.cfg != nil && k.cfg.Domains.IsReadOnlyTarget(assetRef, base.root) {
		return errors.New("MODE_DENIED")
	}
	return nil
}

// HarvestWorktreeInPlace enforces the exact harvestAgent allowed_paths and
// dependency/byproduct stripping rules directly on a git worktree against
// baseCommit (or HEAD when baseCommit is empty).
//
// Any newly created dependency directories (e.g. node_modules, .pnpm-store,
// __pycache__) or byproduct globs are removed cleanly; any tracked file edited
// or deleted outside allowedPaths is restored from baseCommit; any untracked
// file/symlink outside allowedPaths is deleted.
func (k *Kernel) HarvestWorktreeInPlace(
	ctx context.Context,
	worktree string,
	baseCommit string,
	allowedPaths []string,
	depDirsOverride []string,
) (HarvestScopeResult, error) {
	return k.HarvestWorktreeInPlaceForTarget(ctx, worktree, baseCommit, allowedPaths, depDirsOverride, "", "", nil)
}

// HarvestWorktreeInPlaceForTarget enforces allowed_paths and dependency/byproduct
// stripping directly on a git worktree while holding lockWorktree. When
// expectedRoot / expectedInfo are supplied, it reauthorizes worktree and
// verifies both read-only policy and os.SameFile directory identity under the
// worktree lock before any destructive cleanup or git checkout runs.
func (k *Kernel) HarvestWorktreeInPlaceForTarget(
	ctx context.Context,
	worktree string,
	baseCommit string,
	allowedPaths []string,
	depDirsOverride []string,
	assetRef string,
	expectedRoot string,
	expectedInfo os.FileInfo,
) (HarvestScopeResult, error) {
	lockKey := strings.TrimSpace(expectedRoot)
	if lockKey == "" {
		var err error
		lockKey, err = canonicalDir(worktree)
		if err != nil {
			return HarvestScopeResult{}, err
		}
	}
	if k != nil {
		unlock := k.lockWorktree(lockKey)
		defer unlock()
	}
	if k != nil && k.cfg != nil && k.cfg.Domains.IsReadOnlyTarget(assetRef, worktree, expectedRoot) {
		return HarvestScopeResult{}, errors.New("MODE_DENIED")
	}
	root, err := canonicalDir(worktree)
	if err != nil {
		return HarvestScopeResult{}, err
	}
	// When the kernel has configured controlled_paths, enforce authorization
	// inside the worktree lock; standalone CLI callers without controlled_paths
	// operate on the validated git repo.
	if k != nil && len(k.roots) > 0 {
		authRoot, authErr := k.authorizedRepo(ctx, worktree)
		if authErr != nil {
			return HarvestScopeResult{}, authErr
		}
		root = authRoot
	}
	if k != nil && k.cfg != nil && k.cfg.Domains.IsReadOnlyTarget(assetRef, worktree, root, expectedRoot) {
		return HarvestScopeResult{}, errors.New("MODE_DENIED")
	}
	if expectedInfo != nil {
		curInfo, statErr := os.Lstat(root)
		if statErr != nil || !os.SameFile(curInfo, expectedInfo) {
			return HarvestScopeResult{}, errBaseChanged
		}
		if expectedRoot != "" {
			expCurInfo, statErr := os.Lstat(expectedRoot)
			if statErr != nil || !os.SameFile(expCurInfo, expectedInfo) || !os.SameFile(curInfo, expCurInfo) {
				return HarvestScopeResult{}, errBaseChanged
			}
		}
	}
	if strings.TrimSpace(baseCommit) == "" {
		headOut, err := k.gitCommand(ctx, root, "rev-parse", "HEAD").Output()
		if err != nil {
			return HarvestScopeResult{}, fmt.Errorf("resolve HEAD: %w", err)
		}
		baseCommit = strings.TrimSpace(string(headOut))
	}
	allowedNorm, err := normalizeAllowedPaths(allowedPaths)
	if err != nil {
		return HarvestScopeResult{}, err
	}

	var globs []string
	if k != nil && k.cfg != nil {
		globs = k.cfg.Gates.ByproductGlobs
	}
	depDirs := k.effectiveDepDirs(depDirsOverride)

	// 1. Query tracked files at baseCommit so we know what existed originally.
	trackedOut, err := k.gitCommand(ctx, root, "ls-tree", "-r", "-z", "--name-only", baseCommit).Output()
	if err != nil {
		return HarvestScopeResult{}, fmt.Errorf("list baseCommit tree: %w", err)
	}
	tracked := map[string]bool{}
	trackedDirs := map[string]bool{}
	for _, rel := range strings.Split(string(trackedOut), "\x00") {
		if rel == "" {
			continue
		}
		rel = filepath.ToSlash(rel)
		tracked[rel] = true
		for dir := filepath.Dir(rel); dir != "." && dir != "/"; dir = filepath.Dir(dir) {
			trackedDirs[filepath.ToSlash(dir)] = true
		}
	}

	var revertedPaths []string
	var strippedPaths []string
	var strippedArtifacts []string
	revertedSet := map[string]bool{}
	strippedSet := map[string]bool{}
	noteStripped := func(p string) {
		if !strippedSet[p] {
			strippedSet[p] = true
			strippedPaths = append(strippedPaths, p)
		}
	}
	noteReverted := func(p string) {
		if !revertedSet[p] {
			revertedSet[p] = true
			revertedPaths = append(revertedPaths, p)
		}
	}

	isInScope := func(rel string) bool {
		if len(allowedNorm) == 0 {
			return true
		}
		return pathAllowed(rel, allowedNorm)
	}

	// 2. Walk the worktree to strip dependency byproduct directories, byproduct
	//    globs, and any untracked out-of-scope files/symlinks.
	var removeTargets []string
	err = filepath.WalkDir(root, func(full string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, full)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return fs.SkipDir
			}
			if isDependencyDir(rel, entry.Name(), depDirs, allowedNorm) && !trackedDirs[rel] {
				removeTargets = append(removeTargets, rel)
				noteStripped(rel + "/")
				return fs.SkipDir
			}
			return nil
		}
		if tracked[rel] {
			return nil
		}
		// Untracked file or symlink.
		if isDependencyPath(rel, depDirs, allowedNorm) || matchesAnyGlob(globs, rel) {
			removeTargets = append(removeTargets, rel)
			noteStripped(rel)
			return nil
		}
		if entry.Type().IsRegular() && (isScratchProbe(rel) || hasCompiledBinaryMagic(full)) {
			removeTargets = append(removeTargets, rel)
			noteStripped(rel)
			if len(strippedArtifacts) < maxStrippedArtifacts {
				strippedArtifacts = append(strippedArtifacts, rel)
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || !entry.Type().IsRegular() || !isInScope(rel) {
			removeTargets = append(removeTargets, rel)
			noteReverted(rel)
			return nil
		}
		return nil
	})
	if err != nil {
		return HarvestScopeResult{}, err
	}

	for _, rel := range removeTargets {
		target := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.RemoveAll(target); err != nil {
			return HarvestScopeResult{}, fmt.Errorf("remove out-of-scope %s: %w", rel, err)
		}
	}

	// 3. Inspect tracked changes relative to baseCommit; restore any tracked
	//    file modified or deleted outside allowedPaths.
	diffOut, err := k.gitCommand(ctx, root, "diff", "--name-only", "-z", baseCommit, "--").Output()
	if err != nil {
		return HarvestScopeResult{}, fmt.Errorf("git diff against baseCommit: %w", err)
	}
	var restoreTracked []string
	for _, rel := range strings.Split(string(diffOut), "\x00") {
		if rel == "" {
			continue
		}
		rel = filepath.ToSlash(rel)
		if isDependencyPath(rel, depDirs, allowedNorm) {
			restoreTracked = append(restoreTracked, rel)
			noteStripped(rel)
			continue
		}
		if !isInScope(rel) {
			restoreTracked = append(restoreTracked, rel)
			noteReverted(rel)
		}
	}
	if len(restoreTracked) > 0 {
		args := append([]string{"checkout", baseCommit, "--"}, restoreTracked...)
		if out, err := k.gitCommand(ctx, root, args...).CombinedOutput(); err != nil {
			return HarvestScopeResult{}, fmt.Errorf("restore out-of-scope tracked files: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	// 4. Recompute clean modified file list relative to baseCommit (matching evaluator).
	if out, err := k.gitCommand(ctx, root, "add", "-A", "-f").CombinedOutput(); err != nil {
		return HarvestScopeResult{}, fmt.Errorf("stage clean diff: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	finalOut, err := k.gitCommand(ctx, root, "diff", "--cached", "--name-only", "-z", baseCommit).Output()
	_ = k.gitCommand(ctx, root, "reset", "-q", "HEAD").Run()
	if err != nil {
		return HarvestScopeResult{}, fmt.Errorf("collect clean diff names: %w", err)
	}
	var modified []string
	for _, rel := range strings.Split(string(finalOut), "\x00") {
		if rel != "" {
			modified = append(modified, filepath.ToSlash(rel))
		}
	}
	sort.Strings(modified)
	sort.Strings(revertedPaths)
	sort.Strings(strippedPaths)
	sort.Strings(strippedArtifacts)

	return HarvestScopeResult{
		ModifiedFiles:      modified,
		RevertedPaths:      revertedPaths,
		StrippedByproducts: strippedPaths,
		RevertedCount:      len(revertedPaths),
		StrippedCount:      len(strippedPaths),
		AllowedPaths:       allowedNorm,
		StrippedArtifacts:  strippedArtifacts,
	}, nil
}

func normalizeAllowedPaths(paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") || strings.ContainsAny(trimmed, "\\\x00\r\n") {
			return nil, fmt.Errorf("PATH_TRAVERSAL_DENIED: invalid allowed path %q", raw)
		}
		norm := normalizeRelPath(trimmed)
		if norm == "" {
			continue
		}
		out = append(out, norm)
	}
	return out, nil
}
