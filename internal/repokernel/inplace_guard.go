package repokernel

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
)

// InPlaceBaseline records the dirty state of an in-place target worktree
// immediately before an executor session starts. It lets guarded harvesting
// distinguish the session's own edits from the user's pre-existing dirty work.
type InPlaceBaseline struct {
	headSHA string
	// dirtyTracked lists tracked paths differing from HEAD (modified/deleted).
	dirtyTracked map[string]bool
	// untracked lists non-ignored untracked files present before the session.
	untracked map[string]bool
}

// CaptureInPlaceBaseline snapshots HEAD identity plus pre-existing tracked
// dirt and untracked files for an in-place harvest. It is read-only.
func (k *Kernel) CaptureInPlaceBaseline(ctx context.Context, worktree string) (*InPlaceBaseline, error) {
	root, err := canonicalDir(worktree)
	if err != nil {
		return nil, err
	}
	if k != nil && len(k.roots) > 0 {
		authRoot, authErr := k.authorizedRepo(ctx, root)
		if authErr != nil {
			return nil, authErr
		}
		root = authRoot
	}
	sha, _, err := k.headState(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD for baseline: %w", err)
	}
	base := &InPlaceBaseline{
		headSHA:      sha,
		dirtyTracked: map[string]bool{},
		untracked:    map[string]bool{},
	}
	diffOut, err := k.gitCommand(ctx, root, "diff", "--name-only", "-z", "HEAD", "--").Output()
	if err != nil {
		// An unborn branch has no HEAD tree; treat the tree as all-untracked
		// via the ls-files call below rather than failing the capture.
		if sha != "" {
			return nil, fmt.Errorf("baseline tracked diff: %w", err)
		}
	}
	for _, rel := range strings.Split(string(diffOut), "\x00") {
		if rel != "" {
			base.dirtyTracked[filepath.ToSlash(rel)] = true
		}
	}
	unOut, err := k.gitCommand(ctx, root, "ls-files", "--others", "--exclude-standard", "-z").Output()
	if err != nil {
		return nil, fmt.Errorf("baseline untracked list: %w", err)
	}
	for _, rel := range strings.Split(string(unOut), "\x00") {
		if rel != "" {
			base.untracked[filepath.ToSlash(rel)] = true
		}
	}
	return base, nil
}

// checkDestructiveSet refuses the harvest when any tracked file it is about
// to checkout/restore or any untracked target it is about to remove was
// already dirty/present before the session. A nil baseline disables the guard
// for explicit operator-driven harvests.
func (b *InPlaceBaseline) checkDestructiveSet(restoreTracked, removeTargets []string) error {
	if b == nil {
		return nil
	}
	for _, rel := range restoreTracked {
		if b.dirtyTracked[rel] {
			return fmt.Errorf("%w: pre-existing tracked change would be overwritten: %s", errPreexistingDirty, rel)
		}
	}
	for _, rel := range removeTargets {
		if b.untracked[rel] || b.untrackedDirPrefix(rel) {
			return fmt.Errorf("%w: pre-existing untracked path would be removed: %s", errPreexistingDirty, rel)
		}
	}
	return nil
}

// untrackedDirPrefix reports whether rel is a directory removal target that
// contains a file which existed at baseline.
func (b *InPlaceBaseline) untrackedDirPrefix(dir string) bool {
	prefix := strings.TrimSuffix(dir, "/") + "/"
	for rel := range b.untracked {
		if strings.HasPrefix(rel, prefix) {
			return true
		}
	}
	return false
}
