package repokernel

import (
	"context"
	"maps"
	"os"
)

// matches reports whether the tree on disk still equals snap. Production
// publishes use path-level CAS (verifyPathCAS); this whole-tree comparison is
// kept for rollback assertions only.
func (snap *wtSnapshot) matches(ctx context.Context) bool {
	current, err := snap.kernel.takeSnapshot(ctx, snap.root)
	return err == nil && os.SameFile(snap.info, current.info) && maps.EqualFunc(snap.files, current.files, fileState.equal) &&
		maps.Equal(snap.links, current.links)
}
