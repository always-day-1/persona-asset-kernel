package repokernel

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

type fileState struct {
	exists bool
	data   []byte
}

// wtSnapshot records the content of every dirty path (tracked changes and
// untracked files) at one moment. Clean paths are implied to equal HEAD.
type wtSnapshot struct {
	root  string
	dirty map[string]fileState
}

func readState(root, rel string) fileState {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		return fileState{}
	}
	return fileState{exists: true, data: data}
}

func takeSnapshot(ctx context.Context, root string) (*wtSnapshot, error) {
	tracked, untracked, err := gitChangedFiles(ctx, root)
	if err != nil {
		return nil, err
	}
	s := &wtSnapshot{root: root, dirty: map[string]fileState{}}
	for _, rel := range append(tracked, untracked...) {
		s.dirty[rel] = readState(root, rel)
	}
	return s, nil
}

// baseline returns the content of rel at snapshot time.
func (s *wtSnapshot) baseline(ctx context.Context, rel string) fileState {
	if st, ok := s.dirty[rel]; ok {
		return st
	}
	return headState(ctx, s.root, rel)
}

func headState(ctx context.Context, root, rel string) fileState {
	out, err := exec.CommandContext(ctx, "git", "-C", root, "show", "HEAD:"+rel).Output()
	if err != nil {
		return fileState{}
	}
	return fileState{exists: true, data: out}
}

// deltaSince lists paths whose current content differs from the snapshot.
func deltaSince(ctx context.Context, s *wtSnapshot) ([]string, error) {
	tracked, untracked, err := gitChangedFiles(ctx, s.root)
	if err != nil {
		return nil, err
	}
	candidates := map[string]bool{}
	for _, rel := range append(tracked, untracked...) {
		candidates[rel] = true
	}
	for rel := range s.dirty {
		candidates[rel] = true
	}
	var out []string
	for rel := range candidates {
		cur := readState(s.root, rel)
		base := s.baseline(ctx, rel)
		if cur.exists != base.exists || !bytes.Equal(cur.data, base.data) {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out, nil
}

// restorePaths returns each path to its snapshot content.
func restorePaths(ctx context.Context, s *wtSnapshot, paths []string) {
	for _, rel := range paths {
		full, err := safeJoin(s.root, rel)
		if err != nil {
			continue
		}
		st, wasDirty := s.dirty[rel]
		if !wasDirty {
			st = headState(ctx, s.root, rel)
			if st.exists {
				// Restore index and worktree for paths clean at snapshot time.
				_ = exec.CommandContext(ctx, "git", "-C", s.root, "checkout", "HEAD", "--", rel).Run()
				continue
			}
		}
		if !st.exists {
			_ = os.Remove(full)
			removeEmptyParents(s.root, filepath.Dir(full))
			continue
		}
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, st.data, 0o644)
	}
}

func removeEmptyParents(root, dir string) {
	for hasPathPrefix(dir, root) && filepath.Clean(dir) != filepath.Clean(root) {
		if err := os.Remove(dir); err != nil {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// changesSince builds before/after pairs for the packet contract checks.
func changesSince(ctx context.Context, s *wtSnapshot, paths []string) []packet.Change {
	out := make([]packet.Change, 0, len(paths))
	for _, rel := range paths {
		before := s.baseline(ctx, rel)
		after := readState(s.root, rel)
		out = append(out, packet.Change{
			Path:         rel,
			Before:       string(before.data),
			After:        string(after.data),
			BeforeExists: before.exists,
			AfterExists:  after.exists,
		})
	}
	return out
}

// repoSnapshotView adapts a worktree snapshot to packet.Snapshot.
type repoSnapshotView struct {
	ctx   context.Context
	s     *wtSnapshot
	units []string
	delta map[string]bool
}

func newRepoSnapshotView(ctx context.Context, s *wtSnapshot, delta []string) *repoSnapshotView {
	v := &repoSnapshotView{ctx: ctx, s: s, delta: map[string]bool{}}
	seen := map[string]bool{}
	for _, d := range delta {
		v.delta[d] = true
		seen[d] = true
		v.units = append(v.units, d)
	}
	if out, err := exec.CommandContext(ctx, "git", "-C", s.root, "-c", "core.quotePath=false", "ls-files").Output(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line != "" && !seen[line] {
				seen[line] = true
				v.units = append(v.units, line)
			}
		}
	}
	for rel := range s.dirty {
		if !seen[rel] {
			seen[rel] = true
			v.units = append(v.units, rel)
		}
	}
	sort.Strings(v.units)
	return v
}

func (v *repoSnapshotView) Units() []string { return v.units }

func (v *repoSnapshotView) Before(unit string) string {
	if !v.delta[unit] {
		return v.After(unit)
	}
	return string(v.s.baseline(v.ctx, unit).data)
}

func (v *repoSnapshotView) After(unit string) string {
	return string(readState(v.s.root, unit).data)
}
