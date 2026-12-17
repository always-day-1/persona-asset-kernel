package repokernel

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type fileChange struct {
	Path         string
	Before       string
	After        string
	BeforeExists bool
	AfterExists  bool
}

const (
	maxTreeBytes = 256 << 20
	maxTreeFiles = 50000
)

var (
	errBaseChanged = errors.New("REPO_BASE_CHANGED")
	errUncertain   = errors.New("REPO_STATE_UNCERTAIN")
)

type fileState struct {
	exists bool
	mode   os.FileMode
	data   []byte
}

func (state fileState) equal(other fileState) bool {
	return state.exists == other.exists && state.mode == other.mode && bytes.Equal(state.data, other.data)
}

type wtSnapshot struct {
	kernel *Kernel
	root   string
	info   os.FileInfo
	files  map[string]fileState
	// links records tracked symbolic links by target. They are never
	// followed or edited; a link inside a packet scope is refused.
	links map[string]string
}

// Root returns the canonical repository root captured by this snapshot.
func (snap *wtSnapshot) Root() string {
	if snap == nil {
		return ""
	}
	return snap.root
}

func readState(root, rel string) (fileState, error) {
	state, err := readObject(root, rel, maxTreeBytes)
	if os.IsNotExist(err) {
		return fileState{}, nil
	}
	return state, err
}

func (k *Kernel) takeSnapshot(ctx context.Context, root string) (*wtSnapshot, error) {
	return k.snapshotPaths(ctx, root, nil)
}

func (k *Kernel) snapshotPaths(ctx context.Context, root string, targets []string) (*wtSnapshot, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, errScope
	}
	realRoot, err := canonicalDir(root)
	if err != nil {
		return nil, err
	}
	root = realRoot
	args := []string{"--literal-pathspecs", "ls-files", "-z", "--stage", "--cached", "--others", "--exclude-standard", "--"}
	requested := map[string]bool{}
	for _, rel := range targets {
		if _, err := safeJoin(root, rel); err != nil || filepath.Clean(rel) != rel || rel == "." {
			return nil, errScope
		}
		requested[rel] = true
		args = append(args, rel)
	}
	out, err := k.gitCommand(ctx, root, args...).Output()
	if err != nil {
		return nil, err
	}
	snap := &wtSnapshot{kernel: k, root: root, info: info, files: make(map[string]fileState), links: map[string]string{}}
	remaining := int64(maxTreeBytes)
	for _, rel := range strings.Split(string(out), "\x00") {
		if header, name, ok := strings.Cut(rel, "\t"); ok && (len(header) == 49 || len(header) == 73) && header[6] == ' ' && header[len(header)-2] == ' ' {
			if strings.HasPrefix(header, "160000 ") {
				continue
			}
			rel = name
		}
		if rel == "" {
			continue
		}
		if targets != nil && !requested[rel] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(snap.files)+len(snap.links) >= maxTreeFiles {
			return nil, errors.New("REPO_SNAPSHOT_TOO_LARGE")
		}
		state, err := readObject(root, rel, remaining)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			target, linkErr := readLinkObject(root, rel)
			if linkErr != nil {
				return nil, err
			}
			snap.links[rel] = target
			continue
		}
		remaining -= int64(len(state.data))
		snap.files[rel] = state
	}
	return snap, nil
}

func (snap *wtSnapshot) edit() *wtSnapshot {
	return &wtSnapshot{kernel: snap.kernel, root: snap.root, info: snap.info, files: maps.Clone(snap.files), links: maps.Clone(snap.links)}
}

func (snap *wtSnapshot) matches(ctx context.Context) bool {
	current, err := snap.kernel.takeSnapshot(ctx, snap.root)
	return err == nil && os.SameFile(snap.info, current.info) && maps.EqualFunc(snap.files, current.files, fileState.equal) &&
		maps.Equal(snap.links, current.links)
}

// linkInScope reports whether a tracked link lies in, or contains, an allowed
// path. Such a packet is refused: its edits could not be published safely.
func (snap *wtSnapshot) linkInScope(allowed []string) bool {
	for link := range snap.links {
		for _, a := range allowed {
			if pathAllowed(link, []string{a}) || pathAllowed(a, []string{link}) {
				return true
			}
		}
	}
	return false
}

// inTreeLink reports whether a relative link target stays inside the tree.
func inTreeLink(rel, target string) bool {
	return !filepath.IsAbs(target) && filepath.IsLocal(filepath.Join(filepath.Dir(rel), target))
}

type repoSnapshotView struct {
	before, after *wtSnapshot
}

func (view repoSnapshotView) Units() []string {
	units := make([]string, 0, len(view.after.files))
	for path := range view.after.files {
		units = append(units, path)
	}
	for path := range view.before.files {
		if _, ok := view.after.files[path]; !ok {
			units = append(units, path)
		}
	}
	sort.Strings(units)
	return units
}

func (view repoSnapshotView) Before(unit string) string { return string(view.before.files[unit].data) }
func (view repoSnapshotView) After(unit string) string  { return string(view.after.files[unit].data) }

func (view repoSnapshotView) changes() []fileChange {
	var changes []fileChange
	for _, path := range view.Units() {
		before, after := view.before.files[path], view.after.files[path]
		if !before.equal(after) {
			changes = append(changes, fileChange{
				Path: path, Before: string(before.data), After: string(after.data),
				BeforeExists: before.exists, AfterExists: after.exists,
			})
		}
	}
	return changes
}

type createdDir struct {
	rel   string
	dev   uint64
	ino   uint64
	hasID bool
}

func replaceObject(snap *wtSnapshot, rel string, expected, target fileState, created *[]createdDir) error {
	return replaceObjectChecked(snap, rel, expected, target, created, nil)
}

func replaceObjectChecked(snap *wtSnapshot, rel string, expected, target fileState, created *[]createdDir, expectedDirs map[string]createdDir) error {
	current, err := os.Lstat(snap.root)
	if err != nil || !os.SameFile(current, snap.info) {
		return errBaseChanged
	}
	parent, full, err := pinParentChecked(snap.root, rel, created, expectedDirs)
	if err != nil {
		return err
	}
	defer parent.Close()
	var tempHandle string
	if target.exists {
		if err := verifyPinnedParent(snap.root, parent, full); err != nil {
			return err
		}
		var cleanup func()
		tempHandle, cleanup, err = createTempInPinned(parent, full, target.mode, target.data)
		if err != nil {
			return err
		}
		defer cleanup()
	}
	state, err := readStateInPinned(parent, full)
	if err != nil || !state.equal(expected) {
		return errBaseChanged
	}
	if state.exists {
		if err := statRegularInPinned(parent, full); err != nil {
			return err
		}
	}
	if err := verifyPinnedParent(snap.root, parent, full); err != nil {
		return err
	}
	if !target.exists {
		return removeInPinned(parent, full)
	}
	return renameInPinned(parent, tempHandle, full)
}

func hasTaintedAncestor(rel string, tainted map[string]bool) bool {
	if len(tainted) == 0 {
		return false
	}
	norm := filepath.ToSlash(filepath.Clean(rel))
	for cur := norm; cur != "." && cur != "/" && cur != ""; cur = filepath.ToSlash(filepath.Dir(cur)) {
		if tainted[cur] {
			return true
		}
		if !strings.Contains(cur, "/") {
			break
		}
	}
	return false
}

func restorePaths(before, after *wtSnapshot, paths []string, created []createdDir) error {
	var failed bool
	expectedDirs := make(map[string]createdDir, len(created))
	for _, entry := range created {
		key := filepath.ToSlash(filepath.Clean(entry.rel))
		entry.rel = key
		expectedDirs[key] = entry
	}
	// Verify every newly created directory's (dev, ino) identity on a pinned
	// descriptor BEFORE modifying or unlinking any descendant file. Any mismatch
	// taints that created subtree so rollback never touches replacement contents.
	tainted := map[string]bool{}
	for _, entry := range created {
		key := filepath.ToSlash(filepath.Clean(entry.rel))
		if hasTaintedAncestor(key, tainted) {
			tainted[key] = true
			failed = true
			continue
		}
		dir, err := pinDirChecked(before.root, key, nil, expectedDirs)
		if err != nil {
			tainted[key] = true
			failed = true
			continue
		}
		_ = dir.Close()
	}
	for index := len(paths) - 1; index >= 0; index-- {
		rel := paths[index]
		if hasTaintedAncestor(rel, tainted) {
			failed = true
			continue
		}
		if err := replaceObjectChecked(before, rel, after.files[rel], before.files[rel], nil, expectedDirs); err != nil {
			failed = true
			continue
		}
		state, err := readState(before.root, rel)
		if err != nil || !state.equal(before.files[rel]) {
			failed = true
		}
	}
	for index := len(created) - 1; index >= 0; index-- {
		entry := created[index]
		key := filepath.ToSlash(filepath.Clean(entry.rel))
		if hasTaintedAncestor(key, tainted) {
			failed = true
			continue
		}
		parent, path, err := pinParentChecked(before.root, key, nil, expectedDirs)
		if err != nil {
			failed = true
			continue
		}
		if err := verifyPinnedParent(before.root, parent, path); err != nil {
			failed = true
		} else if err := removeDirInPinned(parent, path, entry); err != nil {
			failed = true
		}
		parent.Close()
	}
	if failed {
		return errUncertain
	}
	return nil
}

func (view repoSnapshotView) publish(ctx context.Context, changes []fileChange, seal func() error) error {
	if !view.before.matches(ctx) {
		return errBaseChanged
	}
	var written []string
	var created []createdDir
	rollback := func(cause error) error {
		if err := restorePaths(view.before, view.after, written, created); err != nil {
			return err
		}
		return cause
	}
	for _, change := range changes {
		rel := change.Path
		if err := ctx.Err(); err != nil {
			return rollback(err)
		}
		if err := replaceObject(view.before, rel, view.before.files[rel], view.after.files[rel], &created); err != nil {
			return rollback(err)
		}
		written = append(written, rel)
	}
	if !view.after.matches(ctx) {
		return rollback(errBaseChanged)
	}
	if err := seal(); err != nil {
		return rollback(err)
	}
	return nil
}

// forceRemoveAll restores owner access to every directory below root before
// removing it, so a sandboxed run that left read-only directories cannot pin
// its scratch tree on disk.
func forceRemoveAll(root string) error {
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else if err != nil && path != root {
			if info, statErr := os.Lstat(path); statErr == nil && info.IsDir() {
				_ = os.Chmod(path, 0o700)
				return nil
			}
		}
		return nil
	})
	return os.RemoveAll(root)
}

func (snap *wtSnapshot) materialize(root string) error {
	realRoot, err := canonicalDir(root)
	if err != nil {
		return err
	}
	root = realRoot
	for rel, state := range snap.files {
		full, err := safeJoin(root, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, state.data, state.mode); err != nil {
			return err
		}
		if err := os.Chmod(full, state.mode); err != nil {
			return err
		}
	}
	// Only links that resolve inside the copy are recreated; the copy is the
	// sandbox's whole view, so no link can reach the controlled tree.
	for rel, target := range snap.links {
		if !inTreeLink(rel, target) {
			continue
		}
		full, err := safeJoin(root, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.Symlink(target, full); err != nil {
			return err
		}
	}
	return nil
}
