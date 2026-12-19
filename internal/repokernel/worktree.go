package repokernel

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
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
	errBaseChanged      = errors.New("REPO_BASE_CHANGED")
	errUncertain        = errors.New("REPO_STATE_UNCERTAIN")
	errHeadChanged      = errors.New("REPO_HEAD_CHANGED")
	errBranchSwitched   = errors.New("REPO_BRANCH_SWITCHED")
	errPreexistingDirty = errors.New("REPO_PREEXISTING_DIRTY")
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
	// headSHA and headRef pin the git identity the snapshot was taken at.
	// headRef is the symbolic ref (empty for a detached HEAD); comparing both
	// rejects branch switches even when two branches point at the same commit.
	headSHA string
	headRef string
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
	out, err := k.gitOutputCapped(ctx, root, maxGitNameOutput, args...)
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
	if sha, ref, headErr := k.headState(ctx, root); headErr == nil {
		snap.headSHA, snap.headRef = sha, ref
	}
	return snap, nil
}

// headState returns the current HEAD commit and the symbolic ref name
// (empty when detached or on an unborn branch).
func (k *Kernel) headState(ctx context.Context, root string) (string, string, error) {
	shaOut, err := k.gitCommand(ctx, root, "rev-parse", "--verify", "HEAD").Output()
	sha := ""
	if err == nil {
		sha = strings.TrimSpace(string(shaOut))
	} else {
		// Unborn branch (no commits yet): HEAD exists as a symbolic ref only.
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return "", "", err
		}
	}
	refOut, _ := k.gitCommand(ctx, root, "symbolic-ref", "--quiet", "HEAD").Output()
	return sha, strings.TrimSpace(string(refOut)), nil
}

func (snap *wtSnapshot) edit() *wtSnapshot {
	return &wtSnapshot{
		kernel: snap.kernel, root: snap.root, info: snap.info,
		files: maps.Clone(snap.files), links: maps.Clone(snap.links),
		headSHA: snap.headSHA, headRef: snap.headRef,
	}
}

// verifyHead rejects any HEAD commit or branch identity drift since the
// snapshot was taken. A missing head identity (manually constructed snapshot
// in unit tests) skips the check rather than failing closed on absent metadata.
func (snap *wtSnapshot) verifyHead(ctx context.Context) error {
	if snap == nil || snap.kernel == nil || (snap.headSHA == "" && snap.headRef == "") {
		return nil
	}
	sha, ref, err := snap.kernel.headState(ctx, snap.root)
	if err != nil {
		return err
	}
	if ref != snap.headRef {
		return errBranchSwitched
	}
	if sha != snap.headSHA {
		return errHeadChanged
	}
	return nil
}

// verifyPathCAS is the narrow compare-and-swap gate: HEAD identity must be
// unchanged and every path the change set actually touches must still hold
// exactly the snapshot's before-state. Unrelated dirty files are never scanned,
// so disjoint concurrent tasks can publish. Any inability to inspect a target
// (symlink ancestor, non-regular object, traversal) fails closed.
func (view repoSnapshotView) verifyPathCAS(ctx context.Context, changes []fileChange) error {
	if err := view.before.verifyHead(ctx); err != nil {
		return WrapHarvestError("path_cas_head", "", err)
	}
	for _, change := range changes {
		current, err := readState(view.before.root, change.Path)
		if err != nil {
			return WrapHarvestError("path_cas_read", change.Path, errScope)
		}
		if !current.equal(view.before.files[change.Path]) {
			return WrapHarvestError("path_cas_compare", change.Path, errBaseChanged)
		}
	}
	return nil
}

// verifyPublishedPaths re-reads every touched path after the write phase and
// confirms it now matches the intended after-state.
func (view repoSnapshotView) verifyPublishedPaths(changes []fileChange) error {
	for _, change := range changes {
		current, err := readState(view.before.root, change.Path)
		if err != nil {
			return WrapHarvestError("publish_verify_read", change.Path, err)
		}
		if !current.equal(view.after.files[change.Path]) {
			return WrapHarvestError("publish_verify_compare", change.Path, errBaseChanged)
		}
	}
	return nil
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
	// Path-scoped CAS before the first mutation: HEAD identity plus the exact
	// before-state of touched paths and their pinned parents. Unrelated dirty
	// files are intentionally not compared.
	if err := view.verifyPathCAS(ctx, changes); err != nil {
		return err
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
			return rollback(WrapHarvestError("publish_write", rel, err))
		}
		written = append(written, rel)
	}
	// Post-write verification is limited to the touched paths plus HEAD; a
	// concurrent unrelated edit must not undo an otherwise valid publish.
	if err := view.verifyPublishedPaths(changes); err != nil {
		return rollback(err)
	}
	if err := view.before.verifyHead(ctx); err != nil {
		return rollback(WrapHarvestError("publish_head", "", err))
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
