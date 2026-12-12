package repokernel

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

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
}

func readState(root, rel string) (fileState, error) {
	state, err := readObject(root, rel, maxTreeBytes)
	if os.IsNotExist(err) {
		return fileState{}, nil
	}
	return state, err
}

func (k *Kernel) takeSnapshot(ctx context.Context, root string) (*wtSnapshot, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, errScope
	}
	out, err := k.gitCommand(ctx, root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		return nil, err
	}
	snap := &wtSnapshot{kernel: k, root: root, info: info, files: make(map[string]fileState)}
	remaining := int64(maxTreeBytes)
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(snap.files) >= maxTreeFiles {
			return nil, errors.New("REPO_SNAPSHOT_TOO_LARGE")
		}
		state, err := readObject(root, rel, remaining)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		remaining -= int64(len(state.data))
		snap.files[rel] = state
	}
	return snap, nil
}

func (snap *wtSnapshot) edit() *wtSnapshot {
	return &wtSnapshot{kernel: snap.kernel, root: snap.root, info: snap.info, files: maps.Clone(snap.files)}
}

func (snap *wtSnapshot) matches(ctx context.Context) bool {
	current, err := snap.kernel.takeSnapshot(ctx, snap.root)
	return err == nil && os.SameFile(snap.info, current.info) && maps.EqualFunc(snap.files, current.files, fileState.equal)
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

func (view repoSnapshotView) changes() []packet.Change {
	var changes []packet.Change
	for _, path := range view.Units() {
		before, after := view.before.files[path], view.after.files[path]
		if !before.equal(after) {
			changes = append(changes, packet.Change{
				Path: path, Before: string(before.data), After: string(after.data),
				BeforeExists: before.exists, AfterExists: after.exists,
			})
		}
	}
	return changes
}

func replaceObject(snap *wtSnapshot, rel string, expected, target fileState, created *[]string) error {
	current, err := os.Lstat(snap.root)
	if err != nil || !os.SameFile(current, snap.info) {
		return errBaseChanged
	}
	parent, full, err := pinParent(snap.root, rel, created)
	if err != nil {
		return err
	}
	defer parent.Close()
	var tempPath string
	if target.exists {
		temp, err := os.CreateTemp(filepath.Dir(full), ".repo-edit-*")
		if err != nil {
			return err
		}
		tempPath = temp.Name()
		defer os.Remove(tempPath)
		if _, err = temp.Write(target.data); err == nil {
			err = temp.Chmod(target.mode)
		}
		if closeErr := temp.Close(); err != nil || closeErr != nil {
			return errors.New("EDIT_WRITE_FAILED")
		}
	}
	state, err := readState(snap.root, rel)
	if err != nil || !state.equal(expected) {
		return errBaseChanged
	}
	if !target.exists {
		return os.Remove(full)
	}
	return os.Rename(tempPath, full)
}

func restorePaths(before, after *wtSnapshot, paths, created []string) error {
	var failed bool
	for index := len(paths) - 1; index >= 0; index-- {
		rel := paths[index]
		if err := replaceObject(before, rel, after.files[rel], before.files[rel], nil); err != nil {
			failed = true
		}
		state, err := readState(before.root, rel)
		if err != nil || !state.equal(before.files[rel]) {
			failed = true
		}
	}
	for index := len(created) - 1; index >= 0; index-- {
		parent, path, err := pinParent(before.root, created[index], nil)
		if err != nil {
			failed = true
			continue
		}
		if info, err := os.Lstat(path); err != nil || !info.IsDir() || os.Remove(path) != nil {
			failed = true
		}
		parent.Close()
	}
	if failed {
		return errUncertain
	}
	return nil
}

func (view repoSnapshotView) publish(ctx context.Context, changes []packet.Change, seal func() error) error {
	if !view.before.matches(ctx) {
		return errBaseChanged
	}
	var written, created []string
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
