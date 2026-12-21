package repokernel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

// AgentLauncher builds an L2 worker sandbox: the session shares the host
// network and runs every tool, but sees only its own home, scratch, the
// toolchains and the work copy, which is its only writable host path. Host
// credentials, the kernel's runtime sockets and other controlled trees stay
// out of view.
func (k *Kernel) AgentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return k.agentLauncherWithMode(work, workdir, false)
}

// ReadOnlyAgentLauncher builds an isolated bwrap session sandbox where the
// repository is mounted strictly read-only (--ro-bind) at /work.
func (k *Kernel) ReadOnlyAgentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return k.agentLauncherWithMode(work, workdir, true)
}

// HasBrowserConfigured reports whether a trusted host headless browser binary
// is configured for read-only mounting inside L2 bwrap sandboxes.
func (k *Kernel) HasBrowserConfigured() bool {
	if k == nil || k.cfg == nil || strings.TrimSpace(k.cfg.Gates.BrowserBinary) == "" {
		return false
	}
	_, err := config.TrustedBrowserBinary(k.cfg.Gates.BrowserBinary, k.cfg.Domains.ControlledPaths)
	return err == nil
}

// linkedWorktreeCommonDir returns the repository directory of a linked
// worktree whose .git file points at <common>/worktrees/<name>, or "" when
// work is not one. The gitdir must point back at work's .git and name common
// as its commondir, so a forged .git file cannot pull an unrelated host
// directory into a read-only research sandbox.
func linkedWorktreeCommonDir(work string) string {
	realWork, err := canonicalDir(work)
	if err != nil {
		return ""
	}
	dotGit := filepath.Join(realWork, ".git")
	readLine := func(path string) string {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
			return ""
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
	gitDir, ok := strings.CutPrefix(readLine(dotGit), "gitdir: ")
	if !ok || gitDir == "" {
		return ""
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(realWork, gitDir)
	}
	gitDir, err = canonicalDir(gitDir)
	if err != nil || filepath.Base(filepath.Dir(gitDir)) != "worktrees" {
		return ""
	}
	common := filepath.Dir(filepath.Dir(gitDir))
	commonRef := readLine(filepath.Join(gitDir, "commondir"))
	if commonRef == "" {
		return ""
	}
	if !filepath.IsAbs(commonRef) {
		commonRef = filepath.Join(gitDir, commonRef)
	}
	if real, err := canonicalDir(commonRef); err != nil || real != common {
		return ""
	}
	back := readLine(filepath.Join(gitDir, "gitdir"))
	if back == "" || !filepath.IsAbs(back) {
		return ""
	}
	if real, err := canonicalPath(back); err != nil || real != dotGit {
		return ""
	}
	if hasPathPrefix(realWork, common) || hasPathPrefix(common, realWork) {
		return ""
	}
	for _, entry := range []string{"HEAD", "objects", "refs"} {
		if _, err := os.Stat(filepath.Join(common, entry)); err != nil {
			return ""
		}
	}
	return common
}

// rustRuntime returns the trusted Rust toolchain and cargo home mounted into
// L2 sandboxes, or empty strings when none is configured.
func (k *Kernel) rustRuntime() (toolchain, cargoHome string) {
	if k == nil || k.cfg == nil {
		return "", ""
	}
	toolchain, cargoHome, err := k.cfg.Gates.RustRuntime(k.cfg.Domains.ControlledPaths)
	if err != nil {
		return "", ""
	}
	return toolchain, cargoHome
}

// HasRustConfigured reports whether a trusted Rust toolchain is mounted
// read-only inside L2 sandboxes.
func (k *Kernel) HasRustConfigured() bool {
	toolchain, _ := k.rustRuntime()
	return toolchain != ""
}

// Sandbox locations of the read-only Rust toolchain. CARGO_HOME and the build
// target directory live on the sandbox tmpfs, so cargo can take its package
// lock and build without writing to the host or to the work copy.
const (
	sandboxRustToolchain = "/rust/toolchain"
	sandboxCargoHome     = "/tmp/cargo-home"
	sandboxCargoTarget   = "/tmp/cargo-target"
)

// agentTurn is the harvested result of one session.
type agentTurn struct {
	next               *wtSnapshot
	reverted           int
	strippedByproducts int
	// strippedArtifacts lists new compiled executables and scratch probe
	// files dropped from the delta, capped at maxStrippedArtifacts.
	strippedArtifacts []string
}

const maxStrippedArtifacts = 20

func (turn *agentTurn) stripArtifact(rel string) {
	turn.strippedByproducts++
	if len(turn.strippedArtifacts) < maxStrippedArtifacts {
		turn.strippedArtifacts = append(turn.strippedArtifacts, rel)
	}
}

// isScratchProbe reports whether a path segment matches a scratch probe glob.
func isScratchProbe(rel string) bool {
	return matchesAnyGlob(config.DefaultScratchProbeGlobs, rel)
}

// hasCompiledBinaryMagic reports whether the regular file at full starts with
// an ELF or Mach-O executable/object magic header rather than source text.
// Note: 0xCAFEBABE is shared by Mach-O universal fat binaries and Java .class
// bytecode; stripping newly created compiled .class files is also intended.
func hasCompiledBinaryMagic(full string) bool {
	file, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(file, head); err != nil {
		return false
	}
	return bytes.Equal(head, []byte("\x7fELF")) ||
		bytes.Equal(head, []byte{0xcf, 0xfa, 0xed, 0xfe}) || // Mach-O 64-bit LE (arm64/x86_64)
		bytes.Equal(head, []byte{0xfe, 0xed, 0xfa, 0xcf}) || // Mach-O 64-bit BE
		bytes.Equal(head, []byte{0xce, 0xfa, 0xed, 0xfe}) || // Mach-O 32-bit LE
		bytes.Equal(head, []byte{0xfe, 0xed, 0xfa, 0xce}) || // Mach-O 32-bit BE
		bytes.Equal(head, []byte{0xca, 0xfe, 0xba, 0xbe}) || // Mach-O universal fat 32-bit BE / Java .class
		bytes.Equal(head, []byte{0xbe, 0xba, 0xfe, 0xca}) || // Mach-O universal fat 32-bit LE
		bytes.Equal(head, []byte{0xca, 0xfe, 0xba, 0xbf}) || // Mach-O universal fat 64-bit BE
		bytes.Equal(head, []byte{0xbf, 0xba, 0xfe, 0xca}) // Mach-O universal fat 64-bit LE
}

// isDependencyDir reports whether dirName is a configured dependency/cache
// byproduct directory that is not explicitly permitted by allowed.
func isDependencyDir(relDir, dirName string, depDirs, allowed []string) bool {
	matched := false
	for _, d := range depDirs {
		if dirName == d {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	normDir := normalizeRelPath(relDir)
	for _, a := range allowed {
		cleanA := strings.TrimSuffix(normalizeRelPath(a), "/")
		if cleanA == "" {
			continue
		}
		if normDir == cleanA || strings.HasPrefix(normDir, cleanA+"/") || strings.HasPrefix(cleanA, normDir+"/") {
			return false
		}
	}
	return true
}

func (k *Kernel) effectiveDepDirs(override []string) []string {
	if len(override) > 0 {
		return override
	}
	if k != nil && k.cfg != nil && len(k.cfg.Sidecar.DependencyByproductDirs) > 0 {
		return k.cfg.Sidecar.DependencyByproductDirs
	}
	return config.DefaultDependencyByproductDirs
}

func (k *Kernel) harvestAgentWithDeps(work string, base *wtSnapshot, allowed, depDirsOverride []string) (agentTurn, error) {
	realWork, err := canonicalDir(work)
	if err != nil {
		return agentTurn{}, err
	}
	work = realWork
	next := base.edit()
	turn := agentTurn{next: next}
	globs := k.cfg.Gates.ByproductGlobs
	depDirs := k.effectiveDepDirs(depDirsOverride)
	baseTrackedDirs := map[string]bool{}
	for rel := range base.files {
		for dir := filepath.Dir(rel); dir != "." && dir != "/"; dir = filepath.Dir(dir) {
			baseTrackedDirs[filepath.ToSlash(dir)] = true
		}
	}
	seen := map[string]bool{}
	remaining := int64(maxTreeBytes)
	err = filepath.WalkDir(work, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(work, full)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return fs.SkipDir
			}
			if isDependencyDir(rel, entry.Name(), depDirs, allowed) && !baseTrackedDirs[rel] {
				turn.strippedByproducts++
				return fs.SkipDir
			}
			return nil
		}
		if len(seen) >= maxTreeFiles {
			return errors.New("REPO_SNAPSHOT_TOO_LARGE")
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if target, err := os.Readlink(full); err != nil || target != base.links[rel] {
				if isDependencyPath(rel, depDirs, allowed) {
					turn.strippedByproducts++
				} else {
					turn.reverted++
				}
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			turn.reverted++
			return nil
		}
		before := base.files[rel]
		if !before.exists && isDependencyPath(rel, depDirs, allowed) {
			turn.strippedByproducts++
			return nil
		}
		if !before.exists && matchesAnyGlob(globs, rel) {
			turn.strippedByproducts++
			return nil
		}
		// New compiled executables and scratch probes never become changes;
		// files the base snapshot already holds are compared as usual.
		if !before.exists && (isScratchProbe(rel) || hasCompiledBinaryMagic(full)) {
			turn.stripArtifact(rel)
			return nil
		}
		state, err := readObject(work, rel, remaining)
		if err != nil {
			return err
		}
		remaining -= int64(len(state.data))
		seen[rel] = true
		state.mode = 0o644
		if before.exists && before.mode&0o111 != 0 {
			state.mode = before.mode
		}
		switch {
		case before.exists && string(before.data) == string(state.data):
		case len(allowed) == 0 || pathAllowed(rel, allowed):
			next.files[rel] = state
		default:
			turn.reverted++
		}
		return nil
	})
	if err != nil {
		return turn, err
	}
	for rel := range base.files {
		if seen[rel] {
			continue
		}
		if len(allowed) == 0 || pathAllowed(rel, allowed) {
			delete(next.files, rel)
		} else {
			turn.reverted++
		}
	}
	return turn, nil
}

// isDependencyPath reports whether any directory segment of rel belongs to
// depDirs without being explicitly covered by allowed.
func isDependencyPath(rel string, depDirs, allowed []string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	prefix := ""
	for i := 0; i < len(parts); i++ {
		if prefix == "" {
			prefix = parts[i]
		} else {
			prefix = prefix + "/" + parts[i]
		}
		if isDependencyDir(prefix, parts[i], depDirs, allowed) {
			return true
		}
	}
	return false
}
