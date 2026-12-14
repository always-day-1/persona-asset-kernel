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

// AgentLauncher builds an isolated bwrap session sandbox for an L2 worker:
// no network except loopback relay, no host home, no controlled tree; only
// the work copy is writable.
func (k *Kernel) AgentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return k.agentLauncherWithMode(work, workdir, false)
}

// ReadOnlyAgentLauncher builds an isolated bwrap session sandbox where the
// repository is mounted strictly read-only (--ro-bind) at /work.
func (k *Kernel) ReadOnlyAgentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return k.agentLauncherWithMode(work, workdir, true)
}

func (k *Kernel) agentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return k.agentLauncherWithMode(work, workdir, false)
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

// rustRuntime returns the trusted Rust toolchain and cargo home mounted into
// writable L2 sandboxes, or empty strings when none is configured.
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
// read-only inside writable L2 sandboxes.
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

func (k *Kernel) agentLauncherWithMode(work, workdir string, readOnly bool) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
		launcher, err := k.executable("bwrap")
		if err != nil {
			return nil, err
		}
		limiter, err := trustedExecutable("prlimit")
		if err != nil {
			return nil, err
		}
		args := []string{
			"--fsize=" + gateFileSizeLimit + ":" + gateFileSizeLimit, "--nofile=" + gateOpenFilesLimit + ":" + gateOpenFilesLimit,
			"--core=0:0", "--", launcher,
			"--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--dev", "/dev", "--proc", "/proc",
		}
		if launcherSupports(launcher, "--size") {
			args = append(args, "--size", gateTmpfsBytes)
		}
		args = append(args, "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr")
		for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
			if target, err := os.Readlink(dir); err == nil {
				args = append(args, "--symlink", target, dir)
			} else if _, err := os.Stat(dir); err == nil {
				args = append(args, "--ro-bind", dir, dir)
			}
		}
		for _, file := range []string{"/etc/passwd", "/etc/group", "/etc/ld.so.cache", "/etc/localtime"} {
			if _, err := os.Stat(file); err == nil {
				args = append(args, "--ro-bind", file, file)
			}
		}
		var workOverlayMounts []llm.AgentMount
		for _, mount := range mounts {
			if strings.HasPrefix(mount.Target, "/work/") {
				workOverlayMounts = append(workOverlayMounts, mount)
				continue
			}
			bind := "--ro-bind"
			if mount.Writable {
				bind = "--bind"
			}
			args = append(args, bind, mount.Source, mount.Target)
		}
		pathDirs := []string{"/sdk/bin", "/opt/node/bin"}
		if sdk, err := k.goSDK(work, workdir); err == nil && k.runtimeDir(sdk) == nil {
			args = append(args, "--ro-bind", sdk, "/sdk")
			env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOTOOLCHAIN=local",
				"GOENV=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GONOSUMDB=*", "GOTELEMETRY=off",
				"GOFLAGS=-buildvcs=false -mod=readonly")
			for _, candidate := range k.cfg.Gates.ModCacheDir {
				if k.runtimeDir(filepath.Join(candidate, "cache", "download")) == nil {
					args = append(args, "--ro-bind", candidate, "/modules")
					env = append(env, "GOMODCACHE=/modules")
					break
				}
			}
		}
		if nodeBin, err := k.cfg.Gates.ConfiguredTool("node", k.cfg.Domains.ControlledPaths); err == nil && nodeBin != "" {
			args = append(args, "--ro-bind", nodeBin, "/opt/node/bin/node")
		}
		if !readOnly {
			if strings.TrimSpace(k.cfg.Gates.BrowserBinary) != "" {
				if realBrowser, err := config.TrustedBrowserBinary(k.cfg.Gates.BrowserBinary, k.cfg.Domains.ControlledPaths); err == nil {
					args = append(args, "--ro-bind", filepath.Dir(realBrowser), "/browser")
					if _, err := os.Stat("/etc/fonts"); err == nil {
						args = append(args, "--ro-bind", "/etc/fonts", "/etc/fonts")
					}
					args = append(args, "--dir", "/dev/shm")
					env = append(env, "CHROME=/browser/"+filepath.Base(realBrowser))
				}
			}
			for target, src := range k.cfg.Gates.ExtraROMounts {
				if realSrc, err := config.TrustedExtraROMount(src, target, k.cfg.Domains.ControlledPaths); err == nil {
					args = append(args, "--ro-bind", realSrc, target)
				}
			}
			if toolchain, cargoHome := k.rustRuntime(); toolchain != "" {
				args = append(args, "--ro-bind", toolchain, sandboxRustToolchain)
				// Only the offline source caches cross; credentials.toml,
				// config.toml and installed binaries of the host CARGO_HOME stay out.
				for _, cache := range []string{"registry", "git"} {
					if cargoHome == "" {
						break
					}
					if real, err := config.TrustedRuntimeDir(filepath.Join(cargoHome, cache), k.cfg.Domains.ControlledPaths); err == nil {
						args = append(args, "--ro-bind", real, sandboxCargoHome+"/"+cache)
					}
				}
				// The default linker cc resolves through the alternatives
				// symlink farm on Debian-family hosts.
				if info, err := os.Stat("/etc/alternatives"); err == nil && info.IsDir() {
					args = append(args, "--ro-bind", "/etc/alternatives", "/etc/alternatives")
				}
				pathDirs = append(pathDirs, sandboxRustToolchain+"/bin")
				env = append(env, "CARGO_HOME="+sandboxCargoHome, "CARGO_TARGET_DIR="+sandboxCargoTarget,
					"CARGO_NET_OFFLINE=true", "RUSTC="+sandboxRustToolchain+"/bin/rustc",
					"RUSTDOC="+sandboxRustToolchain+"/bin/rustdoc")
			}
		}
		env = append(env, "PATH="+strings.Join(append(pathDirs, "/usr/local/bin", "/usr/bin", "/bin"), ":"))
		workBind := "--bind"
		if readOnly {
			workBind = "--ro-bind"
		}
		args = append(args, workBind, work, "/work")
		for _, mount := range workOverlayMounts {
			bind := "--ro-bind"
			if mount.Writable {
				bind = "--bind"
			}
			args = append(args, bind, mount.Source, mount.Target)
		}
		args = append(args, "--chdir", "/work", "--")
		cmd := exec.CommandContext(ctx, limiter, append(args, argv...)...)
		cmd.Dir, cmd.Env = "/", env
		return cmd, nil
	}
}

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

// hasELFMagic reports whether the regular file at full starts with the ELF
// header, i.e. is a compiled executable or object rather than source.
func hasELFMagic(full string) bool {
	file, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(file, head); err != nil {
		return false
	}
	return bytes.Equal(head, []byte("\x7fELF"))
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

// harvestAgent reads the session copy back. Changes inside allowed paths
// become the delta; anything else, links, dependency byproducts and
// non-regular files are dropped and counted.
func (k *Kernel) harvestAgent(work string, base *wtSnapshot, allowed []string) (agentTurn, error) {
	return k.harvestAgentWithDeps(work, base, allowed, nil)
}

func (k *Kernel) harvestAgentWithDeps(work string, base *wtSnapshot, allowed, depDirsOverride []string) (agentTurn, error) {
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
	err := filepath.WalkDir(work, func(full string, entry fs.DirEntry, err error) error {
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
		if !before.exists && (isScratchProbe(rel) || hasELFMagic(full)) {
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
