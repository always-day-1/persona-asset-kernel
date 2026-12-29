//go:build linux

package repokernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func overlapsAnyMountTarget(candidate string, targets []string) bool {
	c := filepath.Clean(candidate)
	for _, t := range targets {
		ct := filepath.Clean(t)
		if hasPathPrefix(c, ct) || hasPathPrefix(ct, c) {
			return true
		}
	}
	return false
}

// selectLinuxPythonMountTargets validates that basePrefix (if any) and the
// chosen sandbox venv mount point do not bidirectionally overlap any reserved
// or explicit mount target inside the Linux bwrap namespace.
func selectLinuxPythonMountTargets(basePrefix string, mounts []llm.AgentMount, extraROMounts map[string]string) (string, error) {
	reserved := []string{
		"/work", "/home/agent", "/run/agent",
		"/opt/kernel", "/opt/claude", "/opt/node",
		"/etc/agent", "/etc/alternatives", "/etc/fonts",
		"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl", "/etc/ca-certificates",
		"/sdk", "/modules", "/browser", "/rust",
		"/dev", "/proc",
		"/tmp/gocache", "/tmp/gopath", sandboxCargoHome, sandboxCargoTarget,
	}
	for _, m := range mounts {
		if strings.TrimSpace(m.Target) != "" {
			reserved = append(reserved, filepath.Clean(m.Target))
		}
	}
	for target := range extraROMounts {
		if strings.TrimSpace(target) != "" {
			reserved = append(reserved, filepath.Clean(target))
		}
	}
	if basePrefix != "" {
		if overlapsAnyMountTarget(basePrefix, reserved) {
			return "", fmt.Errorf("SANDBOX_FAILED: python_venv base prefix %q collides with reserved sandbox mount", basePrefix)
		}
		reserved = append(reserved, filepath.Clean(basePrefix))
	}
	for _, candidate := range []string{sandboxPythonVenv, sandboxPythonVenvFallback} {
		if !overlapsAnyMountTarget(candidate, reserved) {
			return candidate, nil
		}
	}
	return "", errors.New("SANDBOX_FAILED: python_venv mount target collides with reserved sandbox mount")
}

const (
	linuxVenvBinOverlayTmpfsBytes = "4194304"
	maxLinuxVenvBinOverlayEntries = 1024
)

func splitSandboxPath(p string) []string {
	var parts []string
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	return parts
}

func sameFilePath(a, b string) bool {
	fi1, err1 := os.Lstat(a)
	fi2, err2 := os.Lstat(b)
	return err1 == nil && err2 == nil && os.SameFile(fi1, fi2)
}

func bwrapHostPath(sandboxPath, venvDir, venvTarget, basePrefix string, hasEtcAlternatives bool) (hostPath string, inMount bool, isMountParent bool) {
	p := path.Clean(sandboxPath)
	if p == venvTarget {
		return venvDir, true, false
	}
	if strings.HasPrefix(p, venvTarget+"/") {
		return filepath.Join(venvDir, filepath.FromSlash(strings.TrimPrefix(p, venvTarget+"/"))), true, false
	}
	if basePrefix != "" && (p == basePrefix || strings.HasPrefix(p, basePrefix+"/")) {
		return p, true, false
	}
	if hasEtcAlternatives && (p == "/etc/alternatives" || strings.HasPrefix(p, "/etc/alternatives/")) {
		return p, true, false
	}
	if p == "/usr" || strings.HasPrefix(p, "/usr/") {
		return p, true, false
	}
	for _, sysDir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
		if p == sysDir {
			if _, err := os.Lstat(sysDir); err == nil {
				return p, true, false
			}
			break
		}
		if strings.HasPrefix(p, sysDir+"/") {
			if info, err := os.Lstat(sysDir); err == nil && info.IsDir() {
				return p, true, false
			}
			break
		}
	}
	mountRoots := []string{venvTarget, "/usr", "/bin", "/sbin", "/lib", "/lib64"}
	if basePrefix != "" {
		mountRoots = append(mountRoots, basePrefix)
	}
	if hasEtcAlternatives {
		mountRoots = append(mountRoots, "/etc/alternatives")
	}
	for _, root := range mountRoots {
		if strings.HasPrefix(root, p+"/") {
			return "", false, true
		}
	}
	return "", false, false
}

// linuxVenvEntryResolvableInSandbox simulates POSIX symlink resolution inside
// the Linux bwrap mount namespace (where only venvDir->venvTarget, basePrefix,
// /usr, /bin, /sbin, /lib, /lib64, and optional /etc/alternatives are mounted)
// starting at <venvTarget>/bin/<entryName>.
func linuxVenvEntryResolvableInSandbox(venvDir, venvTarget, basePrefix, entryName, wantRealTarget string, hasEtcAlternatives bool) bool {
	resolved := "/"
	pending := splitSandboxPath(path.Join(venvTarget, "bin", entryName))
	hops := 0
	var finalHost string
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			resolved = path.Dir(resolved)
			continue
		}
		next := path.Join(resolved, comp)
		hostPath, inMount, isParent := bwrapHostPath(next, venvDir, venvTarget, basePrefix, hasEtcAlternatives)
		if !inMount {
			if isParent && len(pending) > 0 {
				resolved = next
				continue
			}
			return false
		}
		info, err := os.Lstat(hostPath)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > 40 {
				return false
			}
			target, err := os.Readlink(hostPath)
			if err != nil || target == "" || strings.ContainsAny(target, "\x00\r\n") {
				return false
			}
			if strings.HasPrefix(target, "/") {
				resolved = "/"
			}
			tComps := splitSandboxPath(target)
			combined := make([]string, 0, len(tComps)+len(pending))
			combined = append(combined, tComps...)
			combined = append(combined, pending...)
			pending = combined
			continue
		}
		if info.IsDir() {
			resolved = next
			continue
		}
		if len(pending) > 0 {
			return false
		}
		finalHost = hostPath
		resolved = next
	}
	if finalHost == "" {
		return false
	}
	if wantRealTarget != "" && !sameFilePath(finalHost, wantRealTarget) {
		return false
	}
	return true
}

func linuxSandboxRealPython(info config.PythonRuntimeInfo, venvTarget string) (string, error) {
	if hasPathPrefix(info.RealPython, info.VenvDir) {
		rel, err := filepath.Rel(info.VenvDir, info.RealPython)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return "", errors.New("SANDBOX_FAILED: invalid python_venv interpreter path")
		}
		return path.Join(venvTarget, filepath.ToSlash(rel)), nil
	}
	return info.RealPython, nil
}

func linuxVenvNeedsBinOverlay(info config.PythonRuntimeInfo, venvTarget string, hasEtcAlternatives bool) bool {
	if !linuxVenvEntryResolvableInSandbox(info.VenvDir, venvTarget, info.BasePrefix, "python3", info.RealPython, hasEtcAlternatives) {
		return true
	}
	py2Path := filepath.Join(info.VenvDir, "bin", "python")
	if linfo, err := os.Lstat(py2Path); err == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if resolved, cerr := canonicalPath(py2Path); cerr == nil && sameFilePath(resolved, info.RealPython) {
			if !linuxVenvEntryResolvableInSandbox(info.VenvDir, venvTarget, info.BasePrefix, "python", info.RealPython, hasEtcAlternatives) {
				return true
			}
		}
	}
	return false
}

// appendLinuxPythonBinOverlay replaces <venvTarget>/bin with a read-only
// remounted tmpfs that rewrites unresolvable interpreter symlinks (such as
// intermediate non-/usr directory symlinks or relative escaping symlinks) to
// point directly at the validated canonical interpreter inside the bwrap
// namespace while keeping sibling scripts and subdirectories read-only.
func appendLinuxPythonBinOverlay(args []string, launcher string, info config.PythonRuntimeInfo, venvTarget string, hasEtcAlternatives bool) ([]string, error) {
	if !launcherSupports(launcher, "--remount-ro") {
		return nil, errors.New("SANDBOX_FAILED: python_venv bin/python3 symlink escapes sandbox mounts and bwrap lacks --remount-ro")
	}
	sandboxRealPy, err := linuxSandboxRealPython(info, venvTarget)
	if err != nil {
		return nil, err
	}
	hostBinDir := filepath.Join(info.VenvDir, "bin")
	entries, err := os.ReadDir(hostBinDir)
	if err != nil {
		return nil, fmt.Errorf("SANDBOX_FAILED: cannot read python_venv bin directory: %w", err)
	}
	if len(entries) > maxLinuxVenvBinOverlayEntries {
		return nil, fmt.Errorf("SANDBOX_FAILED: python_venv bin directory exceeds overlay limit (%d)", maxLinuxVenvBinOverlayEntries)
	}
	targetBinDir := venvTarget + "/bin"
	if launcherSupports(launcher, "--size") {
		args = append(args, "--size", linuxVenvBinOverlayTmpfsBytes)
	}
	args = append(args, "--tmpfs", targetBinDir)
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || strings.ContainsAny(name, "/\x00\r\n") || slices.Contains(pythonVenvSensitiveFiles, name) {
			continue
		}
		hostEntry := filepath.Join(hostBinDir, name)
		targetEntry := targetBinDir + "/" + name
		einfo, lerr := os.Lstat(hostEntry)
		if lerr != nil {
			return nil, fmt.Errorf("SANDBOX_FAILED: cannot inspect python_venv bin/%s: %w", name, lerr)
		}
		switch {
		case einfo.Mode()&os.ModeSymlink != 0:
			if name == "python3" {
				args = append(args, "--symlink", sandboxRealPy, targetEntry)
				continue
			}
			rawTarget, rerr := os.Readlink(hostEntry)
			if rerr != nil || rawTarget == "" || strings.ContainsAny(rawTarget, "\x00\r\n") {
				continue
			}
			if rawTarget == "python3" || rawTarget == "./python3" {
				args = append(args, "--symlink", "python3", targetEntry)
				continue
			}
			if linuxVenvEntryResolvableInSandbox(info.VenvDir, venvTarget, info.BasePrefix, name, "", hasEtcAlternatives) {
				args = append(args, "--symlink", rawTarget, targetEntry)
				continue
			}
			if resolved, cerr := canonicalPath(hostEntry); cerr == nil && sameFilePath(resolved, info.RealPython) {
				args = append(args, "--symlink", sandboxRealPy, targetEntry)
			}
		case einfo.Mode().IsRegular() || einfo.IsDir():
			args = append(args, "--ro-bind", hostEntry, targetEntry)
		}
	}
	args = append(args, "--remount-ro", targetBinDir)
	return args, nil
}

func appendLinuxPythonSensitiveMasks(args []string, hostRoot, targetRoot string) ([]string, error) {
	for _, name := range pythonVenvSensitiveFiles {
		hostFile := filepath.Join(hostRoot, name)
		info, err := os.Lstat(hostFile)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("SANDBOX_FAILED: cannot inspect %s in python_venv: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("SANDBOX_FAILED: unsupported non-regular %s in python_venv", name)
		}
		args = append(args, "--ro-bind", "/dev/null", targetRoot+"/"+name)
	}
	return args, nil
}

func (k *Kernel) agentLauncherWithMode(work, workdir string, readOnly bool) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
		env = append([]string(nil), env...)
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
			"--die-with-parent", "--new-session", "--unshare-all", "--share-net", "--cap-drop", "ALL", "--dev", "/dev", "--proc", "/proc",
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
		// The session shares the host network, so name resolution, TLS trust
		// and the Debian alternatives farm (awk, cc) cross read-only.
		mountedEtcAlternatives := false
		for _, file := range []string{"/etc/passwd", "/etc/group", "/etc/ld.so.cache", "/etc/localtime",
			"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl", "/etc/ca-certificates", "/etc/alternatives"} {
			if info, err := os.Stat(file); err == nil {
				args = append(args, "--ro-bind", file, file)
				if file == "/etc/alternatives" && info.IsDir() {
					mountedEtcAlternatives = true
				}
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
			goFlags := "GOFLAGS=-buildvcs=false"
			if readOnly {
				goFlags += " -mod=readonly"
			}
			env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOTOOLCHAIN=local",
				"GOENV=off", "GOWORK=off", "GOTELEMETRY=off", goFlags)
			if modCache, skipped := k.selectModCacheDir(); modCache != "" {
				args = append(args, "--ro-bind", modCache, "/modules")
				env = append(env, "GOMODCACHE=/modules")
			} else if len(k.cfg.Gates.ModCacheDir) > 0 {
				k.warnModCacheSkipped(skipped)
			}
		}
		if nodeBin, err := k.cfg.Gates.ConfiguredTool("node", k.cfg.Domains.ControlledPaths); err == nil && nodeBin != "" {
			args = append(args, "--ro-bind", nodeBin, "/opt/node/bin/node")
		}
		if !readOnly && strings.TrimSpace(k.cfg.Gates.BrowserBinary) != "" {
			if realBrowser, err := config.TrustedBrowserBinary(k.cfg.Gates.BrowserBinary, k.cfg.Domains.ControlledPaths); err == nil {
				args = append(args, "--ro-bind", filepath.Dir(realBrowser), "/browser")
				if _, err := os.Stat("/etc/fonts"); err == nil {
					args = append(args, "--ro-bind", "/etc/fonts", "/etc/fonts")
				}
				args = append(args, "--dir", "/dev/shm")
				env = append(env, "CHROME=/browser/"+filepath.Base(realBrowser))
			}
		}
		extraTargets := make([]string, 0, len(k.cfg.Gates.ExtraROMounts))
		for target := range k.cfg.Gates.ExtraROMounts {
			extraTargets = append(extraTargets, target)
		}
		sort.Strings(extraTargets)
		for _, target := range extraTargets {
			src := k.cfg.Gates.ExtraROMounts[target]
			if realSrc, err := config.TrustedExtraROMount(src, target, k.cfg.Domains.ControlledPaths); err == nil {
				args = append(args, "--ro-bind", realSrc, target)
			}
		}
		if toolchain, cargoHome := k.rustRuntime(); toolchain != "" {
			args = append(args, "--ro-bind", toolchain, sandboxRustToolchain)
			// Only the source caches cross; credentials.toml, config.toml and
			// installed binaries of the host CARGO_HOME stay out.
			for _, cache := range []string{"registry", "git"} {
				if cargoHome == "" {
					break
				}
				if real, err := config.TrustedRuntimeDir(filepath.Join(cargoHome, cache), k.cfg.Domains.ControlledPaths); err == nil {
					args = append(args, "--ro-bind", real, sandboxCargoHome+"/"+cache)
				}
			}
			pathDirs = append(pathDirs, sandboxRustToolchain+"/bin")
			env = append(env, "CARGO_HOME="+sandboxCargoHome, "CARGO_TARGET_DIR="+sandboxCargoTarget,
				"RUSTC="+sandboxRustToolchain+"/bin/rustc", "RUSTDOC="+sandboxRustToolchain+"/bin/rustdoc")
		}
		if !readOnly {
			pyInfo, pyErr := k.pythonRuntime()
			if pyErr != nil {
				return nil, pyErr
			}
			if pyInfo.VenvDir != "" {
				venvTarget, terr := selectLinuxPythonMountTargets(pyInfo.BasePrefix, mounts, k.cfg.Gates.ExtraROMounts)
				if terr != nil {
					return nil, terr
				}
				if pyInfo.BasePrefix != "" {
					args = append(args, "--ro-bind", pyInfo.BasePrefix, pyInfo.BasePrefix)
					var merr error
					args, merr = appendLinuxPythonSensitiveMasks(args, pyInfo.BasePrefix, pyInfo.BasePrefix)
					if merr != nil {
						return nil, merr
					}
				}
				args = append(args, "--ro-bind", pyInfo.VenvDir, venvTarget)
				var merr error
				args, merr = appendLinuxPythonSensitiveMasks(args, pyInfo.VenvDir, venvTarget)
				if merr != nil {
					return nil, merr
				}
				if !mountedEtcAlternatives {
					if info, err := os.Stat("/etc/alternatives"); err == nil && info.IsDir() {
						args = append(args, "--ro-bind", "/etc/alternatives", "/etc/alternatives")
						mountedEtcAlternatives = true
					}
				}
				if linuxVenvNeedsBinOverlay(pyInfo, venvTarget, mountedEtcAlternatives) {
					var oerr error
					args, oerr = appendLinuxPythonBinOverlay(args, launcher, pyInfo, venvTarget, mountedEtcAlternatives)
					if oerr != nil {
						return nil, oerr
					}
				}
				pathDirs = append([]string{venvTarget + "/bin"}, pathDirs...)
				env = appendAuthoritativePythonVenvEnv(env, venvTarget)
			}
		}
		if readOnly {
			env = append(env, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
			// A linked worktree keeps its history in an external gitdir; that
			// gitdir's repository directory crosses read-only at its own path.
			if common := linkedWorktreeCommonDir(work); common != "" {
				args = append(args, "--ro-bind", common, common)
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
