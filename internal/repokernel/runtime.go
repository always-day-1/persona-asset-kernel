package repokernel

import (
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// isTrustedDarwinPackageDir delegates to the single source of truth in config.
func isTrustedDarwinPackageDir(dir string, info os.FileInfo, _ *syscall.Stat_t, uid uint32) bool {
	return config.IsTrustedDarwinPackageDirForUID(dir, info, uid)
}

func trustedDirectoryFor(dir string, allowCurrentUser bool) bool {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) {
		return false
	}
	uid := uint32(os.Geteuid())
	for ; dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && (!allowCurrentUser || stat.Uid != uid)) {
			return false
		}
		if info.Mode().Perm()&0o022 != 0 && !(allowCurrentUser && isTrustedDarwinPackageDir(dir, info, stat, uid)) {
			return false
		}
	}
	return true
}

func trustedDirectory(dir string) bool {
	return trustedDirectoryFor(dir, false)
}

func trustedExecutable(name string) (string, error) {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	allowUser := runtime.GOOS == "darwin" && name == "go"
	switch name {
	case "go":
		dirs = append(dirs, filepath.Join(runtime.GOROOT(), "bin"))
	case "prlimit", "sandbox-exec":
		dirs = append(dirs, "/usr/bin", "/bin")
	}
	uid := uint32(os.Geteuid())
	for _, dir := range dirs {
		if !trustedDirectoryFor(dir, allowUser) {
			continue
		}
		real, err := canonicalPath(filepath.Join(dir, name))
		if err != nil || !trustedDirectoryFor(filepath.Dir(real), allowUser) {
			continue
		}
		info, err := os.Lstat(real)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && (stat.Uid == 0 || (allowUser && stat.Uid == uid)) {
			return real, nil
		}
	}
	return "", fmt.Errorf("SANDBOX_FAILED: trusted %s unavailable", name)
}

func (k *Kernel) executable(name string) (string, error) {
	path, err := k.cfg.Gates.ConfiguredTool(name, k.cfg.Domains.ControlledPaths)
	if err != nil {
		return "", err
	}
	if path == "" {
		path, err = trustedExecutable(name)
		if err != nil {
			return "", err
		}
	}
	for root := range k.roots {
		if hasPathPrefix(path, root) {
			return "", errScope
		}
	}
	return path, nil
}

func (k *Kernel) runtimeDir(path string) error {
	real, err := canonicalDir(path)
	if err != nil || real != path {
		return errScope
	}
	for root := range k.roots {
		if hasPathPrefix(real, root) || hasPathPrefix(root, real) {
			return errScope
		}
	}
	info, err := os.Lstat(real)
	if err != nil {
		return errScope
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := uint32(os.Geteuid())
	if !ok || (stat.Uid != 0 && stat.Uid != uid) {
		return errScope
	}
	if info.Mode().Perm()&0o022 != 0 && !isTrustedDarwinPackageDir(real, info, stat, uid) {
		return errScope
	}
	return nil
}

// Sandbox resource limits: prlimit caps single-file writes, descriptors and core
// dumps, and the sandbox /tmp tmpfs is sized.
const (
	gateFileSizeLimit  = "1073741824"
	gateOpenFilesLimit = "4096"
	gateTmpfsBytes     = "2147483648"
)

var launcherOptions sync.Map

// launcherSupports reports whether the validated launcher's help lists an
// option. Older bubblewrap releases lack --size; the tmpfs cap is then left
// to the per-file prlimit bound.
func launcherSupports(launcher, option string) bool {
	key := launcher + "\x00" + option
	if known, ok := launcherOptions.Load(key); ok {
		return known.(bool)
	}
	cmd := exec.Command(launcher, "--help")
	cmd.Env = []string{}
	out, _ := cmd.CombinedOutput()
	supported := strings.Contains(string(out), option+" ")
	launcherOptions.Store(key, supported)
	return supported
}

var goDirective = regexp.MustCompile(`(?m)^[ \t]*go[ \t]+(1\.[0-9]+)(?:\.[0-9]+)?[ \t]*(?://[^\n]*)?\r?$`)

func (k *Kernel) goSDK(dir, workdir string) (string, error) {
	gates := k.cfg.Gates
	if len(gates.GoToolchains) > 0 {
		for current := workdir; ; current = path.Dir(current) {
			mod, err := readObject(dir, path.Join(current, "go.mod"), 4<<20)
			if err == nil {
				if version := goDirective.FindSubmatch(mod.data); version != nil {
					if sdk := gates.GoToolchains[string(version[1])]; sdk != "" {
						return config.TrustedRuntimeDir(sdk, k.cfg.Domains.ControlledPaths)
					}
				}
				break
			}
			if !os.IsNotExist(err) {
				return "", errScope
			}
			if current == "" || current == "." {
				break
			}
		}
	}
	binary, err := k.executable("go")
	if err != nil || filepath.Base(binary) != "go" || filepath.Base(filepath.Dir(binary)) != "bin" {
		return "", errScope
	}
	return filepath.Dir(filepath.Dir(binary)), nil
}

// Sandbox mount locations for the read-only offline Python virtualenv inside
// Linux bwrap sandboxes. sandboxPythonVenvFallback is used only if a custom
// base interpreter prefix or extra mount collides with /opt/python/venv.
const (
	sandboxPythonVenv         = "/opt/python/venv"
	sandboxPythonVenvFallback = "/runtime/python-venv"
)

// pythonVenvSensitiveFiles lists credential/config filenames masked at the root
// of mounted Python virtualenv and base interpreter directories on both Linux
// and Darwin.
var pythonVenvSensitiveFiles = []string{"pip.conf", ".pypirc", ".netrc"}

// pythonVenvEnvVars returns the authoritative offline Python virtualenv
// environment variables for the given sandbox venv path.
func pythonVenvEnvVars(venvPath string) []string {
	return []string{
		"VIRTUAL_ENV=" + venvPath,
		"PYTHONNOUSERSITE=1",
		"PYTHONDONTWRITEBYTECODE=1",
		"PIP_NO_INDEX=1",
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"PIP_CONFIG_FILE=/dev/null",
		"PIP_NO_CACHE_DIR=1",
	}
}

func isPythonVenvEnvEntry(entry string) bool {
	for _, prefix := range []string{
		"VIRTUAL_ENV=",
		"PYTHONNOUSERSITE=",
		"PYTHONDONTWRITEBYTECODE=",
		"PIP_NO_INDEX=",
		"PIP_DISABLE_PIP_VERSION_CHECK=",
		"PIP_CONFIG_FILE=",
		"PIP_NO_CACHE_DIR=",
	} {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

func appendAuthoritativePythonVenvEnv(env []string, venvPath string) []string {
	out := make([]string, 0, len(env)+7)
	for _, entry := range env {
		if isPythonVenvEnvEntry(entry) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, pythonVenvEnvVars(venvPath)...)
}

// pythonRuntime returns the trusted Python virtualenv directory, optional base
// interpreter prefix, and canonical interpreter executable mounted read-only
// into writable L2 sandboxes. It returns an empty struct and nil error only
// when gates.python_venv is unset. Whenever gates.python_venv is configured
// (including whitespace-only strings), any validation or launch-time
// revalidation failure fails closed.
func (k *Kernel) pythonRuntime() (config.PythonRuntimeInfo, error) {
	if k == nil || k.cfg == nil || k.cfg.Gates.PythonVenv == "" {
		return config.PythonRuntimeInfo{}, nil
	}
	info, err := k.cfg.Gates.PythonRuntime(k.cfg.Domains.ControlledPaths)
	if err != nil {
		return config.PythonRuntimeInfo{}, fmt.Errorf("SANDBOX_FAILED: python_venv unavailable: %w", err)
	}
	if info.VenvDir == "" || info.RealPython == "" {
		return config.PythonRuntimeInfo{}, fmt.Errorf("SANDBOX_FAILED: python_venv unavailable: empty virtualenv directory")
	}
	if rerr := k.runtimeDir(info.VenvDir); rerr != nil {
		return config.PythonRuntimeInfo{}, fmt.Errorf("SANDBOX_FAILED: python_venv unavailable: %w", rerr)
	}
	if info.BasePrefix != "" {
		if rerr := k.runtimeDir(info.BasePrefix); rerr != nil {
			return config.PythonRuntimeInfo{}, fmt.Errorf("SANDBOX_FAILED: python_venv base prefix unavailable: %w", rerr)
		}
	}
	return info, nil
}

// HasPythonVenvConfigured reports whether a trusted offline Python virtualenv
// is mounted read-only inside writable L2 sandboxes.
func (k *Kernel) HasPythonVenvConfigured() bool {
	info, err := k.pythonRuntime()
	return err == nil && info.VenvDir != ""
}
