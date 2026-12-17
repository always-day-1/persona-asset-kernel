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

// isTrustedDarwinPackageDir allows Homebrew's 0775 admin/wheel install
// subtrees under /opt/homebrew and /usr/local while explicitly excluding
// mutable runtime state/config directories such as etc, var, and tmp.
func isTrustedDarwinPackageDir(dir string, info os.FileInfo, stat *syscall.Stat_t, uid uint32) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if info.Mode().Perm()&0o002 != 0 {
		return false
	}
	if stat.Uid != 0 && stat.Uid != uid {
		return false
	}
	if stat.Gid != 0 && stat.Gid != 80 {
		return false
	}
	lower := strings.ToLower(filepath.Clean(dir))
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		if lower == prefix {
			return true
		}
		if !strings.HasPrefix(lower, prefix+"/") {
			continue
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(lower, prefix+"/"), "/")
		switch first {
		case "bin", "sbin", "cellar", "caskroom", "opt", "frameworks", "lib", "libexec", "include", "share":
			return true
		}
		return false
	}
	return false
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
