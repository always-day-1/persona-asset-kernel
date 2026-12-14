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

func trustedDirectory(dir string) bool {
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) {
		return false
	}
	for ; dir != "/"; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return false
		}
	}
	return true
}

func trustedExecutable(name string) (string, error) {
	dirs := filepath.SplitList(os.Getenv("PATH"))
	switch name {
	case "go":
		dirs = append(dirs, filepath.Join(runtime.GOROOT(), "bin"))
	case "prlimit":
		dirs = append(dirs, "/usr/bin", "/bin")
	}
	for _, dir := range dirs {
		if !trustedDirectory(dir) {
			continue
		}
		real, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err != nil || !trustedDirectory(filepath.Dir(real)) {
			continue
		}
		info, err := os.Lstat(real)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid == 0 {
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
		return trustedExecutable(name)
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
	if err != nil || info.Mode().Perm()&0o022 != 0 {
		return errScope
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Getuid())) {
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
