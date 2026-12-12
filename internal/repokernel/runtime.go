package repokernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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
	if name == "go" {
		dirs = append(dirs, filepath.Join(runtime.GOROOT(), "bin"))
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
	return "", fmt.Errorf("GATE_SANDBOX_FAILED: trusted %s unavailable", name)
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

func (k *Kernel) pythonRuntime() (home, python, packages string, err error) {
	home = k.cfg.Gates.PythonHome
	if home == "" {
		python, err = trustedExecutable("python3")
		if err != nil {
			return "", "", "", err
		}
		home = filepath.Dir(filepath.Dir(python))
	} else {
		if k.runtimeDir(home) != nil || k.runtimeDir(filepath.Join(home, "bin")) != nil {
			return "", "", "", errScope
		}
		python, err = filepath.EvalSymlinks(filepath.Join(home, "bin", "python3"))
		if err != nil || filepath.Dir(python) != filepath.Join(home, "bin") || !strings.HasPrefix(filepath.Base(python), "python3") {
			return "", "", "", errScope
		}
		info, err := os.Lstat(python)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
			return "", "", "", errScope
		}
	}
	if k.runtimeDir(filepath.Join(home, "lib")) != nil {
		return "", "", "", errScope
	}
	packages = k.cfg.Gates.PytestPackages
	if packages != "" {
		if k.runtimeDir(packages) != nil || (filepath.Base(packages) != "site-packages" && filepath.Base(packages) != "dist-packages") {
			return "", "", "", errScope
		}
		if info, err := os.Lstat(filepath.Join(packages, "pytest")); err != nil || !info.IsDir() {
			return "", "", "", errScope
		}
	}
	return home, python, packages, nil
}

func (k *Kernel) gateCommand(ctx context.Context, dir string, argv []string) (*exec.Cmd, error) {
	launcher, err := k.executable("bwrap")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--die-with-parent", "--new-session", "--unshare-all", "--unshare-user", "--uid", "65534", "--gid", "65534",
		"--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--bind", dir, "/work", "--chdir", "/work",
	}
	env := []string{"PATH=/tools:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LANG=C", "LC_ALL=C"}
	if argv[0] != "go" {
		libraries, err := filepath.Glob("/lib/*-linux-gnu")
		if err != nil {
			return nil, err
		}
		if len(libraries) == 0 {
			libraries = []string{"/lib"}
		}
		for _, lib := range append(libraries, "/lib64") {
			if _, err := os.Stat(lib); err == nil {
				args = append(args, "--ro-bind", lib, lib)
			}
		}
	}
	if argv[0] == "npm" || argv[0] == "make" {
		shell, err := trustedExecutable("sh")
		if err != nil {
			return nil, err
		}
		args = append(args, "--ro-bind", shell, "/bin/sh")
	}
	switch argv[0] {
	case "go":
		binary, err := k.executable("go")
		if err != nil {
			return nil, err
		}
		sdk := filepath.Dir(filepath.Dir(binary))
		if filepath.Base(binary) != "go" || filepath.Base(filepath.Dir(binary)) != "bin" ||
			k.runtimeDir(sdk) != nil || k.runtimeDir(filepath.Join(sdk, "pkg", "tool")) != nil {
			return nil, errors.New("GATE_SANDBOX_FAILED: invalid Go SDK")
		}
		args = append(args, "--ro-bind", sdk, "/sdk", "--", "/sdk/bin/go")
		env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/cache", "GOPATH=/tmp/gopath", "GOMAXPROCS=8",
			"GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOPROXY=off", "GOFLAGS=-buildvcs=false -mod=readonly",
			"CGO_ENABLED=0", "GOTELEMETRY=off")
	case "pytest":
		home, python, packages, err := k.pythonRuntime()
		if err != nil {
			return nil, err
		}
		args = append(args, "--ro-bind", python, "/python/bin/python3", "--ro-bind", filepath.Join(home, "lib"), "/python/lib")
		if packages != "" {
			args = append(args, "--ro-bind", packages, "/packages")
			env = append(env, "PYTHONPATH=/packages")
		}
		env = append(env, "PYTHONHOME=/python", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1")
		args = append(args, "--", "/python/bin/python3", "-B", "-m", "pytest", "-p", "no:cacheprovider")
	case "npm":
		node, err := trustedExecutable("node")
		if err != nil {
			return nil, err
		}
		npm, err := trustedExecutable("npm")
		if err != nil || !strings.HasSuffix(npm, "/npm/bin/npm-cli.js") {
			return nil, errors.New("GATE_SANDBOX_FAILED: invalid npm runtime")
		}
		args = append(args, "--ro-bind", node, "/tools/node", "--ro-bind", filepath.Dir(filepath.Dir(npm)), "/npm",
			"--", "/tools/node", "/npm/bin/npm-cli.js")
		env = append(env, "npm_config_offline=true", "npm_config_audit=false", "npm_config_fund=false",
			"npm_config_update_notifier=false", "npm_config_cache=/tmp/npm-cache", "npm_config_ignore_scripts=true")
	case "make":
		binary, err := trustedExecutable("make")
		if err != nil {
			return nil, err
		}
		for _, name := range []string{"true", "false", "echo", "printf", "test"} {
			if tool, err := trustedExecutable(name); err == nil {
				args = append(args, "--ro-bind", tool, "/tools/"+name)
			}
		}
		args = append(args, "--ro-bind", binary, "/tools/make", "--", "/tools/make")
	default:
		return nil, errScope
	}
	cmd := exec.CommandContext(ctx, launcher, append(args, argv[1:]...)...)
	cmd.Dir, cmd.Env = "/", env
	return cmd, nil
}
