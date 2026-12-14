package repokernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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
		python, err = k.executable("python3")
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

// Gate resource limits: prlimit caps single-file writes, descriptors and core
// dumps, and the sandbox /tmp tmpfs is sized. Address space and process count
// stay unlimited because the race detector and parallel test builds need them.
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

func (k *Kernel) cargoRuntime() (string, error) {
	sdk := k.cfg.Gates.RustToolchain
	if sdk == "" {
		cargo, err := k.executable("cargo")
		if err != nil || filepath.Base(cargo) != "cargo" {
			return "", errScope
		}
		sdk = filepath.Dir(filepath.Dir(cargo))
	}
	sdk, err := config.TrustedRuntimeDir(sdk, k.cfg.Domains.ControlledPaths)
	if err != nil || k.runtimeDir(filepath.Join(sdk, "lib", "rustlib")) != nil {
		return "", errScope
	}
	for _, name := range []string{"cargo", "rustc", "rustdoc"} {
		executable := filepath.Join(sdk, "bin", name)
		tools := config.GatesConfig{ToolPaths: map[string]string{name: executable}}
		real, err := tools.ConfiguredTool(name, k.cfg.Domains.ControlledPaths)
		if err != nil || real != executable {
			return "", errScope
		}
		if explicit, err := k.cfg.Gates.ConfiguredTool(name, k.cfg.Domains.ControlledPaths); err != nil || explicit != "" && explicit != real && filepath.Base(explicit) != "rustup" {
			return "", errScope
		}
	}
	return sdk, nil
}

func (k *Kernel) gateCommand(ctx context.Context, dir, workdir string, argv []string) (*exec.Cmd, error) {
	return k.cachedGateCommand(ctx, dir, workdir, argv, "")
}

func (k *Kernel) cachedGateCommand(ctx context.Context, dir, workdir string, argv []string, cache string) (*exec.Cmd, error) {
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
		"--die-with-parent", "--new-session", "--unshare-all", "--unshare-user", "--uid", "65534", "--gid", "65534",
		"--cap-drop", "ALL", "--dev", "/dev", "--proc", "/proc",
	}
	if launcherSupports(launcher, "--size") {
		args = append(args, "--size", gateTmpfsBytes)
	}
	args = append(args, "--tmpfs", "/tmp", "--bind", dir, "/work", "--chdir", path.Join("/work", workdir))
	env := []string{"PATH=/tools:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LANG=C", "LC_ALL=C"}
	native := argv[0] == "cargo" || argv[0] == "go" && (k.cfg.Gates.GoCGO || slices.Contains(argv, "-race"))
	if argv[0] != "go" || native {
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
				if native && strings.HasPrefix(lib, "/lib/") {
					args = append(args, "--ro-bind", "/usr"+lib, "/usr"+lib)
				}
			}
		}
	}
	if native {
		env[0] = "PATH=/tools:/usr/bin:/bin"
		for _, name := range []string{"gcc", "ld", "as", "ar"} {
			tool, err := trustedExecutable(name)
			if err != nil {
				return nil, err
			}
			args = append(args, "--ro-bind", tool, "/usr/bin/"+name)
		}
		args = append(args, "--symlink", "gcc", "/usr/bin/cc", "--ro-bind", "/usr/lib/gcc", "/usr/lib/gcc",
			"--ro-bind", "/usr/include", "/usr/include")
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
		if err := k.cfg.Gates.ValidateRuntimes(k.cfg.Domains.ControlledPaths); err != nil {
			return nil, err
		}
		sdk, err := k.goSDK(dir, workdir)
		if err != nil || k.runtimeDir(sdk) != nil || k.runtimeDir(filepath.Join(sdk, "pkg", "tool")) != nil {
			return nil, errors.New("GATE_SANDBOX_FAILED: invalid Go SDK")
		}
		for _, candidate := range k.cfg.Gates.ModCacheDir {
			mod, err := config.TrustedRuntimeDir(candidate, k.cfg.Domains.ControlledPaths)
			if err != nil {
				return nil, err
			}
			if k.runtimeDir(filepath.Join(mod, "cache", "download")) == nil {
				args = append(args, "--ro-bind", mod, "/modules")
				env = append(env, "GOMODCACHE=/modules")
				break
			}
		}
		if cache != "" {
			args = append(args, "--bind", cache, "/tmp/cache")
		}
		cgo := "0"
		if native {
			cgo = "1"
		}
		args = append(args, "--ro-bind", sdk, "/sdk", "--", "/sdk/bin/go")
		if argv[1] == "test" && !slices.Contains(argv, "-count=1") {
			argv = slices.Insert(slices.Clone(argv), 2, "-count=1")
		}
		env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/cache", "GOPATH=/tmp/gopath", "GOMAXPROCS=8",
			"GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOPROXY=off", "GOFLAGS=-buildvcs=false -mod=readonly",
			"CGO_ENABLED="+cgo, "GOTELEMETRY=off", "GONOSUMDB=*", "GOSUMDB=off")
	case "cargo":
		sdk, err := k.cargoRuntime()
		if err != nil {
			return nil, err
		}
		if argv[1] == "test" {
			for _, name := range []string{"openssl", "curl"} {
				if _, ok := k.cfg.Gates.ToolPaths[name]; ok {
					tool, err := k.executable(name)
					if err != nil {
						return nil, err
					}
					args = append(args, "--ro-bind", tool, "/tools/"+name)
				}
			}
		}
		args = append(args, "--ro-bind", sdk, "/rust", "--dir", "/tmp/cargo")
		if home := k.cfg.Gates.CargoHome; home != "" {
			home, err = config.TrustedRuntimeDir(home, k.cfg.Domains.ControlledPaths)
			if err != nil {
				return nil, err
			}
			for _, sub := range []string{"registry", "git"} {
				source := filepath.Join(home, sub)
				if _, err := os.Lstat(source); os.IsNotExist(err) {
					continue
				}
				if k.runtimeDir(source) != nil {
					return nil, errScope
				}
				args = append(args, "--ro-bind", source, "/tmp/cargo/"+sub)
			}
		}
		env = append(env, "CARGO_HOME=/tmp/cargo", "CARGO_NET_OFFLINE=true", "CARGO_TARGET_DIR=/tmp/target",
			"CARGO_BUILD_JOBS=8", "CARGO_TERM_COLOR=never", "RUSTC=/rust/bin/rustc", "RUSTDOC=/rust/bin/rustdoc")
		args = append(args, "--", "/rust/bin/cargo")
		if !slices.Contains(argv, "--offline") {
			args = append(args, "--offline")
		}
		if _, err := os.Lstat(filepath.Join(dir, workdir, "Cargo.lock")); err == nil && !slices.Contains(argv, "--locked") {
			argv = append(slices.Clone(argv), "--locked")
		}
	case "python3", "pytest":
		home, python, packages, err := k.pythonRuntime()
		if err != nil {
			return nil, err
		}
		args = append(args, "--ro-bind", python, "/python/bin/python3", "--ro-bind", filepath.Join(home, "lib"), "/python/lib")
		if packages != "" {
			args = append(args, "--ro-bind", packages, "/packages")
			env = append(env, "PYTHONPATH=/packages")
		}
		env = append(env, "PYTHONHOME=/python", "PYTHONNOUSERSITE=1", "PYTHONSAFEPATH=1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1", "PIP_NO_INDEX=1")
		args = append(args, "--", "/python/bin/python3", "-B", "-m")
		if argv[0] == "python3" {
			argv = argv[2:]
		}
		args = append(args, argv[0])
		if argv[0] == "pytest" {
			args = append(args, "-p", "no:cacheprovider")
		}
	case "node", "tsc":
		node, err := k.executable("node")
		if err != nil {
			return nil, err
		}
		args = append(args, "--ro-bind", node, "/tools/node")
		if argv[0] == "tsc" {
			tsc, err := k.executable("tsc")
			if err != nil || !strings.HasSuffix(tsc, "/typescript/bin/tsc") {
				return nil, errScope
			}
			root := filepath.Dir(filepath.Dir(tsc))
			if k.runtimeDir(root) != nil {
				return nil, errScope
			}
			args = append(args, "--ro-bind", root, "/typescript", "--", "/tools/node", "/typescript/bin/tsc", "--pretty", "false")
		} else {
			args = append(args, "--", "/tools/node", "--test-reporter=tap")
		}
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
	cmd := exec.CommandContext(ctx, limiter, append(args, argv[1:]...)...)
	cmd.Dir, cmd.Env = "/", env
	return cmd, nil
}
