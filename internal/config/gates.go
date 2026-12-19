package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

func trustedOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid())) && info.Mode().Perm()&0o022 == 0
}

// IsTrustedDarwinPackageDir allows Homebrew's 0775 admin/wheel install
// subtrees under /opt/homebrew and /usr/local while explicitly excluding
// mutable runtime state/config directories such as etc, var, and tmp.
func IsTrustedDarwinPackageDir(dir string, info os.FileInfo) bool {
	return IsTrustedDarwinPackageDirForUID(dir, info, uint32(os.Geteuid()))
}

// IsTrustedDarwinPackageDirForUID is like IsTrustedDarwinPackageDir for an
// explicit effective UID (shared by config and repokernel).
func IsTrustedDarwinPackageDirForUID(dir string, info os.FileInfo, uid uint32) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Perm()&0o002 != 0 {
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
	// Python.org macOS framework installer installs 0775 root:admin directories
	// under /Library/Frameworks/Python.framework/Versions/3.*.
	const pyFramework = "/library/frameworks/python.framework"
	if lower == pyFramework || lower == pyFramework+"/versions" {
		return true
	}
	if strings.HasPrefix(lower, pyFramework+"/versions/") {
		rest := strings.TrimPrefix(lower, pyFramework+"/versions/")
		ver, afterVer, hasAfter := strings.Cut(rest, "/")
		if !isPython3VersionSegment(ver) {
			return false
		}
		if !hasAfter {
			return true
		}
		sub, _, _ := strings.Cut(afterVer, "/")
		switch sub {
		case "bin", "lib", "include", "share", "resources":
			return true
		}
		return false
	}
	return false
}

func isTrustedDarwinPackageDir(dir string, info os.FileInfo) bool {
	return IsTrustedDarwinPackageDir(dir, info)
}

var sensitiveHomeSubpaths = []string{
	".ssh", ".aws", ".gnupg", ".kube", ".persona", ".docker",
	".claude", ".codex", ".netrc", ".pypirc", ".git-credentials",
	".pip", ".config/pip", ".cache/pip", ".config/persona-asset-kernel",
	"Library/Keychains", "Library/Application Support/pip", "Library/Caches/pip",
}

// SensitiveHomeSubpaths lists host HOME-relative credential, secret, and
// package-manager config/cache subpaths that must never be mounted or exposed
// to L2 sandboxes (single source of truth shared with Darwin Seatbelt).
func SensitiveHomeSubpaths() []string {
	return slices.Clone(sensitiveHomeSubpaths)
}

func trustedToolDir(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || (!trustedOwner(info) && !isTrustedDarwinPackageDir(dir, info)) {
		return false
	}
	for parent := filepath.Dir(dir); parent != "/"; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil {
			return false
		}
		if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 && !isTrustedDarwinPackageDir(parent, info) {
			return false
		}
	}
	return true
}

func (gates GatesConfig) ConfiguredTool(name string, roots []string) (string, error) {
	path, ok := gates.ToolPaths[name]
	if !ok {
		return "", nil
	}
	switch name {
	case "bwrap", "sandbox-exec", "git", "go", "python3", "node", "tsc", "cargo", "rustc", "rustdoc", "openssl", "curl", "claude":
	default:
		return "", fmt.Errorf("gates.tool_paths: unsupported tool %q", name)
	}
	if !toolPath.MatchString(path) || filepath.Clean(path) != path || !filepath.IsAbs(path) {
		return "", fmt.Errorf("gates.tool_paths.%s: expected an absolute executable path", name)
	}
	real, err := canonicalPath(path)
	if err != nil || !trustedToolDir(filepath.Dir(path)) || !trustedToolDir(filepath.Dir(real)) {
		return "", fmt.Errorf("gates.tool_paths.%s: missing tool or untrusted directory", name)
	}
	info, err := os.Lstat(real)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || !trustedOwner(info) {
		return "", fmt.Errorf("gates.tool_paths.%s: expected a private executable owned by root or the service user", name)
	}
	parent, err := canonicalPath(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("gates.tool_paths.%s: invalid parent", name)
	}
	for _, root := range roots {
		resolved, err := canonicalPath(root)
		if err != nil {
			resolved = root
		}
		for _, candidate := range []string{path, parent, real} {
			if strings.HasPrefix(candidate+"/", filepath.Clean(root)+"/") || strings.HasPrefix(candidate+"/", resolved+"/") {
				return "", fmt.Errorf("gates.tool_paths.%s: tool inside controlled workspace", name)
			}
		}
	}
	if name == "go" {
		sdk := filepath.Dir(filepath.Dir(real))
		if real != filepath.Join(sdk, "bin", "go") || !trustedToolDir(filepath.Join(sdk, "pkg", "tool")) {
			return "", errors.New("gates.tool_paths.go: use the Go SDK bin/go executable, wrappers are unsupported")
		}
	}
	return real, nil
}

func trustedFileInDir(dir string, info os.FileInfo) bool {
	if trustedOwner(info) {
		return true
	}
	return isTrustedDarwinPackageDir(dir, info)
}

func overlapsAnyRoot(candidate string, roots []string) bool {
	for _, root := range roots {
		if overlap, err := pathsOverlapCheck(candidate, root); err != nil || overlap {
			return true
		}
	}
	return false
}

func TrustedRuntimeDir(dir string, roots []string) (string, error) {
	denied := errors.New("gates: invalid or untrusted runtime directory")
	if !toolPath.MatchString(dir) || filepath.Clean(dir) != dir || !trustedToolDir(dir) {
		return "", denied
	}
	real, err := canonicalPath(dir)
	if err != nil || real == "/" || !trustedToolDir(real) {
		return "", denied
	}
	if overlapsAnyRoot(dir, roots) || overlapsAnyRoot(real, roots) {
		return "", denied
	}
	return real, nil
}

func (gates GatesConfig) ValidateRuntimes(roots []string) error {
	for version, dir := range gates.GoToolchains {
		sdk, err := TrustedRuntimeDir(dir, roots)
		if err != nil || !goMinor.MatchString(version) {
			return errors.New("gates.go_toolchains: expected a trusted SDK keyed by Go minor version")
		}
		tool := GatesConfig{ToolPaths: map[string]string{"go": filepath.Join(sdk, "bin", "go")}}
		binary, err := tool.ConfiguredTool("go", roots)
		if err != nil || binary != tool.ToolPaths["go"] {
			return errors.New("gates.go_toolchains: invalid Go executable")
		}
		data, err := os.ReadFile(filepath.Join(sdk, "VERSION"))
		line, _, _ := strings.Cut(string(data), "\n")
		if err != nil || line != "go"+version && !strings.HasPrefix(line, "go"+version+".") {
			return errors.New("gates.go_toolchains: SDK version mismatch")
		}
	}
	for _, dir := range gates.ModCacheDir {
		if _, err := TrustedRuntimeDir(dir, roots); err != nil {
			return errors.New("gates.modcache_dir: invalid module cache")
		}
	}
	if gates.RustToolchain != "" || gates.RustupHome != "" || gates.CargoHome != "" {
		if _, _, err := gates.RustRuntime(roots); err != nil {
			return err
		}
	}
	if gates.PythonVenv != "" {
		if _, err := gates.PythonRuntime(roots); err != nil {
			return err
		}
	}
	if gates.BrowserBinary != "" {
		if _, err := TrustedBrowserBinary(gates.BrowserBinary, roots); err != nil {
			return err
		}
	}
	for target, src := range gates.ExtraROMounts {
		if _, err := TrustedExtraROMount(src, target, roots); err != nil {
			return err
		}
	}
	return nil
}

var rustToolchainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// RustRuntime resolves the trusted read-only Rust toolchain directory and the
// optional cargo home. The toolchain is rust_toolchain, or else the
// default_toolchain named in rustup_home/settings.toml; it must hold trusted
// bin/cargo and bin/rustc executables. Both results are empty when no
// toolchain is configured.
func (gates GatesConfig) RustRuntime(roots []string) (toolchain, cargoHome string, err error) {
	dir := gates.RustToolchain
	if dir == "" && gates.RustupHome != "" {
		home, err := TrustedRuntimeDir(gates.RustupHome, roots)
		if err != nil || isSensitiveHostPath(home) {
			return "", "", errors.New("gates.rustup_home: invalid or untrusted rustup home")
		}
		name, err := rustupDefaultToolchain(filepath.Join(home, "settings.toml"))
		if err != nil {
			return "", "", err
		}
		dir = filepath.Join(home, "toolchains", name)
	}
	if gates.CargoHome != "" {
		cargoHome, err = TrustedRuntimeDir(gates.CargoHome, roots)
		if err != nil || isSensitiveHostPath(cargoHome) {
			return "", "", errors.New("gates.cargo_home: invalid or untrusted cargo home")
		}
	}
	if dir == "" {
		return "", "", nil
	}
	toolchain, err = TrustedRuntimeDir(dir, roots)
	if err != nil || isSensitiveHostPath(toolchain) {
		return "", "", errors.New("gates.rust_toolchain: invalid or untrusted toolchain directory")
	}
	for _, tool := range []string{"cargo", "rustc"} {
		info, err := os.Lstat(filepath.Join(toolchain, "bin", tool))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || !trustedOwner(info) {
			return "", "", fmt.Errorf("gates.rust_toolchain: missing trusted bin/%s", tool)
		}
	}
	return toolchain, cargoHome, nil
}

// rustupDefaultToolchain reads default_toolchain from a rustup settings file.
func rustupDefaultToolchain(settings string) (string, error) {
	denied := errors.New("gates.rustup_home: settings.toml names no valid default_toolchain")
	data, err := os.ReadFile(settings)
	if err != nil || len(data) > 64<<10 {
		return "", denied
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "default_toolchain" {
			continue
		}
		name := strings.Trim(strings.TrimSpace(value), `"'`)
		if !rustToolchainName.MatchString(name) || name == "." || name == ".." {
			return "", denied
		}
		return name, nil
	}
	return "", denied
}

// PythonRuntimeInfo holds the validated canonical paths for an offline Python
// virtualenv runtime: VenvDir is the virtualenv root, BasePrefix is any
// required non-system base interpreter prefix outside VenvDir, and RealPython
// is the canonical regular executable target of bin/python3.
type PythonRuntimeInfo struct {
	VenvDir    string
	BasePrefix string
	RealPython string
}

type pyvenvCfgInfo struct {
	Home         string
	HasHome      bool
	MinorVersion string
}

func extractPython3Minor(raw string) string {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || parts[0] != "3" || len(parts[1]) == 0 || len(parts[1]) > 3 {
		return ""
	}
	for i := 0; i < len(parts[1]); i++ {
		if parts[1][i] < '0' || parts[1][i] > '9' {
			return ""
		}
	}
	return "3." + parts[1]
}

func isPython3MinorBinaryName(name string) bool {
	if !strings.HasPrefix(name, "python3.") {
		return false
	}
	minor := extractPython3Minor(strings.TrimPrefix(name, "python"))
	return minor != "" && "python"+minor == name
}

// parsePyvenvCfg extracts `home = <dir>` and optional Python 3 minor version
// (`version` / `version_info`) from a validated regular pyvenv.cfg file
// (<= 64 KiB), opening with O_NOFOLLOW and cross-checking inode identity.
// It rejects empty or duplicate home keys.
func parsePyvenvCfg(cfgPath string, expected os.FileInfo) (pyvenvCfgInfo, error) {
	f, err := os.OpenFile(cfgPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return pyvenvCfgInfo{}, errors.New("gates.python_venv: unreadable pyvenv.cfg")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 || (expected != nil && !os.SameFile(fi, expected)) {
		return pyvenvCfgInfo{}, errors.New("gates.python_venv: invalid or untrusted pyvenv.cfg")
	}
	data, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(data) > 64<<10 {
		return pyvenvCfgInfo{}, errors.New("gates.python_venv: unreadable pyvenv.cfg")
	}
	var info pyvenvCfgInfo
	var versionInfoMinor string
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "home":
			trimmed := strings.TrimSpace(val)
			if trimmed == "" {
				return pyvenvCfgInfo{}, errors.New("gates.python_venv: empty home in pyvenv.cfg")
			}
			if info.HasHome {
				return pyvenvCfgInfo{}, errors.New("gates.python_venv: duplicate home in pyvenv.cfg")
			}
			info.Home = trimmed
			info.HasHome = true
		case "version":
			if info.MinorVersion == "" {
				info.MinorVersion = extractPython3Minor(val)
			}
		case "version_info":
			if versionInfoMinor == "" {
				versionInfoMinor = extractPython3Minor(val)
			}
		}
	}
	if info.MinorVersion == "" {
		info.MinorVersion = versionInfoMinor
	}
	return info, nil
}

func sameResolvedPath(a, b string) bool {
	if pathEqualOS(a, b) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

// resolvePyvenvHomeBasePrefix validates pyvenv.cfg's `home = <dir>` via
// component-by-component traversal and derives any required non-system base
// interpreter prefix (supporting both direct `<prefix>/bin` installs and
// shim/symlink directories such as CommandLineTools/usr/bin, ~/.local/bin, or
// /opt/homebrew/opt/python-3.X/bin).
func resolvePyvenvHomeBasePrefix(rawHome, minorVersion, venvDir, realPy string, pyInVenv bool, roots []string) (string, error) {
	if rawHome == "" || !filepath.IsAbs(rawHome) || strings.ContainsAny(rawHome, "\x00\r\n") ||
		isSensitiveHostPath(rawHome) || overlapsAnyRoot(rawHome, roots) {
		return "", errors.New("gates.python_venv: invalid or untrusted pyvenv.cfg home")
	}
	realHome, err := resolveTrustedPathComponentByComponent(rawHome, roots)
	if err != nil {
		return "", fmt.Errorf("gates.python_venv: pyvenv.cfg home: %w", err)
	}
	if isSensitiveHostPath(realHome) || overlapsAnyRoot(realHome, roots) {
		return "", errors.New("gates.python_venv: untrusted pyvenv.cfg home")
	}
	homeInfo, err := os.Lstat(realHome)
	if err != nil || !homeInfo.IsDir() || !trustedToolDir(realHome) {
		return "", errors.New("gates.python_venv: pyvenv.cfg home is not a trusted directory")
	}
	if pathHasPrefixOS(realHome, venvDir) || isSystemMountedPythonDir(realHome) {
		return "", nil
	}
	// Prefer resolving an explicit candidate interpreter inside realHome before
	// falling back to directory-only prefix derivation. Dual-lib layouts such as
	// Homebrew Python 3.14 place lib/python3.14 both directly under the Cellar
	// version root and inside Frameworks/Python.framework/Versions/3.14; checking
	// the candidate interpreter first verifies canonical path & file identity and
	// derives the base prefix from the same interpreter as bin/python3.
	var candidates []string
	appendCandidate := func(name string) {
		if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." || slices.Contains(candidates, name) {
			return
		}
		candidates = append(candidates, name)
	}
	if !pyInVenv {
		base := filepath.Base(realPy)
		if strings.HasPrefix(base, "python3") && base != "python3" {
			appendCandidate(base)
		}
	}
	if minorVersion != "" {
		appendCandidate("python" + minorVersion)
	} else {
		if !pyInVenv {
			if linkTarget, lerr := os.Readlink(filepath.Join(venvDir, "bin", "python3")); lerr == nil {
				if targetBase := filepath.Base(linkTarget); isPython3MinorBinaryName(targetBase) {
					appendCandidate(targetBase)
				}
			}
		}
		if entries, derr := os.ReadDir(filepath.Join(venvDir, "bin")); derr == nil {
			for _, entry := range entries {
				if isPython3MinorBinaryName(entry.Name()) {
					appendCandidate(entry.Name())
				}
			}
		}
	}
	appendCandidate("python3")
	if !pyInVenv {
		if base := filepath.Base(realPy); strings.EqualFold(base, "python") {
			appendCandidate(base)
		}
	}
	for _, name := range candidates {
		candPath := filepath.Join(realHome, name)
		if _, lstatErr := os.Lstat(candPath); lstatErr != nil {
			if errors.Is(lstatErr, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("gates.python_venv: pyvenv.cfg home interpreter %s: %w", name, lstatErr)
		}
		homePy, rerr := resolveTrustedPathComponentByComponent(candPath, roots)
		if rerr != nil {
			return "", fmt.Errorf("gates.python_venv: pyvenv.cfg home interpreter %s: %w", name, rerr)
		}
		if isSensitiveHostPath(homePy) || overlapsAnyRoot(homePy, roots) {
			return "", errors.New("gates.python_venv: pyvenv.cfg home interpreter is untrusted")
		}
		homePyDir := filepath.Dir(homePy)
		if !trustedToolDir(homePyDir) || isSensitiveHostPath(homePyDir) || overlapsAnyRoot(homePyDir, roots) {
			return "", errors.New("gates.python_venv: pyvenv.cfg home interpreter resides in untrusted directory")
		}
		info, lerr := os.Lstat(homePy)
		if lerr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || !trustedFileInDir(homePyDir, info) {
			return "", errors.New("gates.python_venv: pyvenv.cfg home interpreter is not a trusted executable")
		}
		if !pyInVenv && sameResolvedPath(homePy, realPy) {
			if isSystemMountedPython(realPy) {
				return "", nil
			}
			return pythonBasePrefix(realPy, venvDir, roots)
		}
		if pathHasPrefixOS(homePy, venvDir) {
			return "", nil
		}
		if isSystemMountedPython(homePy) {
			if !pyInVenv && !isSystemMountedPython(realPy) {
				return "", errors.New("gates.python_venv: pyvenv.cfg home disagrees with bin/python3 base interpreter prefix")
			}
			return "", nil
		}
		return pythonBasePrefix(homePy, venvDir, roots)
	}
	if prefix, perr := pythonBasePrefixFromBinDir(realHome, venvDir, roots); perr == nil {
		return prefix, nil
	}
	return "", errors.New("gates.python_venv: cannot establish trusted base interpreter prefix from pyvenv.cfg home")
}

// PythonRuntime resolves the trusted read-only Python virtualenv directory,
// any required base interpreter prefix (when the resolved interpreter binary or
// pyvenv.cfg home lives outside system mounts and the virtualenv itself), and
// the canonical interpreter executable path. All fields are empty when
// python_venv is unset.
func (gates GatesConfig) PythonRuntime(roots []string) (PythonRuntimeInfo, error) {
	if gates.PythonVenv == "" {
		return PythonRuntimeInfo{}, nil
	}
	if !toolPath.MatchString(gates.PythonVenv) || filepath.Clean(gates.PythonVenv) != gates.PythonVenv ||
		!filepath.IsAbs(gates.PythonVenv) || isSensitiveHostPath(gates.PythonVenv) ||
		isBroadRuntimeRoot(gates.PythonVenv) || overlapsAnyRoot(gates.PythonVenv, roots) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: invalid or untrusted virtualenv directory")
	}
	resolvedVenv, err := resolveTrustedPathComponentByComponent(gates.PythonVenv, roots)
	if err != nil {
		return PythonRuntimeInfo{}, fmt.Errorf("gates.python_venv: %w", err)
	}
	venvDir, err := TrustedRuntimeDir(gates.PythonVenv, roots)
	if err != nil || venvDir != resolvedVenv || isSensitiveHostPath(venvDir) || isBroadRuntimeRoot(venvDir) || overlapsAnyRoot(venvDir, roots) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: invalid or untrusted virtualenv directory")
	}
	binDir := filepath.Join(venvDir, "bin")
	binLstat, err := os.Lstat(binDir)
	if err != nil || !binLstat.IsDir() || !trustedToolDir(binDir) || isSensitiveHostPath(binDir) || overlapsAnyRoot(binDir, roots) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: missing or untrusted bin directory")
	}
	cfgPath := filepath.Join(venvDir, "pyvenv.cfg")
	var cfgInfoParsed pyvenvCfgInfo
	if cfgInfo, cfgErr := os.Lstat(cfgPath); cfgErr == nil {
		if !cfgInfo.Mode().IsRegular() || cfgInfo.Size() > 64<<10 || !trustedFileInDir(venvDir, cfgInfo) {
			return PythonRuntimeInfo{}, errors.New("gates.python_venv: invalid or untrusted pyvenv.cfg")
		}
		cfgInfoParsed, err = parsePyvenvCfg(cfgPath, cfgInfo)
		if err != nil {
			return PythonRuntimeInfo{}, err
		}
	} else if !errors.Is(cfgErr, os.ErrNotExist) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: unreadable pyvenv.cfg")
	}

	pyPath := filepath.Join(binDir, "python3")
	realPy, err := resolveTrustedPathComponentByComponent(pyPath, roots)
	if err != nil {
		return PythonRuntimeInfo{}, fmt.Errorf("gates.python_venv: bin/python3: %w", err)
	}
	if isSensitiveHostPath(realPy) || overlapsAnyRoot(realPy, roots) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: cannot resolve trusted bin/python3")
	}
	realPyDir := filepath.Dir(realPy)
	if !trustedToolDir(realPyDir) || isSensitiveHostPath(realPyDir) || overlapsAnyRoot(realPyDir, roots) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: bin/python3 resides in untrusted directory")
	}
	pyInfo, err := os.Lstat(realPy)
	if err != nil || !pyInfo.Mode().IsRegular() || pyInfo.Mode().Perm()&0o111 == 0 || !trustedFileInDir(realPyDir, pyInfo) {
		return PythonRuntimeInfo{}, errors.New("gates.python_venv: missing trusted executable bin/python3")
	}

	pyInVenv := pathHasPrefixOS(realPy, venvDir)
	var homeBasePrefix string
	if cfgInfoParsed.HasHome {
		homeBasePrefix, err = resolvePyvenvHomeBasePrefix(cfgInfoParsed.Home, cfgInfoParsed.MinorVersion, venvDir, realPy, pyInVenv, roots)
		if err != nil {
			return PythonRuntimeInfo{}, err
		}
	}

	var basePrefix string
	switch {
	case pyInVenv:
		// Self-contained or `--copies` virtualenv: use pyvenv.cfg home prefix if non-system.
		basePrefix = homeBasePrefix
	case isSystemMountedPython(realPy):
		if homeBasePrefix != "" {
			return PythonRuntimeInfo{}, errors.New("gates.python_venv: pyvenv.cfg home disagrees with system bin/python3")
		}
		basePrefix = ""
	default:
		basePrefix, err = pythonBasePrefix(realPy, venvDir, roots)
		if err != nil {
			return PythonRuntimeInfo{}, err
		}
		if homeBasePrefix != "" && !sameResolvedPath(basePrefix, homeBasePrefix) {
			return PythonRuntimeInfo{}, errors.New("gates.python_venv: pyvenv.cfg home disagrees with bin/python3 base interpreter prefix")
		}
	}
	if basePrefix != "" {
		if overlap, err := pathsOverlapCheck(venvDir, basePrefix); err != nil || overlap {
			return PythonRuntimeInfo{}, errors.New("gates.python_venv: virtualenv must stay outside base interpreter prefix")
		}
	}
	return PythonRuntimeInfo{
		VenvDir:    venvDir,
		BasePrefix: basePrefix,
		RealPython: realPy,
	}, nil
}

func hasDarwinUsrLocalPython3() bool {
	entries, err := os.ReadDir("/usr/local/lib")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "python3") {
			continue
		}
		if info, serr := os.Stat(filepath.Join("/usr/local/lib", entry.Name())); serr == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func isSystemMountedPythonDir(dir string) bool {
	clean := filepath.Clean(dir)
	if runtime.GOOS == "darwin" {
		if pathHasPrefixOS(clean, "/usr/bin") || pathHasPrefixOS(clean, "/bin") {
			return true
		}
		if pathHasPrefixOS(clean, "/usr/local/bin") && hasDarwinUsrLocalPython3() {
			return true
		}
		return false
	}
	return clean == "/usr" || strings.HasPrefix(clean, "/usr/") || clean == "/bin" || strings.HasPrefix(clean, "/bin/")
}

func isSystemMountedPython(realPy string) bool {
	return isSystemMountedPythonDir(filepath.Dir(realPy))
}

func splitRawPathComponents(p string) []string {
	var parts []string
	for _, seg := range strings.Split(p, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	return parts
}

// insideAnyRoot reports whether existing path candidate equals or lies inside
// any controlled root (by lexical path, canonical path, or inode identity).
// Resolution errors fail closed (return true). Unlike overlapsAnyRoot, an
// ancestor directory above a controlled root (such as /var or /tmp) is NOT
// considered inside the root.
func insideAnyRoot(candidate string, roots []string) bool {
	if len(roots) == 0 {
		return false
	}
	cleanCand := filepath.Clean(candidate)
	candInfo, candErr := os.Lstat(cleanCand)
	if candErr != nil {
		return true
	}
	var canonCand string
	if candInfo.Mode()&os.ModeSymlink == 0 {
		if got, cerr := canonicalPath(cleanCand); cerr == nil {
			canonCand = got
		} else if !errors.Is(cerr, os.ErrPermission) {
			// On Darwin, traversal-only (0111 / Seatbelt-restricted) ancestors
			// allow lstat/stat/SameFile but deny open/ReadDir inside canonicalPath;
			// fall back to case-aware pathHasPrefixOS + SameFile ancestor identity
			// below while still failing closed on any non-permission resolution error.
			return true
		}
	}
	for _, root := range roots {
		cleanRoot := filepath.Clean(root)
		if pathHasPrefixOS(cleanCand, cleanRoot) {
			return true
		}
		rb, eb, errB := resolveOverlapTarget(cleanRoot)
		if errB != nil {
			return true
		}
		if pathHasPrefixOS(cleanCand, rb) {
			return true
		}
		if rootLstat, rerr := os.Lstat(cleanRoot); rerr == nil && os.SameFile(candInfo, rootLstat) {
			return true
		}
		if candInfo.Mode()&os.ModeSymlink == 0 {
			checkPath := cleanCand
			if canonCand != "" {
				checkPath = canonCand
				if pathHasPrefixOS(canonCand, rb) {
					return true
				}
			}
			if eb == rb {
				same, serr := sameOrAncestorIdentity(checkPath, eb)
				if serr != nil || same {
					return true
				}
			}
		}
	}
	return false
}

// resolveTrustedPathComponentByComponent resolves an absolute path using true
// POSIX component-by-component traversal (os.Lstat at every component and
// symlink hop, splicing symlink targets before remaining components including
// ".."), enforcing owner/permission trust, sensitive-credential exclusions, and
// controlled-root isolation at every hop, then cross-checking the final object
// against canonicalPath (F_GETPATH on Darwin) and os.SameFile.
func resolveTrustedPathComponentByComponent(startPath string, roots []string) (string, error) {
	if startPath == "" || !filepath.IsAbs(startPath) || strings.ContainsAny(startPath, "\x00\r\n") || startPath == "/" {
		return "", errors.New("invalid path")
	}
	const maxSymlinkHops = 40
	euid := uint32(os.Geteuid())
	resolved := "/"
	pending := splitRawPathComponents(startPath)
	hops := 0

	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			resolved = filepath.Dir(resolved)
			if resolved != "/" {
				if isSensitiveCredentialPath(resolved) || insideAnyRoot(resolved, roots) {
					return "", errors.New("traverses sensitive or controlled path")
				}
			}
			continue
		}
		next := filepath.Join(resolved, comp)
		if isSensitiveCredentialPath(next) {
			return "", errors.New("traverses sensitive path")
		}
		info, err := os.Lstat(next)
		if err != nil {
			return "", errors.New("missing or unreadable path component")
		}
		if insideAnyRoot(next, roots) {
			return "", errors.New("traverses controlled workspace")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (stat.Uid != 0 && stat.Uid != euid) {
			return "", errors.New("untrusted path owner")
		}

		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", errors.New("symlink chain too deep or cyclic")
			}
			if resolved != "/" && !trustedToolDir(resolved) {
				return "", errors.New("symlink inside untrusted directory")
			}
			target, rerr := os.Readlink(next)
			if rerr != nil || target == "" || strings.ContainsAny(target, "\x00\r\n") {
				return "", errors.New("unreadable symlink")
			}
			targetComps := splitRawPathComponents(target)
			if filepath.IsAbs(target) {
				resolved = "/"
			}
			// Splice target components BEFORE remaining pending components so
			// "symlink/.." follows true POSIX semantics instead of lexical clean.
			combined := make([]string, 0, len(targetComps)+len(pending))
			combined = append(combined, targetComps...)
			combined = append(combined, pending...)
			pending = combined
			continue
		}

		if info.IsDir() {
			if len(pending) > 0 {
				if info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 && !isTrustedDarwinPackageDir(next, info) {
					return "", errors.New("traverses group- or world-writable directory")
				}
			} else {
				if !trustedOwner(info) && !isTrustedDarwinPackageDir(next, info) {
					return "", errors.New("untrusted target directory permissions")
				}
			}
			resolved = next
			continue
		}

		if len(pending) > 0 {
			return "", errors.New("non-directory intermediate component")
		}
		resolved = next
	}

	if resolved == "/" || isSensitiveHostPath(resolved) || insideAnyRoot(resolved, roots) {
		return "", errors.New("resolved target is sensitive or controlled")
	}
	canon, err := canonicalPath(resolved)
	if err != nil || canon == "/" || isSensitiveHostPath(canon) || insideAnyRoot(canon, roots) {
		return "", errors.New("cannot establish canonical path identity")
	}
	resolvedInfo, err1 := os.Lstat(resolved)
	canonInfo, err2 := os.Lstat(canon)
	if err1 != nil || err2 != nil || !os.SameFile(resolvedInfo, canonInfo) {
		return "", errors.New("canonical path identity mismatch")
	}
	if resolvedInfo.IsDir() {
		if !trustedOwner(resolvedInfo) && !isTrustedDarwinPackageDir(canon, resolvedInfo) {
			return "", errors.New("untrusted target directory permissions")
		}
	}
	return canon, nil
}

// hasPythonStdlibLayout reports whether dir exhibits a standard Python 3
// interpreter installation prefix (lib/python3*, lib64/python3*, or a macOS
// framework Versions/3.* prefix with lib/).
func hasPythonStdlibLayout(dir string) bool {
	for _, libName := range []string{"lib", "lib64"} {
		entries, err := os.ReadDir(filepath.Join(dir, libName))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), "python3") {
				continue
			}
			if info, serr := os.Stat(filepath.Join(dir, libName, entry.Name())); serr == nil && info.IsDir() {
				return true
			}
		}
	}
	if filepath.Base(filepath.Dir(dir)) == "Versions" && isPython3VersionSegment(filepath.Base(dir)) {
		if info, err := os.Stat(filepath.Join(dir, "lib")); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func isPython3VersionSegment(ver string) bool {
	if !strings.HasPrefix(ver, "3.") || len(ver) <= 2 {
		return false
	}
	return ver[2] >= '0' && ver[2] <= '9'
}

// isPythonFrameworkAppBundleBinDir reports whether binDir is the MacOS binary
// directory inside a macOS Python.framework (or Python3.framework) Versions/3.*
// Resources/Python.app/Contents/MacOS bundle (4 hops below Versions/3.*).
func isPythonFrameworkAppBundleBinDir(binDir string) bool {
	clean := filepath.ToSlash(filepath.Clean(binDir))
	match := clean
	if runtime.GOOS == "darwin" {
		match = strings.ToLower(clean)
	}
	const suffix = "/resources/python.app/contents/macos"
	if runtime.GOOS == "darwin" {
		if !strings.HasSuffix(match, suffix) {
			return false
		}
		prefix := strings.TrimSuffix(match, suffix)
		ver := path.Base(prefix)
		parent := path.Dir(prefix)
		if path.Base(parent) != "versions" || !isPython3VersionSegment(ver) {
			return false
		}
		fw := path.Base(path.Dir(parent))
		return fw == "python.framework" || fw == "python3.framework"
	}
	const exactSuffix = "/Resources/Python.app/Contents/MacOS"
	if !strings.HasSuffix(clean, exactSuffix) {
		return false
	}
	prefix := strings.TrimSuffix(clean, exactSuffix)
	ver := path.Base(prefix)
	parent := path.Dir(prefix)
	if path.Base(parent) != "Versions" || !isPython3VersionSegment(ver) {
		return false
	}
	fw := path.Base(path.Dir(parent))
	return fw == "Python.framework" || fw == "Python3.framework"
}

// pythonBasePrefix finds a narrowly scoped trusted read-only prefix directory
// for a resolved Python interpreter outside system mounts and venvDir (such as
// /opt/python/3.12 or a macOS framework Versions/3.x directory). It checks at
// most 2 parent hops above binDir (or 4 hops strictly inside a macOS
// Python.framework/Versions/3.*/Resources/Python.app/Contents/MacOS bundle)
// and requires a recognized Python 3 stdlib layout; it never climbs into broad
// host roots and fails explicitly if venvDir overlaps the base interpreter prefix.
func pythonBasePrefix(realPy, venvDir string, roots []string) (string, error) {
	return pythonBasePrefixFromBinDir(filepath.Dir(realPy), venvDir, roots)
}

func pythonBasePrefixFromBinDir(binDir, venvDir string, roots []string) (string, error) {
	denied := errors.New("gates.python_venv: cannot establish trusted base interpreter prefix")
	maxHops := 2
	if isPythonFrameworkAppBundleBinDir(binDir) {
		maxHops = 4
	}
	cur := binDir
	for hop := 1; hop <= maxHops; hop++ {
		parent := filepath.Dir(cur)
		if parent == cur || parent == "/" {
			break
		}
		cur = parent
		if isBroadRuntimeRoot(cur) {
			break
		}
		if !hasPythonStdlibLayout(cur) {
			continue
		}
		if overlap, err := pathsOverlapCheck(venvDir, cur); err != nil || overlap {
			return "", errors.New("gates.python_venv: virtualenv must stay outside base interpreter prefix")
		}
		if isSensitiveHostPath(cur) || overlapsAnyRoot(cur, roots) {
			return "", denied
		}
		resolved, err := resolveTrustedPathComponentByComponent(cur, roots)
		if err != nil {
			return "", denied
		}
		real, err := TrustedRuntimeDir(resolved, roots)
		if err != nil || real != resolved || isBroadRuntimeRoot(real) || isSensitiveHostPath(real) || overlapsAnyRoot(real, roots) {
			return "", denied
		}
		if overlap, err := pathsOverlapCheck(venvDir, real); err != nil || overlap {
			return "", errors.New("gates.python_venv: virtualenv must stay outside base interpreter prefix")
		}
		return real, nil
	}
	return "", denied
}

func pathEqualOS(a, b string) bool {
	if runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func pathHasPrefixOS(p, prefix string) bool {
	if pathEqualOS(p, prefix) {
		return true
	}
	if runtime.GOOS == "darwin" {
		return strings.HasPrefix(strings.ToLower(p), strings.ToLower(prefix)+"/")
	}
	return strings.HasPrefix(p, prefix+"/")
}

func hostHomeRoots() []string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return nil
	}
	cleanHome := filepath.Clean(home)
	out := []string{cleanHome}
	if realHome, cerr := canonicalPath(cleanHome); cerr == nil && realHome != "" && !pathEqualOS(realHome, cleanHome) {
		out = append(out, realHome)
	}
	return out
}

// isBroadRuntimeRoot rejects overly wide host roots (/, $HOME, ~/.config,
// ~/.local, ~/.cache, /tmp, /opt, /opt/homebrew, /usr, /usr/local, etc.) that
// must never be mounted whole as a virtualenv or base interpreter prefix.
func isBroadRuntimeRoot(p string) bool {
	clean := filepath.Clean(p)
	for _, broad := range []string{
		"/", "/bin", "/sbin", "/etc", "/private", "/private/etc",
		"/tmp", "/private/tmp", "/var", "/private/var",
		"/dev", "/proc", "/sys", "/run", "/lib", "/lib64", "/srv",
		"/Volumes", "/Applications",
		"/usr", "/usr/local",
		"/usr/local/Cellar", "/usr/local/opt", "/usr/local/Frameworks", "/usr/local/Caskroom",
		"/opt", "/opt/homebrew",
		"/opt/homebrew/Cellar", "/opt/homebrew/opt", "/opt/homebrew/Frameworks", "/opt/homebrew/Caskroom",
		"/home", "/Users", "/Library", "/Library/Frameworks",
		"/Library/Frameworks/Python.framework", "/Library/Frameworks/Python.framework/Versions",
		"/System",
	} {
		if pathEqualOS(clean, broad) {
			return true
		}
	}
	homeSubRoots := []string{
		"",
		".config",
		".local",
		".local/share",
		".local/state",
		".cache",
		"Library",
		"Library/Application Support",
		"Library/Caches",
	}
	pi, perr := os.Stat(clean)
	for _, h := range hostHomeRoots() {
		for _, sub := range homeSubRoots {
			target := h
			if sub != "" {
				target = filepath.Join(h, filepath.FromSlash(sub))
			}
			if pathEqualOS(clean, target) {
				return true
			}
			if perr == nil {
				if ti, terr := os.Stat(target); terr == nil && os.SameFile(pi, ti) {
					return true
				}
			}
		}
	}
	return false
}

// isSensitiveCredentialPath blocks sensitive credential, secret, and pip
// config/cache locations even as intermediate traversal segments. It derives
// directly from sensitiveHomeSubpaths so config and Darwin Seatbelt share a
// single source of truth.
func isSensitiveCredentialPath(p string) bool {
	clean := filepath.Clean(p)
	slash := filepath.ToSlash(clean)
	if runtime.GOOS == "darwin" {
		slash = strings.ToLower(slash)
	}
	pathSegs := strings.Split(strings.TrimPrefix(slash, "/"), "/")
	for _, entry := range sensitiveHomeSubpaths {
		needle := filepath.ToSlash(entry)
		if runtime.GOOS == "darwin" {
			needle = strings.ToLower(needle)
		}
		subSegs := strings.Split(needle, "/")
		if len(subSegs) == 1 {
			if slices.Contains(pathSegs, subSegs[0]) {
				return true
			}
			continue
		}
		if len(pathSegs) >= len(subSegs) {
			for i := 0; i <= len(pathSegs)-len(subSegs); i++ {
				if slices.Equal(pathSegs[i:i+len(subSegs)], subSegs) {
					return true
				}
			}
		}
	}
	for _, blocked := range []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers",
		"/private/etc/shadow", "/private/etc/gshadow", "/private/etc/sudoers",
		"/root",
	} {
		if pathHasPrefixOS(clean, blocked) {
			return true
		}
	}
	return false
}

// isSensitiveHostPath blocks mounting sensitive user/system credential
// locations as well as "/" or host "$HOME" itself.
func isSensitiveHostPath(p string) bool {
	clean := filepath.Clean(p)
	if clean == "/" {
		return true
	}
	pi, perr := os.Stat(clean)
	for _, h := range hostHomeRoots() {
		if pathEqualOS(clean, h) {
			return true
		}
		if perr == nil {
			if hi, herr := os.Stat(h); herr == nil && os.SameFile(pi, hi) {
				return true
			}
		}
	}
	return isSensitiveCredentialPath(clean)
}

// TrustedBrowserBinary verifies a configured host headless browser executable
// (e.g. Playwright/Chromium headless shell) so only its own runtime directory
// can be mounted read-only at /browser without exposing host home or workspaces.
func TrustedBrowserBinary(binPath string, roots []string) (string, error) {
	denied := errors.New("gates.browser_binary: invalid or untrusted browser executable")
	if !toolPath.MatchString(binPath) || filepath.Clean(binPath) != binPath || !filepath.IsAbs(binPath) || isSensitiveHostPath(binPath) {
		return "", denied
	}
	real, err := canonicalPath(binPath)
	if err != nil || isSensitiveHostPath(real) {
		return "", denied
	}
	info, err := os.Lstat(real)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || !trustedOwner(info) {
		return "", denied
	}
	if _, err := TrustedRuntimeDir(filepath.Dir(real), roots); err != nil {
		return "", denied
	}
	return real, nil
}

// TrustedExtraROMount validates an operator-configured read-only sandbox mount.
func TrustedExtraROMount(src, target string, roots []string) (string, error) {
	denied := errors.New("gates.extra_ro_mounts: invalid or untrusted mount")
	if !toolPath.MatchString(src) || filepath.Clean(src) != src || !filepath.IsAbs(src) || isSensitiveHostPath(src) {
		return "", denied
	}
	if !toolPath.MatchString(target) || filepath.Clean(target) != target || !filepath.IsAbs(target) {
		return "", denied
	}
	allowedTarget := false
	for _, prefix := range []string{"/opt/", "/browser/", "/etc/fonts", "/usr/local/", "/runtime/"} {
		if target == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(target, prefix) {
			allowedTarget = true
			break
		}
	}
	if !allowedTarget {
		return "", denied
	}
	real, err := canonicalPath(src)
	if err != nil || isSensitiveHostPath(real) {
		return "", denied
	}
	info, err := os.Lstat(real)
	if err != nil || !trustedOwner(info) {
		return "", denied
	}
	if info.IsDir() {
		if _, err := TrustedRuntimeDir(real, roots); err != nil {
			return "", denied
		}
		return real, nil
	}
	if !info.Mode().IsRegular() {
		return "", denied
	}
	if _, err := TrustedRuntimeDir(filepath.Dir(real), roots); err != nil {
		return "", denied
	}
	return real, nil
}

var (
	goMinor  = regexp.MustCompile(`^1\.[1-9][0-9]{0,2}$`)
	toolPath = regexp.MustCompile(`^(/\.?[A-Za-z0-9_@][A-Za-z0-9_.@+-]*)+$`)
)
