package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
)

func trustedOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid())) && info.Mode().Perm()&0o022 == 0
}

// isTrustedDarwinPackageDir allows Homebrew's 0775 admin/wheel install
// subtrees under /opt/homebrew and /usr/local while explicitly excluding
// mutable runtime state/config directories such as etc, var, and tmp.
func isTrustedDarwinPackageDir(dir string, info os.FileInfo) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().Perm()&0o002 != 0 {
		return false
	}
	if stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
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

func TrustedRuntimeDir(dir string, roots []string) (string, error) {
	denied := errors.New("gates: invalid or untrusted runtime directory")
	if !toolPath.MatchString(dir) || filepath.Clean(dir) != dir || !trustedToolDir(dir) {
		return "", denied
	}
	real, err := canonicalPath(dir)
	if err != nil || real == "/" || !trustedToolDir(real) {
		return "", denied
	}
	for _, root := range roots {
		resolved, err := canonicalPath(root)
		if err != nil {
			resolved = root
		}
		for _, workspace := range []string{root, resolved} {
			for _, candidate := range []string{dir, real} {
				if strings.HasPrefix(candidate+"/", workspace+"/") || strings.HasPrefix(workspace+"/", candidate+"/") {
					return "", denied
				}
			}
		}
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

// isSensitiveHostPath blocks mounting sensitive user/system credential locations.
func isSensitiveHostPath(p string) bool {
	clean := filepath.Clean(p)
	if clean == "/" {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(home) == clean {
		return true
	}
	for _, seg := range strings.Split(filepath.ToSlash(clean), "/") {
		if runtime.GOOS == "darwin" {
			seg = strings.ToLower(seg)
		}
		switch seg {
		case ".ssh", ".aws", ".gnupg", ".kube", ".persona", ".docker", ".netrc":
			return true
		}
	}
	for _, blocked := range []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/root"} {
		if clean == blocked || strings.HasPrefix(clean, blocked+"/") {
			return true
		}
	}
	return false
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
