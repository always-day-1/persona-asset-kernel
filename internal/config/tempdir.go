package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	// EnvL2TempRoot optionally overrides the dedicated private root directory
	// where L2 stores isolated code copies, document workspaces, and agent
	// scratch directories. Both the kernel and BotMux L1 isolation share this
	// root so same-UID L1 sessions cannot read or modify temporary L2 data.
	EnvL2TempRoot = "ASSET_KERNEL_L2_TEMP_ROOT"
)

// DefaultL2TempRoot returns the shared default private root for L2 temporary
// data (~/.cache/persona-asset-kernel/l2-tmp, or $ASSET_KERNEL_L2_TEMP_ROOT
// when set). BotMux excludes this same path (plus realSocketDir and any
// configured l2_temp_root) before launching L1 sessions.
func DefaultL2TempRoot() (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvL2TempRoot)); env != "" {
		return filepath.Clean(expandHome(env)), nil
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(filepath.Clean(home), ".cache", "persona-asset-kernel", "l2-tmp"), nil
	}
	return filepath.Join(os.TempDir(), "persona-asset-kernel-l2-"+strconv.Itoa(os.Getuid())), nil
}

// DarwinShortL2TempRoot returns a short dedicated per-UID private root under
// /private/tmp used only on macOS when a non-loopback Unix socket path inside
// the primary L2 temp root would exceed macOS's 104-byte sockaddr_un limit.
// BotMux excludes this path before launching L1 sessions on macOS.
func DarwinShortL2TempRoot() string {
	return filepath.Join("/private/tmp", "ak-l2-"+strconv.Itoa(os.Getuid()))
}

// EnsureL2TempRoot creates (if needed) and verifies the dedicated private 0700
// L2 temp root directory: absolute, non-symlink, owned by the current effective
// user, non-group/world-accessible (mode 0700), and strictly outside all
// configured controlled_paths.
func EnsureL2TempRoot(override string, controlledPaths []string) (string, error) {
	candidate := strings.TrimSpace(override)
	if candidate != "" {
		candidate = filepath.Clean(expandHome(candidate))
	} else {
		var err error
		candidate, err = DefaultL2TempRoot()
		if err != nil {
			return "", err
		}
	}
	if !filepath.IsAbs(candidate) || candidate == string(filepath.Separator) || strings.ContainsAny(candidate, "\x00\r\n") {
		return "", fmt.Errorf("L2_TEMP_ROOT_INVALID: %q must be a non-root absolute path", candidate)
	}
	for _, ctrl := range controlledPaths {
		if overlap, err := pathsOverlapCheck(candidate, ctrl); err != nil || overlap {
			return "", errors.New("L2_TEMP_ROOT_INVALID: temp root must stay outside controlled_paths")
		}
	}
	parent := filepath.Dir(candidate)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: create parent: %w", err)
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: stat temp root: %w", err)
		}
		if mkErr := os.Mkdir(candidate, 0o700); mkErr != nil && !os.IsExist(mkErr) {
			return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: create temp root: %w", mkErr)
		}
		if chErr := os.Chmod(candidate, 0o700); chErr != nil {
			return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: chmod temp root: %w", chErr)
		}
		info, err = os.Lstat(candidate)
		if err != nil {
			return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: stat created temp root: %w", err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("L2_TEMP_ROOT_INVALID: temp root must be a real directory, not a symlink")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return "", errors.New("L2_TEMP_ROOT_INVALID: temp root must be owned by the current user")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("L2_TEMP_ROOT_INVALID: temp root must have mode 0700")
	}
	real, err := canonicalPath(candidate)
	if err != nil {
		return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: canonicalize temp root: %w", err)
	}
	for _, ctrl := range controlledPaths {
		if overlap, err := pathsOverlapCheck(real, ctrl); err != nil || overlap {
			return "", errors.New("L2_TEMP_ROOT_INVALID: temp root must stay outside controlled_paths")
		}
	}
	return real, nil
}

// MkdirTempL2 creates a mode-0700 subdirectory inside the verified private L2
// temp root and returns its canonical on-disk path.
func MkdirTempL2(override string, controlledPaths []string, prefix string) (string, error) {
	root, err := EnsureL2TempRoot(override, controlledPaths)
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	real, err := canonicalPath(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return real, nil
}

// MkdirTempL2ForUnixSocket creates a mode-0700 subdirectory inside the verified
// private L2 temp root, falling back on macOS to DarwinShortL2TempRoot when
// the resulting Unix socket path would exceed Darwin's 104-byte sockaddr_un cap.
func MkdirTempL2ForUnixSocket(override string, controlledPaths []string, prefix, socketRelPath string) (string, error) {
	root, err := EnsureL2TempRoot(override, controlledPaths)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "darwin" && socketRelPath != "" {
		// Worst-case MkdirTemp suffix length is ~16 bytes.
		if len(filepath.Join(root, prefix+"0000000000000000", socketRelPath)) >= 104 {
			root, err = EnsureL2TempRoot(DarwinShortL2TempRoot(), controlledPaths)
			if err != nil {
				return "", err
			}
		}
	}
	dir, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	real, err := canonicalPath(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return real, nil
}
