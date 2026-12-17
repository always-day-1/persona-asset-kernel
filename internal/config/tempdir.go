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

// ShortL2TempRoot returns a short dedicated per-UID private root used when a
// non-loopback Unix socket path inside the primary L2 temp root would exceed
// the platform's sockaddr_un.sun_path limit (104 bytes on Darwin, 108 on Linux).
// BotMux excludes this same path before launching L1 sessions on both platforms.
func ShortL2TempRoot() string {
	base := "/tmp"
	if runtime.GOOS == "darwin" {
		base = "/private/tmp"
	}
	return filepath.Join(base, "ak-l2-"+strconv.Itoa(os.Getuid()))
}

// DarwinShortL2TempRoot returns the Darwin short L2 temp root path.
func DarwinShortL2TempRoot() string {
	return filepath.Join("/private/tmp", "ak-l2-"+strconv.Itoa(os.Getuid()))
}

func unixSocketPathLimit() int {
	if runtime.GOOS == "darwin" {
		return 104
	}
	return 108
}

// openVerifiedPrivateDir opens dirPath with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,
// verifies ownership (current euid) and mode 0700 via Fstat, and when created
// is true tightens permissions via Fchmod on the verified descriptor rather
// than by path (preventing symlink/EEXIST chmod retargeting).
func openVerifiedPrivateDir(dirPath string, created bool) (os.FileInfo, error) {
	fd, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, errors.New("L2_TEMP_ROOT_INVALID: temp root must be a real directory, not a symlink")
		}
		return nil, fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: open temp root: %w", err)
	}
	f := os.NewFile(uintptr(fd), dirPath)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return nil, fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: fstat temp root: %w", err)
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFDIR {
		return nil, errors.New("L2_TEMP_ROOT_INVALID: temp root must be a real directory, not a symlink")
	}
	if st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("L2_TEMP_ROOT_INVALID: temp root must be owned by the current user")
	}
	if created && (st.Mode&0o777) != 0o700 {
		if err := syscall.Fchmod(int(f.Fd()), 0o700); err != nil {
			return nil, fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: fchmod temp root: %w", err)
		}
		if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
			return nil, fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: verify fstat temp root: %w", err)
		}
	}
	if st.Mode&0o777 != 0o700 {
		return nil, errors.New("L2_TEMP_ROOT_INVALID: temp root must have mode 0700")
	}
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: stat temp root: %w", err)
	}
	return info, nil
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
	created := false
	if mkErr := os.Mkdir(candidate, 0o700); mkErr == nil {
		created = true
	} else if !os.IsExist(mkErr) {
		return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: create temp root: %w", mkErr)
	}
	pinnedInfo, err := openVerifiedPrivateDir(candidate, created)
	if err != nil {
		return "", err
	}
	real, err := canonicalPath(candidate)
	if err != nil {
		return "", fmt.Errorf("L2_TEMP_ROOT_UNAVAILABLE: canonicalize temp root: %w", err)
	}
	realInfo, err := os.Lstat(real)
	if err != nil || !os.SameFile(pinnedInfo, realInfo) {
		return "", errors.New("L2_TEMP_ROOT_INVALID: temp root identity changed during verification")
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
	if _, err := openVerifiedPrivateDir(dir, true); err != nil {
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
// private L2 temp root, falling back to ShortL2TempRoot when the resulting Unix
// socket path would exceed the OS sockaddr_un.sun_path cap (104 bytes on
// Darwin, 108 bytes on Linux).
func MkdirTempL2ForUnixSocket(override string, controlledPaths []string, prefix, socketRelPath string) (string, error) {
	root, err := EnsureL2TempRoot(override, controlledPaths)
	if err != nil {
		return "", err
	}
	if socketRelPath != "" {
		limit := unixSocketPathLimit()
		// Worst-case MkdirTemp suffix length is ~16 bytes.
		if len(filepath.Join(root, prefix+"0000000000000000", socketRelPath)) >= limit {
			root, err = EnsureL2TempRoot(ShortL2TempRoot(), controlledPaths)
			if err != nil {
				return "", err
			}
			if len(filepath.Join(root, prefix+"0000000000000000", socketRelPath)) >= limit {
				return "", fmt.Errorf("L2_TEMP_ROOT_INVALID: unix socket path under %q exceeds sockaddr_un limit (%d)", root, limit)
			}
		}
	}
	dir, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", err
	}
	if _, err := openVerifiedPrivateDir(dir, true); err != nil {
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
