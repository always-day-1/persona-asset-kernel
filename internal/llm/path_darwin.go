//go:build darwin

package llm

import (
	"bytes"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	darwinOEvtOnly   = 0x8000 // <sys/fcntl.h> O_EVTONLY
	darwinMaxPathLen = 1024   // <sys/syslimits.h> PATH_MAX / MAXPATHLEN
)

// canonicalPath resolves symlinks and recovers exact APFS/HFS+ on-disk casing
// via Darwin F_GETPATH so WorkDir prefix stripping matches kernel-reported paths.
func canonicalPath(p string) (string, error) {
	eval, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	eval = filepath.Clean(eval)
	fd, err := syscall.Open(eval, darwinOEvtOnly|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = syscall.Open(eval, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return eval, nil
		}
	}
	defer syscall.Close(fd)
	var buf [darwinMaxPathLen]byte
	_, _, errno := syscall.Syscall(
		syscall.SYS_FCNTL,
		uintptr(fd),
		uintptr(syscall.F_GETPATH),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if errno != 0 {
		return eval, nil
	}
	if n := bytes.IndexByte(buf[:], 0); n >= 0 {
		return filepath.Clean(string(buf[:n])), nil
	}
	return filepath.Clean(string(buf[:])), nil
}
