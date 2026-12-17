//go:build darwin

package sidecar

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	darwinSysOpenat         = 463
	darwinSysFstatat64      = 470
	darwinAtSymlinkNoFollow = 0x0020
)

func openPinnedDocDir(secDir string) (*os.File, error) {
	return os.OpenFile(secDir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

func openSectionFileInDir(dir *os.File, _ string, name string) (*os.File, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	r1, _, errno := syscall.Syscall6(
		darwinSysOpenat,
		uintptr(dir.Fd()),
		uintptr(unsafe.Pointer(p)),
		uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK),
		0, 0, 0,
	)
	runtime.KeepAlive(dir)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(r1, name), nil
}

func verifySectionEntryIdentity(dir *os.File, _ string, name string, openedInfo os.FileInfo) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	var st syscall.Stat_t
	_, _, errno := syscall.Syscall6(
		darwinSysFstatat64,
		uintptr(dir.Fd()),
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&st)),
		uintptr(darwinAtSymlinkNoFollow),
		0, 0,
	)
	runtime.KeepAlive(dir)
	if errno != 0 {
		return fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: fstatat %s: %w", name, errno)
	}
	openedStat, ok := openedInfo.Sys().(*syscall.Stat_t)
	if !ok || (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || st.Nlink != 1 ||
		st.Dev != openedStat.Dev || st.Ino != openedStat.Ino {
		return fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s entry replaced before commit", name)
	}
	return nil
}
