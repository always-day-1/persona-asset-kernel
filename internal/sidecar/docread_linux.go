//go:build linux

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

func openPinnedDocDir(secDir string) (*os.File, error) {
	return os.OpenFile(secDir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

func openSectionFileInDir(dir *os.File, _ string, name string) (*os.File, error) {
	p := filepath.Join(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()), name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	runtime.KeepAlive(dir)
	return f, err
}

func verifySectionEntryIdentity(dir *os.File, _ string, name string, openedInfo os.FileInfo) error {
	p := filepath.Join(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()), name)
	linfo, err := os.Lstat(p)
	runtime.KeepAlive(dir)
	if err != nil || !linfo.Mode().IsRegular() || !os.SameFile(openedInfo, linfo) {
		return fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s entry replaced before commit", name)
	}
	return nil
}
