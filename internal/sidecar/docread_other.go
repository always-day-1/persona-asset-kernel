//go:build !linux && !darwin

package sidecar

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func openPinnedDocDir(secDir string) (*os.File, error) {
	return os.OpenFile(secDir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
}

func openSectionFileInDir(_ *os.File, secDir string, name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(secDir, name), os.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func verifySectionEntryIdentity(_ *os.File, secDir string, name string, openedInfo os.FileInfo) error {
	linfo, err := os.Lstat(filepath.Join(secDir, name))
	if err != nil || !linfo.Mode().IsRegular() || !os.SameFile(openedInfo, linfo) {
		return fmt.Errorf("DOC_SECTION_IDENTITY_ERROR: %s entry replaced before commit", name)
	}
	return nil
}
