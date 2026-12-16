//go:build darwin

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type fakeBrewInfo struct {
	mode os.FileMode
	stat *syscall.Stat_t
}

func (f fakeBrewInfo) Name() string       { return "dir" }
func (f fakeBrewInfo) Size() int64        { return 0 }
func (f fakeBrewInfo) Mode() os.FileMode  { return os.ModeDir | f.mode }
func (f fakeBrewInfo) ModTime() time.Time { return time.Time{} }
func (f fakeBrewInfo) IsDir() bool        { return true }
func (f fakeBrewInfo) Sys() any           { return f.stat }

func TestDarwinGatesHomebrewTrustExcludesEtcAndVar(t *testing.T) {
	info := fakeBrewInfo{mode: 0o775, stat: &syscall.Stat_t{Uid: uint32(os.Geteuid()), Gid: 80}}
	for _, dir := range []string{
		"/opt/homebrew",
		"/opt/homebrew/bin",
		"/opt/homebrew/Cellar/node/20/bin",
		"/opt/homebrew/opt/go/libexec/bin",
		"/usr/local",
		"/usr/local/bin",
	} {
		if !isTrustedDarwinPackageDir(dir, info) {
			t.Fatalf("expected %q to be trusted", dir)
		}
	}
	for _, dir := range []string{
		"/opt/homebrew/etc",
		"/opt/homebrew/etc/foo",
		"/opt/homebrew/var",
		"/opt/homebrew/var/log",
		"/opt/homebrew/VAR/evil",
		"/opt/homebrew/tmp",
		"/usr/local/etc",
		"/usr/local/var",
	} {
		if isTrustedDarwinPackageDir(dir, info) {
			t.Fatalf("mutable/non-package dir %q must be denied", dir)
		}
	}
}

func TestDarwinGatesConfiguredToolRejectsCaseMismatchedControlledRoot(t *testing.T) {
	base, err := os.MkdirTemp("/private/tmp", "ak-gates-apfs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	ctrlDir := filepath.Join(realBase, "ControlledRoot")
	if err := os.MkdirAll(ctrlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lowerCtrl := filepath.Join(realBase, "controlledroot")
	if _, err := os.Stat(lowerCtrl); err != nil {
		t.Skip("filesystem is case-sensitive")
	}
	tool := filepath.Join(ctrlDir, "fake-node")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	gates := GatesConfig{ToolPaths: map[string]string{"node": tool}}
	if _, err := gates.ConfiguredTool("node", []string{lowerCtrl}); err == nil {
		t.Fatal("ConfiguredTool accepted executable inside case-mismatched controlled root")
	}
}
