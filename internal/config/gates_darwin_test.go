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
		"/Library/Frameworks/Python.framework",
		"/Library/Frameworks/Python.framework/Versions",
		"/Library/Frameworks/Python.framework/Versions/3.12",
		"/Library/Frameworks/Python.framework/Versions/3.12/bin",
		"/Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12",
		"/Library/Frameworks/Python.framework/Versions/3.12/include",
		"/Library/Frameworks/Python.framework/Versions/3.12/share",
		"/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS",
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
		"/Library/Frameworks/Python.framework/Versions/2.7/bin",
		"/Library/Frameworks/Python.framework/Versions/3.12/etc",
		"/Library/Frameworks/Python.framework/Versions/3.12/var",
		"/Library/Frameworks/Other.framework/Versions/3.12/bin",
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

func TestDarwinCanonicalPathFailsClosedOnUnreadableParentEnumeration(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0111 ReadDir restriction")
	}
	base, err := os.MkdirTemp("/private/tmp", "ak-cfg-enum-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(base, "NoListDir"), 0o700)
		_ = os.Chmod(filepath.Join(base, "NoListDir", "Zero.key"), 0o600)
		_ = os.RemoveAll(base)
	})
	noList := filepath.Join(base, "NoListDir")
	if err := os.MkdirAll(noList, 0o700); err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(noList, "Zero.key")
	if err := os.WriteFile(zero, []byte("secret"), 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(noList, 0o111); err != nil {
		t.Fatal(err)
	}
	// Mode 0000 leaf cannot be opened for F_GETPATH, and mode 0111 parent cannot
	// be enumerated via ReadDir: canonicalPath MUST return an error (fail closed).
	if got, err := canonicalPath(zero); err == nil {
		t.Fatalf("expected error when parent enumeration fails on mode-0000 entry, got %q", got)
	}
}

func TestDarwinConfigCanonicalPathFirmlinkAndHardLink(t *testing.T) {
	base, err := os.MkdirTemp("/private/tmp", "ak-cfg-hl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	alpha := filepath.Join(realBase, "AlphaTool")
	beta := filepath.Join(realBase, "BetaTool")
	if err := os.WriteFile(alpha, []byte("x\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(alpha, beta); err != nil {
		t.Fatal(err)
	}
	// Open beta concurrently to populate XNU's vnode name cache, then verify
	// canonicalPath(alpha) still resolves to alpha (including via Data firmlink).
	if fd, err := syscall.Open(beta, darwinOEvtOnly|syscall.O_CLOEXEC, 0); err == nil {
		defer syscall.Close(fd)
	}
	if got, err := canonicalPath(alpha); err != nil || got != alpha {
		t.Fatalf("canonicalPath(alpha)=(%q, %v) want %q", got, err, alpha)
	}
	dataVol := "/System/Volumes/Data" + realBase
	if _, err := os.Lstat(dataVol); err == nil {
		if got, err := canonicalPath(filepath.Join(dataVol, "AlphaTool")); err != nil || got != alpha {
			t.Fatalf("firmlink canonicalPath(AlphaTool)=(%q, %v) want %q", got, err, alpha)
		}
	}
}
