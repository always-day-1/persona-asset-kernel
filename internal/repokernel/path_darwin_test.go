//go:build darwin

package repokernel

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// TestCanonicalPathPreservesRequestedHardLinkName verifies that XNU's shared
// vnode name cache for hard-linked inodes (such as macOS's /usr/bin/* Xcode
// shims where git, clang, and resolveLinks share one inode) never causes
// canonicalPath to return a sibling hard-link path.
func TestCanonicalPathPreservesRequestedHardLinkName(t *testing.T) {
	dir, err := canonicalPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	alpha := filepath.Join(dir, "AlphaTool")
	beta := filepath.Join(dir, "BetaTool")
	if err := os.WriteFile(alpha, []byte("tool\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(alpha, beta); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if fd, err := syscall.Open(beta, darwinOEvtOnly|syscall.O_CLOEXEC, 0); err == nil {
				_ = syscall.Close(fd)
			}
		}
	}()
	defer func() {
		stop.Store(true)
		wg.Wait()
	}()

	query := filepath.Join(dir, strings.ToLower("AlphaTool"))
	for i := 0; i < 400; i++ {
		got, err := canonicalPath(alpha)
		if err != nil {
			t.Fatalf("canonicalPath(alpha) failed on iter %d: %v", i, err)
		}
		if got != alpha {
			t.Fatalf("canonicalPath(alpha) drifted to %q (want %q)", got, alpha)
		}
		// On case-insensitive APFS, querying with mismatched case must still
		// recover AlphaTool's exact catalog casing and never BetaTool.
		if _, err := os.Lstat(query); err == nil {
			gotLower, err := canonicalPath(query)
			if err != nil {
				t.Fatalf("canonicalPath(query) failed on iter %d: %v", i, err)
			}
			if gotLower != alpha {
				t.Fatalf("canonicalPath(query) drifted to %q (want %q)", gotLower, alpha)
			}
		}
	}
}

// TestCanonicalPathPreservesFirmlinksAndUnicodeCatalog verifies that the
// hard-link guard in canonicalPath preserves APFS firmlink canonicalization
// (/System/Volumes/Data/private/tmp -> /private/tmp) and Unicode NFC/NFD
// catalog lookups on macOS.
func TestCanonicalPathPreservesFirmlinksAndUnicodeCatalog(t *testing.T) {
	dir, err := os.MkdirTemp("/private/tmp", "ak-firmlink-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	realDir, err := canonicalPath(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Single-link and hard-linked files accessed through the APFS Data volume
	// firmlink prefix must both canonicalize to /private/tmp/...
	single := filepath.Join(realDir, "Single.txt")
	if err := os.WriteFile(single, []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alpha := filepath.Join(realDir, "HardA.txt")
	beta := filepath.Join(realDir, "HardB.txt")
	if err := os.WriteFile(alpha, []byte("hl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(alpha, beta); err != nil {
		t.Fatal(err)
	}
	dataVol := "/System/Volumes/Data" + realDir
	if _, err := os.Lstat(dataVol); err == nil {
		if got, err := canonicalPath(filepath.Join(dataVol, "Single.txt")); err != nil || got != single {
			t.Fatalf("firmlink single file: got=(%q, %v) want %q", got, err, single)
		}
		if got, err := canonicalPath(filepath.Join(dataVol, "HardA.txt")); err != nil || got != alpha {
			t.Fatalf("firmlink hard-linked file: got=(%q, %v) want %q", got, err, alpha)
		}
	}

	// Unicode NFC on disk queried with NFD (normalization-insensitive APFS/HFS+).
	nfc := filepath.Join(realDir, "caf\u00e9.txt")
	nfd := filepath.Join(realDir, "cafe\u0301.txt")
	if err := os.WriteFile(nfc, []byte("u\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(nfd); err == nil {
		got, err := canonicalPath(nfd)
		if err != nil {
			t.Fatalf("canonicalPath(NFD) failed: %v", err)
		}
		want, err := canonicalPath(nfc)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("canonicalPath(NFD)=%q want %q", got, want)
		}
	}
}
