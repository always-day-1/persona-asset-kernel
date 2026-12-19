//go:build darwin

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
		"/Applications",
		"/Applications/Xcode.app",
		"/Applications/Xcode.app/Contents/Developer",
		"/Applications/Xcode.app/Contents/Developer/usr/bin",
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

func TestDarwinPythonVenvRejectsXcodeAppLayoutUnderGroupWritableApplications(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realBase, "workspace")}

	// Simulate macOS /Applications (0775 root:admin, group-writable, non-sticky)
	// containing Xcode.app's bundled Python3.framework. Directory trust rules
	// intentionally exclude /Applications so Xcode-backed venvs must fail closed.
	appsDir := filepath.Join(realBase, "Applications")
	xcodeRoot := filepath.Join(appsDir, "Xcode.app", "Contents", "Developer")
	xcodeUsrBin := filepath.Join(xcodeRoot, "usr", "bin")
	xcodeFwVer := filepath.Join(xcodeRoot, "Library", "Frameworks", "Python3.framework", "Versions", "3.9")
	xcodeFwBin := filepath.Join(xcodeFwVer, "bin")
	for _, d := range []string{
		xcodeUsrBin,
		xcodeFwBin,
		filepath.Join(xcodeFwVer, "lib", "python3.9"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	xcodePy := filepath.Join(xcodeFwBin, "python3.9")
	if err := os.WriteFile(xcodePy, []byte("#!/bin/sh\necho xcode-py\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9", filepath.Join(xcodeUsrBin, "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(appsDir, 0o775); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(appsDir, 0o755) })

	xcodeVenv := filepath.Join(realBase, "xcode-venv")
	makeFakePythonVenv(t, xcodeVenv, filepath.Join(xcodeUsrBin, "python3"))
	cfgText := "home = " + xcodeUsrBin + "\ninclude-system-site-packages = false\nversion = 3.9.6\n"
	if err := os.WriteFile(filepath.Join(xcodeVenv, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := (GatesConfig{PythonVenv: xcodeVenv}).PythonRuntime(roots); err == nil {
		t.Fatalf("Xcode-style layout under 0775 Applications unexpectedly accepted: %+v", got)
	} else if !strings.Contains(err.Error(), "traverses group- or world-writable directory") {
		t.Fatalf("unexpected Xcode layout error: %v", err)
	}

	// If real Xcode.app is installed on this Darwin host and /Applications is
	// group-writable (standard macOS 0775), also verify a genuine Xcode-created
	// venv fails closed with the same directory-trust error.
	const realXcodePy = "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"
	if appsInfo, aerr := os.Lstat("/Applications"); aerr == nil && appsInfo.Mode().Perm()&0o022 != 0 {
		if _, xerr := os.Stat(realXcodePy); xerr == nil {
			t.Run("real_xcode_app_venv_rejected", func(t *testing.T) {
				realXcodeVenv := filepath.Join(realBase, "real-xcode-venv")
				cmd := exec.Command(realXcodePy, "-m", "venv", "--without-pip", realXcodeVenv)
				if out, cerr := cmd.CombinedOutput(); cerr != nil {
					t.Skipf("real Xcode python3 could not create venv: %v\n%s", cerr, out)
				}
				if got, rerr := (GatesConfig{PythonVenv: realXcodeVenv}).PythonRuntime(roots); rerr == nil {
					t.Fatalf("real Xcode.app venv unexpectedly accepted: %+v", got)
				} else if !strings.Contains(rerr.Error(), "traverses group- or world-writable directory") {
					t.Fatalf("unexpected real Xcode.app venv error: %v", rerr)
				}
			})
		}
	}
}
