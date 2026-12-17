package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadOnlyRepoIdentityAndOverlap(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	roDir := filepath.Join(realBase, "ReadOnlyRepo")
	roNested := filepath.Join(roDir, "sub")
	distinctDir := filepath.Join(realBase, "DistinctWritable")
	for _, d := range []string{roNested, distinctDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	symToRO := filepath.Join(realBase, "sym_ro")
	if err := os.Symlink(roDir, symToRO); err != nil {
		t.Fatal(err)
	}
	symToNested := filepath.Join(realBase, "sym_ro_sub")
	if err := os.Symlink(roNested, symToNested); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(realBase, "dangling_link")
	if err := os.Symlink(filepath.Join(realBase, "does-not-exist"), dangling); err != nil {
		t.Fatal(err)
	}

	makeDomains := func(writablePath string) DomainsConfig {
		return DomainsConfig{
			ControlledPaths: []string{realBase},
			RepoRefs: map[string]string{
				"ro":       roDir,
				"writable": writablePath,
			},
			ReadOnlyRefs: []string{"ro"},
		}
	}

	// Distinct worktree MUST remain writable.
	dDistinct := makeDomains(distinctDir)
	if err := dDistinct.validateRefs(); err != nil {
		t.Fatalf("distinct worktree rejected: %v", err)
	}
	if !dDistinct.Writable("writable") || dDistinct.IsReadOnlyTarget("writable", distinctDir) {
		t.Fatal("distinct worktree treated as read-only")
	}

	// Equal, nested, symlink-equal, symlink-nested, and dangling-symlink paths MUST be rejected.
	for name, bad := range map[string]string{
		"equal":          roDir,
		"nested_child":   roNested,
		"future_child":   filepath.Join(roDir, "future", "pkg"),
		"symlink_equal":  symToRO,
		"symlink_nested": symToNested,
		"dangling_link":  dangling,
	} {
		d := makeDomains(bad)
		if err := d.validateRefs(); err == nil {
			t.Fatalf("%s: validateRefs accepted overlapping/unsafe writable path %q", name, bad)
		}
		if !d.IsReadOnlyTarget("writable", bad) {
			t.Fatalf("%s: IsReadOnlyTarget failed to catch %q", name, bad)
		}
	}

	// Case-variant behavior depends strictly on filesystem identity:
	//  - On case-insensitive volumes (default APFS), lowerRO aliases roDir and MUST be rejected.
	//  - On case-sensitive volumes (Linux ext4, case-sensitive APFS), lowerRO can be a distinct
	//    directory and MUST remain writable when distinct.
	lowerRO := filepath.Join(realBase, strings.ToLower(filepath.Base(roDir)))
	if _, statErr := os.Stat(lowerRO); statErr == nil {
		// Case-insensitive filesystem: mixed-case equal and nested aliases MUST overlap.
		for name, alias := range map[string]string{
			"mixed_case_equal":        lowerRO,
			"mixed_case_nested":       filepath.Join(lowerRO, "SUB"),
			"mixed_case_future_child": filepath.Join(lowerRO, "newpkg"),
		} {
			d := makeDomains(alias)
			if err := d.validateRefs(); err == nil {
				t.Fatalf("%s: case-insensitive alias %q bypassed read-only check", name, alias)
			}
			if !d.IsReadOnlyTarget("writable", alias) {
				t.Fatalf("%s: IsReadOnlyTarget missed case-insensitive alias %q", name, alias)
			}
		}
	} else {
		// Case-sensitive filesystem: distinct lowercase directory is a separate worktree.
		if err := os.MkdirAll(lowerRO, 0o700); err != nil {
			t.Fatal(err)
		}
		d := makeDomains(lowerRO)
		if err := d.validateRefs(); err != nil {
			t.Fatalf("case-sensitive distinct lowercase worktree rejected: %v", err)
		}
		if d.IsReadOnlyTarget("writable", lowerRO) {
			t.Fatal("case-sensitive distinct lowercase worktree falsely flagged read-only")
		}
	}
}

func TestL2TempRootIsolationValidation(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := filepath.Join(realBase, "controlled")
	if err := os.MkdirAll(ctrl, 0o700); err != nil {
		t.Fatal(err)
	}

	// Valid dedicated temp root gets created with mode 0700.
	tempRoot := filepath.Join(realBase, "private-l2-tmp")
	got, err := EnsureL2TempRoot(tempRoot, []string{ctrl})
	if err != nil {
		t.Fatalf("EnsureL2TempRoot valid failed: %v", err)
	}
	info, err := os.Lstat(got)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 temp root dir, got info=%v err=%v", info, err)
	}
	sub, err := MkdirTempL2(tempRoot, []string{ctrl}, "work-")
	if err != nil || !strings.HasPrefix(sub, got+string(filepath.Separator)) {
		t.Fatalf("MkdirTempL2 created outside root: sub=%q root=%q err=%v", sub, got, err)
	}

	// Reject temp root inside controlled_paths.
	if _, err := EnsureL2TempRoot(filepath.Join(ctrl, "tmp"), []string{ctrl}); err == nil {
		t.Fatal("accepted temp root inside controlled_paths")
	}

	// Reject symlink temp root WITHOUT modifying the symlink target's mode.
	symTargetDir := filepath.Join(realBase, "sym-target-wide")
	if err := os.MkdirAll(symTargetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(symTargetDir, 0o755)
	symTmp := filepath.Join(realBase, "sym-tmp")
	if err := os.Symlink(symTargetDir, symTmp); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureL2TempRoot(symTmp, []string{ctrl}); err == nil {
		t.Fatal("accepted symlink temp root")
	}
	if st, err := os.Stat(symTargetDir); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("symlink target permissions mutated before verification: st=%v err=%v", st, err)
	}

	// Reject overly permissive pre-existing directory (mode 0755) without chmodding it.
	wideTmp := filepath.Join(realBase, "wide-tmp")
	if err := os.MkdirAll(wideTmp, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(wideTmp, 0o755)
	if _, err := EnsureL2TempRoot(wideTmp, []string{ctrl}); err == nil {
		t.Fatal("accepted non-0700 temp root")
	}
	if st, err := os.Stat(wideTmp); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("wide temp root permissions mutated before verification: st=%v err=%v", st, err)
	}

	// Reject restrictive pre-existing directory (mode 0500) without chmodding it
	// (enforcing exact mode 0700 contract so MkdirTemp cannot fail later).
	roTmp := filepath.Join(realBase, "restrictive-0500-tmp")
	if err := os.MkdirAll(roTmp, 0o500); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(roTmp, 0o500)
	t.Cleanup(func() { _ = os.Chmod(roTmp, 0o700) })
	if _, err := EnsureL2TempRoot(roTmp, []string{ctrl}); err == nil {
		t.Fatal("accepted 0500 temp root")
	}
	if st, err := os.Stat(roTmp); err != nil || st.Mode().Perm() != 0o500 {
		t.Fatalf("0500 temp root permissions mutated before verification: st=%v err=%v", st, err)
	}

	// Long primary temp root (>80 bytes) MUST fall back to ShortL2TempRoot on
	// both Linux (108-byte sun_path cap) and Darwin (104-byte sun_path cap) so
	// inner agent Unix sockets can bind cleanly.
	longRoot := filepath.Join(realBase, strings.Repeat("a", 30), strings.Repeat("b", 30), "l2-tmp")
	sockRel := filepath.Join("run", "llm.sock")
	scratch, err := MkdirTempL2ForUnixSocket(longRoot, []string{ctrl}, "ak-agent-", sockRel)
	if err != nil {
		t.Fatalf("MkdirTempL2ForUnixSocket long root fallback failed: %v", err)
	}
	defer os.RemoveAll(scratch)
	sockPath := filepath.Join(scratch, sockRel)
	if len(sockPath) >= unixSocketPathLimit() {
		t.Fatalf("fallback socket path %q (%d bytes) exceeds limit %d", sockPath, len(sockPath), unixSocketPathLimit())
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen(%q) failed: %v", sockPath, err)
	}
	_ = ln.Close()
}
