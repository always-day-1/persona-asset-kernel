package repokernel

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var elfBytes = "\x7fELF\x02\x01\x01\x00compiled"

func TestAgentSandboxMountsRustToolchainReadOnly(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	base := t.TempDir()
	toolchain := filepath.Join(base, "toolchain")
	if err := os.MkdirAll(filepath.Join(toolchain, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"cargo", "rustc"} {
		if err := os.WriteFile(filepath.Join(toolchain, "bin", tool), []byte("#!/bin/sh\necho "+tool+"-ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cargoHome := filepath.Join(base, "cargo")
	if err := os.MkdirAll(filepath.Join(cargoHome, "registry", "src", "crate-1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cargoHome, "registry", "src", "crate-1.0.0", "lib.rs"), []byte("// crate\n"), 0o644)
	_ = os.WriteFile(filepath.Join(cargoHome, "credentials.toml"), []byte("[registry]\ntoken = \"host-secret\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cargoHome, "config.toml"), []byte("[net]\noffline = false\n"), 0o644)

	cfg := repoTestConfig(dir)
	cfg.Gates.RustToolchain = toolchain
	cfg.Gates.CargoHome = cargoHome
	k := New(cfg, nil)
	if _, err := k.executable("bwrap"); err != nil {
		t.Skip(err)
	}
	if !k.HasRustConfigured() {
		t.Fatal("expected HasRustConfigured()=true")
	}
	script := `set -e
test "$(cargo)" = "cargo-ok"
test "$(command -v rustc)" = "/rust/toolchain/bin/rustc"
test "$CARGO_HOME" = "/tmp/cargo-home" && test "$CARGO_TARGET_DIR" = "/tmp/cargo-target" && test -z "${CARGO_NET_OFFLINE-}"
test "$RUSTC" = "/rust/toolchain/bin/rustc"
test -r /tmp/cargo-home/registry/src/crate-1.0.0/lib.rs
test ! -e /tmp/cargo-home/credentials.toml && test ! -e /tmp/cargo-home/config.toml
(echo x > /rust/toolchain/bin/tamper) 2>/dev/null && echo toolchain-writable && exit 1 || true
(echo x > /tmp/cargo-home/registry/tamper) 2>/dev/null && echo registry-writable && exit 1 || true
echo lock > /tmp/cargo-home/.package-cache
mkdir -p /tmp/cargo-target/debug
`
	cmd, err := k.AgentLauncher(t.TempDir(), "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rust sandbox check failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(cargoHome, ".package-cache")); !os.IsNotExist(err) {
		t.Fatal("sandbox cargo lock reached the host cargo home")
	}

	// Read-only research sandboxes get the same read-only toolchain, so they
	// can run cargo checks against a target they cannot write.
	ro, err := k.ReadOnlyAgentLauncher(t.TempDir(), "")(context.Background(), nil, []string{"/bin/bash", "-c", script}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ro.Args, "/rust/toolchain") || !slices.Contains(ro.Env, "CARGO_HOME=/tmp/cargo-home") {
		t.Fatalf("read-only sandbox lacks the Rust toolchain: %v", ro.Args)
	}
	if out, err := ro.CombinedOutput(); err != nil {
		t.Fatalf("read-only rust sandbox check failed: %v\n%s", err, out)
	}
}

func TestAgentHarvestStripsNewBinariesAndScratchProbes(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bin", "tool"), []byte(elfBytes), 0o755); err != nil {
		t.Fatal(err)
	}
	k := New(repoTestConfig(dir), nil)
	base, err := k.takeSnapshot(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	if err := base.materialize(work); err != nil {
		t.Fatal(err)
	}
	write := func(rel, data string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, rel), []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("calc/calc.go", "package calc\n\n// Add sums.\nfunc Add(a, b int) int { return a + b }\n")
	write("calc/calc_test.go", "package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {}\n")
	write("calc/ut_lint", elfBytes)
	write("zz_scratch_probe_test.go", "package calc\n")
	write("calc/.tmp_check.txt", "probe\n")
	write("bin/tool", elfBytes+"-rebuilt")

	plan, err := k.PlanCopyHarvest(context.Background(), base, work, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := plan.Result()
	if !slices.Equal(res.ModifiedFiles, []string{"bin/tool", "calc/calc.go", "calc/calc_test.go"}) {
		t.Fatalf("unexpected delta %v", res.ModifiedFiles)
	}
	if !slices.Equal(res.StrippedArtifacts, []string{"calc/.tmp_check.txt", "calc/ut_lint", "zz_scratch_probe_test.go"}) || res.StrippedCount < 3 {
		t.Fatalf("unexpected stripped artifacts %v (%d)", res.StrippedArtifacts, res.StrippedCount)
	}
	stat := res.DiffStat
	if stat == nil || stat.FilesChanged != 3 || stat.Insertions != 7 || stat.Deletions != 1 {
		t.Fatalf("unexpected diff_stat %+v", stat)
	}
	want := []FileDiffStat{
		{Path: "bin/tool", Status: "modified", Binary: true},
		{Path: "calc/calc.go", Status: "modified", Added: 2, Deleted: 1},
		{Path: "calc/calc_test.go", Status: "added", Added: 5},
	}
	if !slices.Equal(stat.Files, want) {
		t.Fatalf("diff_stat files %+v, want %+v", stat.Files, want)
	}
}

func TestHarvestWorktreeInPlaceStripsBinariesAndScratchProbes(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	for rel, data := range map[string]string{
		"calc/calc.go":            "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
		"calc/ut_lint":            elfBytes,
		"calc/zz_scratch_main.go": "package main\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res, err := k.HarvestWorktreeInPlace(context.Background(), dir, "", []string{"calc"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.ModifiedFiles, []string{"calc/calc.go"}) || !slices.Equal(res.StrippedArtifacts, []string{"calc/ut_lint", "calc/zz_scratch_main.go"}) {
		t.Fatalf("unexpected in-place harvest %+v", res)
	}
	for _, rel := range []string{"calc/ut_lint", "calc/zz_scratch_main.go"} {
		if _, err := os.Stat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Fatalf("%s was not removed", rel)
		}
	}
	status, _ := exec.Command("git", "-C", dir, "status", "--porcelain").Output()
	if strings.TrimSpace(string(status)) != "M calc/calc.go" {
		t.Fatalf("unexpected worktree status %q", status)
	}
}

func TestLineDiffCounts(t *testing.T) {
	lines := func(s string) []string { return splitLines(s) }
	for _, tc := range []struct {
		before, after     string
		added, deleted    int
		approximateResult bool
	}{
		{"a\nb\nc\n", "a\nb\nc\n", 0, 0, false},
		{"a\nb\nc\n", "a\nB\nc\n", 1, 1, false},
		{"a\nc\n", "a\nb\nc\nd\n", 2, 0, false},
		{"a\nb\nc\n", "", 0, 3, false},
		{"a\nb\nc\nd\n", "c\nd\na\nb\n", 2, 2, false},
		{"x\ny", "x\ny\n", 1, 1, false},
	} {
		added, deleted, approx := lineDiffCounts(lines(tc.before), lines(tc.after))
		if added != tc.added || deleted != tc.deleted || approx != tc.approximateResult {
			t.Errorf("%q -> %q: got +%d -%d approx=%v, want +%d -%d", tc.before, tc.after, added, deleted, approx, tc.added, tc.deleted)
		}
	}
	var before, after strings.Builder
	for i := 0; i < 2100; i++ {
		before.WriteString("old " + strings.Repeat("x", i%7) + "\n")
		after.WriteString("new " + strings.Repeat("y", i%5) + "\n")
	}
	if added, deleted, approx := lineDiffCounts(lines(before.String()), lines(after.String())); !approx || added != 2100 || deleted != 2100 {
		t.Fatalf("large region: +%d -%d approx=%v", added, deleted, approx)
	}
}
