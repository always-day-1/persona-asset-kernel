package doctor

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDoctorValidConfigWithExistingRoot(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := opusGitInit(t)
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, `
version: 1
domains:
  controlled_paths: ["`+root+`"]
  repo_refs:
    main: "`+root+`"
providers:
  doc:
    command: "`+trueBin+`"
`)
	rep, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK {
		b, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("expected healthy report, got %s", b)
	}
	var sawRootPass, sawDocPass bool
	for _, c := range rep.Checks {
		if c.Name == "repo_root:main" && c.Status == StatusPass {
			sawRootPass = true
		}
		if c.Name == "provider:doc" && c.Status == StatusPass {
			sawDocPass = true
		}
	}
	if !sawRootPass || !sawDocPass {
		t.Fatalf("missing pass checks: %+v", rep.Checks)
	}
}

func TestDoctorMissingRepoRootFails(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := filepath.Join(t.TempDir(), "gone")
	cfg := writeConfig(t, `
version: 1
domains:
  controlled_paths: ["`+filepath.Dir(root)+`"]
  repo_refs:
    gone: "`+root+`"
`)
	rep, _ := Run(cfg)
	if rep.OK {
		t.Fatal("missing root must make doctor unhealthy")
	}
	var found bool
	for _, c := range rep.Checks {
		if c.Name == "repo_root:gone" && c.Status == StatusFail && strings.Contains(c.Detail, "does not exist") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing-root check absent: %+v", rep.Checks)
	}
}

func TestDoctorOverlapPrintsMaskedDualPathsAndFix(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	base := t.TempDir()
	// Deep path with an early sensitive segment that masking must hide.
	mainRoot := filepath.Join(base, "secretprefix", "canaryuser", "work", "repos", "main")
	roRoot := filepath.Join(mainRoot, "sub")
	if err := os.MkdirAll(roRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, `
version: 1
domains:
  controlled_paths: ["`+filepath.Join(base, "secretprefix")+`"]
  repo_refs:
    main: "`+mainRoot+`"
    ro: "`+roRoot+`"
  read_only_refs: ["ro"]
`)
	rep, _ := Run(cfg)
	if rep.OK {
		t.Fatal("overlap must fail doctor")
	}
	var overlap *Check
	for i := range rep.Checks {
		if strings.HasPrefix(rep.Checks[i].Name, "ref_path_overlap:") {
			overlap = &rep.Checks[i]
		}
	}
	if overlap == nil || overlap.Status != StatusFail {
		t.Fatalf("expected fail overlap check: %+v", rep.Checks)
	}
	if !strings.Contains(overlap.Detail, `"main"`) || !strings.Contains(overlap.Detail, `"ro"`) {
		t.Fatalf("overlap detail must name both handles: %s", overlap.Detail)
	}
	if overlap.Hint == "" || !strings.Contains(overlap.Hint, "separate repo_ref") {
		t.Fatalf("overlap must give actionable fix: %s", overlap.Hint)
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	jsonText := string(raw)
	if strings.Contains(jsonText, mainRoot) || strings.Contains(jsonText, roRoot) {
		t.Fatalf("raw absolute overlap paths leaked into JSON report:\n%s", jsonText)
	}
	if strings.Contains(jsonText, "canaryuser") {
		t.Fatalf("sensitive path segment leaked:\n%s", jsonText)
	}
	if !strings.Contains(jsonText, "…") {
		t.Fatalf("expected masked path marker, got %s", overlap.Detail)
	}
	// Structured JSON must itself round-trip.
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorUnreadableProviderCommandFails(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	bin := filepath.Join(t.TempDir(), "doc-provider")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, `
version: 1
providers:
  doc:
    command: "`+bin+`"
`)
	rep, _ := Run(cfg)
	var fail bool
	for _, c := range rep.Checks {
		if c.Name == "provider:doc" && c.Status == StatusFail {
			fail = true
		}
	}
	if !fail {
		t.Fatalf("non-executable provider must fail: %+v", rep.Checks)
	}
}

func TestMaskPathHomeAndDeep(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got := MaskPath(filepath.Join(home, "dev", "repo")); !strings.HasPrefix(got, "~") || strings.Contains(got, home) {
		t.Fatalf("home path not masked: %q", got)
	}
	deep := "/data00/home/canaryuser/dev/workspace/repos/foo"
	got := MaskPath(deep)
	if strings.Contains(got, "canaryuser") || strings.Contains(got, "/data00") {
		t.Fatalf("deep path not masked enough: %q", got)
	}
}

func opusGitInit(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	return root
}

// TestDoctorFlagsContainerRepoRef wires the validate-config git-root precheck
// into doctor: a handle pointing below the git top level fails, and the
// report never prints the host path.
func TestDoctorFlagsContainerRepoRef(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := opusGitInit(t)
	sub := filepath.Join(root, "tasks")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, `
version: 1
domains:
  controlled_paths: ["`+root+`"]
  repo_refs:
    box_wt: "`+sub+`"
`)
	rep, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	var failed bool
	for _, c := range rep.Checks {
		if c.Name == "repo_ref_git_root:box_wt" && c.Status == StatusFail &&
			c.Code == "REPO_REF_CONTAINER_DIR" && strings.Contains(c.Detail, "REPO_REF_CONTAINER_DIR") {
			failed = true
		}
	}
	if !failed || rep.OK {
		t.Fatalf("container handle must fail doctor: %s", b)
	}
	if strings.Contains(string(b), root) {
		t.Fatalf("doctor output leaked the host path: %s", b)
	}
}
