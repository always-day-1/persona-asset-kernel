package doctor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWP6DoctorListsEveryGitRootIssueAndCountsDeprecationWarnings pins F4:
// every invalid handle gets its own repo_ref_git_root:<handle> FAIL, failures
// counts them all, and WarningsN includes load-time deprecation warnings.
func TestWP6DoctorListsEveryGitRootIssueAndCountsDeprecationWarnings(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := opusGitInit(t)
	subA := filepath.Join(root, "worktrees", "cart_wt")
	subB := filepath.Join(root, "worktrees", "oc_wt")
	for _, d := range []string{subA, subB} {
		if err := os.MkdirAll(filepath.Join(d, "task"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := writeConfig(t, `
version: 1
inner_llm:
  reasoning_pool: legacy-pool
domains:
  controlled_paths: ["`+root+`"]
  repo_refs:
    cart_wt: "`+subA+`"
    oc_wt: "`+subB+`"
`)
	rep, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Check{}
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	for _, handle := range []string{"cart_wt", "oc_wt"} {
		c, ok := byName["repo_ref_git_root:"+handle]
		if !ok {
			t.Fatalf("missing per-handle FAIL for %s: %+v", handle, rep.Checks)
		}
		if c.Status != StatusFail || c.Code != "REPO_REF_CONTAINER_DIR" {
			t.Fatalf("bad check for %s: %+v", handle, c)
		}
	}
	if _, bare := byName["repo_ref_git_root"]; bare {
		t.Fatal("a failed run must not also emit the bare aggregate repo_ref_git_root check")
	}
	if rep.Failures < 2 {
		t.Fatalf("Failures=%d want >=2", rep.Failures)
	}
	if rep.OK {
		t.Fatal("report must be unhealthy")
	}
	if len(rep.Warnings) == 0 || !strings.Contains(strings.Join(rep.Warnings, "\n"), "reasoning_pool") {
		t.Fatalf("expected deprecation warning for reasoning_pool, got %+v", rep.Warnings)
	}
	checkWarns := 0
	for _, c := range rep.Checks {
		if c.Status == StatusWarn {
			checkWarns++
		}
	}
	if rep.WarningsN != len(rep.Warnings)+checkWarns {
		t.Fatalf("WarningsN=%d want deprecations %d + check warns %d", rep.WarningsN, len(rep.Warnings), checkWarns)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	if strings.Contains(string(b), root) {
		t.Fatalf("doctor JSON leaked host root: %s", b)
	}
}

// TestWP6DoctorHealthyAndWarnOnlyExitSemantics confirms an all-pass report has
// no failures even when advisory WARN checks exist.
func TestWP6DoctorHealthyWithWarnings(t *testing.T) {
	t.Setenv("ASSET_KERNEL_SECURITY_LOG", "")
	root := opusGitInit(t)
	cfg := writeConfig(t, `
version: 1
domains:
  controlled_paths: ["`+root+`"]
  repo_refs:
    main: "`+root+`"
`)
	rep, err := Run(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Failures != 0 {
		t.Fatalf("valid root must be healthy: ok=%v failures=%d", rep.OK, rep.Failures)
	}
	if rep.WarningsN < 0 {
		t.Fatal("warnings count negative")
	}
}
