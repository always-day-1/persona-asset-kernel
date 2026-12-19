package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWP6ValidateRepoRefGitRootsJoinsAll pins F4: every invalid handle is
// reported in one joined error and via RepoRefGitRootIssues, with only logical
// handles and stable codes (no absolute paths).
func TestWP6ValidateRepoRefGitRootsJoinsAll(t *testing.T) {
	parent := t.TempDir()
	wp04GitInit(t, parent)
	// Two distinct container directories below the parent git toplevel.
	ca := filepath.Join(parent, "worktrees", "cart_qa_kb_wt")
	cb := filepath.Join(parent, "worktrees", "oc_wt")
	for _, d := range []string{ca, cb} {
		if err := os.MkdirAll(filepath.Join(d, "task-a"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A third handle that does not exist.
	missing := filepath.Join(parent, "nope_wt")

	d := DomainsConfig{RepoRefs: map[string]string{
		"cart_qa_kb_wt": ca,
		"oc_wt":         cb,
		"gone_wt":       missing,
	}}

	issues := d.RepoRefGitRootIssues()
	if len(issues) != 3 {
		t.Fatalf("issues=%d want 3: %+v", len(issues), issues)
	}
	// Sorted by handle.
	wantHandles := []string{"cart_qa_kb_wt", "gone_wt", "oc_wt"}
	for i, h := range wantHandles {
		if issues[i].Handle != h {
			t.Fatalf("issue[%d]=%s want %s (order)", i, issues[i].Handle, h)
		}
	}
	codes := map[string]string{}
	for _, is := range issues {
		codes[is.Handle] = is.Code
	}
	if codes["cart_qa_kb_wt"] != RepoRefContainerDir || codes["oc_wt"] != RepoRefContainerDir {
		t.Fatalf("container codes wrong: %+v", codes)
	}
	if codes["gone_wt"] != RepoRefNotDirectory {
		t.Fatalf("missing code=%s want %s", codes["gone_wt"], RepoRefNotDirectory)
	}

	err := d.ValidateRepoRefGitRoots()
	if err == nil {
		t.Fatal("joined validation must fail")
	}
	msg := err.Error()
	for _, h := range wantHandles {
		if !strings.Contains(msg, h) {
			t.Fatalf("joined error missing handle %s: %s", h, msg)
		}
	}
	for _, code := range []string{RepoRefContainerDir, RepoRefNotDirectory} {
		if !strings.Contains(msg, code) {
			t.Fatalf("joined error missing code %s: %s", code, msg)
		}
	}
	if strings.Contains(msg, parent) || strings.Contains(msg, "/tmp/") {
		t.Fatalf("joined error leaked absolute path: %s", msg)
	}
	// errors.Join preserves the typed issues for errors.As callers.
	var gitErr *RepoRefGitRootError
	if !errors.As(err, &gitErr) {
		t.Fatal("expected a RepoRefGitRootError in the joined chain")
	}
	if gitErr.Issue.Handle == "" || gitErr.Issue.Code == "" {
		t.Fatalf("typed issue empty: %+v", gitErr)
	}
}
