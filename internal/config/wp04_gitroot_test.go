package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wp04GitInit(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-q", "-m", "init")
}

func TestWP04ValidateRepoRefGitRootAcceptsRootAndLinkedWorktree(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	wp04GitInit(t, repo)

	d := DomainsConfig{RepoRefs: map[string]string{"ok_ref": repo}}
	if err := d.ValidateRepoRefGitRoots(); err != nil {
		t.Fatalf("repo root should pass: %v", err)
	}

	// Linked worktree root is itself a valid toplevel.
	wt := filepath.Join(parent, "wt")
	cmd := exec.Command("git", "-C", repo, "worktree", "add", "-q", wt, "HEAD")
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worktree add: %v (%s)", err, out)
	}
	d2 := DomainsConfig{RepoRefs: map[string]string{"wt_ref": wt}}
	if err := d2.ValidateRepoRefGitRoots(); err != nil {
		t.Fatalf("linked worktree root should pass: %v", err)
	}
}

func TestWP04ValidateRepoRefGitRootRejectsContainerDirWithoutPathLeak(t *testing.T) {
	parent := t.TempDir()
	// parent itself is a git repo; the configured handle is a container
	// subdirectory holding many task worktrees (the cart_mono shape).
	wp04GitInit(t, parent)
	container := filepath.Join(parent, "worktrees", "cart_mono")
	if err := os.MkdirAll(container, 0o755); err != nil {
		t.Fatal(err)
	}
	// A child task dir is not itself a git root in this fixture.
	if err := os.MkdirAll(filepath.Join(container, "task-a"), 0o755); err != nil {
		t.Fatal(err)
	}

	d := DomainsConfig{RepoRefs: map[string]string{"cart_wt": container}}
	err := d.ValidateRepoRefGitRoots()
	if err == nil {
		t.Fatal("container directory must be rejected")
	}
	if !strings.Contains(err.Error(), RepoRefContainerDir) {
		t.Fatalf("expected %s code, got %v", RepoRefContainerDir, err)
	}
	if strings.Contains(err.Error(), parent) || strings.Contains(err.Error(), "/tmp/") {
		t.Fatalf("error must not leak host absolute path, got %v", err)
	}
	if !strings.Contains(err.Error(), "cart_wt") {
		t.Fatalf("error may name the logical handle, got %v", err)
	}

	// An ancestor symlink (such as macOS /var -> /private/var) between the
	// configured container directory and git's canonical toplevel must still
	// classify as REPO_REF_CONTAINER_DIR without leaking host paths.
	aliasRoot := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(parent, aliasRoot); err != nil {
		t.Fatal(err)
	}
	aliasedContainer := filepath.Join(aliasRoot, "worktrees", "cart_mono")
	aliasErr := (DomainsConfig{RepoRefs: map[string]string{"cart_alias_wt": aliasedContainer}}).ValidateRepoRefGitRoots()
	if aliasErr == nil || !strings.Contains(aliasErr.Error(), RepoRefContainerDir) {
		t.Fatalf("expected %s for symlinked-ancestor container, got %v", RepoRefContainerDir, aliasErr)
	}
	if strings.Contains(aliasErr.Error(), parent) || strings.Contains(aliasErr.Error(), aliasRoot) {
		t.Fatalf("symlinked-ancestor container error leaked host path: %v", aliasErr)
	}
}

func TestWP04ValidateRepoRefGitRootRejectsNonGitAndMissing(t *testing.T) {
	parent := t.TempDir()
	plain := filepath.Join(parent, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	err := (DomainsConfig{RepoRefs: map[string]string{"plain": plain}}).ValidateRepoRefGitRoots()
	if err == nil || !strings.Contains(err.Error(), RepoRefNotGitRepo) {
		t.Fatalf("expected %s, got %v", RepoRefNotGitRepo, err)
	}
	if strings.Contains(err.Error(), parent) {
		t.Fatalf("non-git error leaked path: %v", err)
	}

	missing := filepath.Join(parent, "does-not-exist")
	err = (DomainsConfig{RepoRefs: map[string]string{"gone": missing}}).ValidateRepoRefGitRoots()
	if err == nil || !strings.Contains(err.Error(), RepoRefNotDirectory) {
		t.Fatalf("expected %s, got %v", RepoRefNotDirectory, err)
	}
	if strings.Contains(err.Error(), parent) {
		t.Fatalf("missing-dir error leaked path: %v", err)
	}
}
