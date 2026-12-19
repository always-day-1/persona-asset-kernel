package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func wp04WriteConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func wp04InitGit(t *testing.T, dir string) {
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

func TestWP04ValidateConfigRejectsContainerRepoRef(t *testing.T) {
	parent := t.TempDir()
	wp04InitGit(t, parent)
	container := filepath.Join(parent, "worktrees", "cart_mono")
	if err := os.MkdirAll(container, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := wp04WriteConfig(t, "version: 1\ndomains:\n  controlled_paths:\n    - "+parent+"\n  repo_refs:\n    cart_wt: "+container+"\n")

	err := runValidateConfig([]string{"--config", cfgPath})
	if err == nil {
		t.Fatal("validate-config must reject container-dir repo_ref")
	}
	msg := err.Error()
	if !strings.Contains(msg, "REPO_REF_CONTAINER_DIR") || !strings.Contains(msg, "cart_wt") {
		t.Fatalf("unexpected sanitized error: %v", err)
	}
	if strings.Contains(msg, parent) || strings.Contains(msg, "/tmp/") {
		t.Fatalf("validate-config error leaked host absolute path: %v", err)
	}
}

func TestWP04ValidateConfigAcceptsGitRootRepoRef(t *testing.T) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	wp04InitGit(t, repo)
	cfgPath := wp04WriteConfig(t, "version: 1\ndomains:\n  controlled_paths:\n    - "+parent+"\n  repo_refs:\n    repo_main: "+repo+"\n")

	if err := runValidateConfig([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("validate-config should accept git root ref: %v", err)
	}
}
