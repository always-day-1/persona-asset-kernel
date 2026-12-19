package procenv

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWP02ScrubbedCoversAccessKeyDSNRedisURLAndEmbeddedCreds(t *testing.T) {
	in := []string{
		"PATH=/usr/bin", "HOME=/home/u",
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLE",
		"ACCESS_KEY=ak",
		"ACCESS_SECRET_KEY=sk",
		"MYSQL_DSN=user:pass@tcp(h)/db",
		"REDIS_URL=redis://:secret@redis:6379/0",
		"DATABASE_URL=postgres://u:p@db:5432/app",
		"CUSTOM_CONNECTION=postgres://u:p@host/db",
		"PLAIN_URL=https://example.com/path",
		"HTTPS_PROXY=http://proxy:1",
	}
	got := Scrubbed(in)
	joined := strings.Join(got, "\n")
	for _, dropped := range []string{
		"AWS_ACCESS_KEY_ID", "ACCESS_KEY=", "ACCESS_SECRET_KEY",
		"MYSQL_DSN", "REDIS_URL", "DATABASE_URL", "CUSTOM_CONNECTION",
	} {
		if strings.Contains(joined, dropped) {
			t.Fatalf("expected %s to be scrubbed, got %v", dropped, got)
		}
	}
	for _, kept := range []string{"PATH=/usr/bin", "HOME=/home/u", "PLAIN_URL=https://example.com/path", "HTTPS_PROXY=http://proxy:1"} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("expected %q to be preserved, got %v", kept, got)
		}
	}
}

func TestWP02ConfigureProcessGroupKillsWholeGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process-group kill behaviour is linux-specific")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	// The shell spawns a long-lived sleep in the same process group and waits.
	cmd := exec.CommandContext(context.Background(), "sh", "-c",
		"sleep 30 & echo $! > "+pidFile+"; wait")
	ConfigureProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child pid file never appeared")
		}
		time.Sleep(5 * time.Millisecond)
	}
	pidBytes, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil {
		t.Fatal(err)
	}

	// Cancel the context the command is bound to by replacing with a cancellable
	// context below is not possible here; instead invoke the configured Cancel
	// directly to exercise the group-kill hook.
	if cmd.Cancel == nil {
		t.Fatal("Cancel hook not set")
	}
	if err := cmd.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	_ = cmd.Wait()
	KillProcessGroup(cmd)

	// The grandchild sleep must be gone (SIGKILL to the whole group).
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p, err := os.FindProcess(childPID)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Signal(syscall.Signal(0)); err != nil {
			return // ESRCH: reaped/dead
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("grandchild sleep pid %d survived process-group kill", childPID)
}
