package mcp

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// shortSocketDir returns a test temp directory short enough to stay under the
// macOS 104-byte Unix sockaddr_un.sun_path limit regardless of host TMPDIR.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "darwin" && len(os.TempDir()) > 40 {
		dir, err := os.MkdirTemp("/private/tmp", "ak-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	return t.TempDir()
}

func TestSocketRejectsActiveAndReclaimsStale(t *testing.T) {
	dir := shortSocketDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "l1.sock")
	legacy, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	legacy.SetUnlinkOnClose(false)
	defer legacy.Close()
	if _, err := ListenUnix(path, tier.L1); err == nil {
		t.Fatal("replaced a live uncoordinated server")
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	}
	listener, err := ListenUnix(path, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(path, tier.L2); err == nil {
		t.Fatal("lock released before close")
	}
	if err := os.WriteFile(path, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err == nil {
		t.Fatal("replaced socket identity should be reported")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "preserve" {
		t.Fatalf("replacement removed: %v", err)
	}
}

func TestSocketRejectsUnsafeDirectoryAndLinks(t *testing.T) {
	dir := shortSocketDir(t)
	path := filepath.Join(dir, "l2.sock")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(path, tier.L2); err == nil {
		t.Fatal("accepted non-private directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, path + ".lock"} {
		_ = os.Remove(name)
		if err := os.Symlink("target", name); err != nil {
			t.Fatal(err)
		}
		if _, err := ListenUnix(path, tier.L2); err == nil {
			t.Fatalf("accepted symlink %s", name)
		}
		if _, err := os.Readlink(name); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSocketShutdownDrainsIdleClientsBeforeRestart(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	listener, err := ListenUnix(path, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- new(Server).ServeListeners(ctx, listener) }()
	for index := 0; index < 32; index++ {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked on an idle client")
	}
	restarted, err := ListenUnix(path, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
}

func TestSocketRejectsPathExceedingSunPathLimit(t *testing.T) {
	longPath := filepath.Join(shortSocketDir(t), strings.Repeat("a", maxUnixSocketPathBytes()), "l1.sock")
	_, err := ListenUnix(longPath, tier.L1)
	if err == nil {
		t.Fatal("expected overlong unix socket path to be rejected")
	}
	if !strings.Contains(err.Error(), "exceeds") || !strings.Contains(err.Error(), "sockaddr_un") {
		t.Fatalf("expected clear sockaddr_un limit message, got: %v", err)
	}
	if runtime.GOOS == "darwin" {
		// 98-byte /tmp/... expands to 106-byte /private/tmp/... (>= 104 limit).
		aliasPath := "/tmp/" + strings.Repeat("b", 85) + "/l1.sock"
		if _, err := ListenUnix(aliasPath, tier.L1); err == nil || !strings.Contains(err.Error(), "sockaddr_un") {
			t.Fatalf("expected Darwin /tmp -> /private/tmp expansion to trigger limit error, got: %v", err)
		}
	}
}
