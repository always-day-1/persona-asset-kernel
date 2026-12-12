package mcp

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestSocketRejectsActiveAndReclaimsStale(t *testing.T) {
	dir := t.TempDir()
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
	dir := t.TempDir()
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
	path := filepath.Join(t.TempDir(), "run", "l1.sock")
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
