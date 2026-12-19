package llm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func newCommandTestRouter(t *testing.T, timeoutSeconds int, script string) *Router {
	t.Helper()
	cfg := config.InnerLLMConfig{
		DefaultPool: "cmd",
		Pools: map[string]config.LLMPoolConfig{
			"cmd": {
				Kind:           "command",
				Command:        "/bin/sh",
				Args:           []string{"-c", script},
				Model:          "cmd-test",
				TimeoutSeconds: timeoutSeconds,
				MaxTokens:      128,
			},
		},
	}
	return NewRouter(cfg)
}

func waitCommandReady(t *testing.T, ready string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(ready); err == nil {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("command did not become ready: %s", ready)
}

type commandResult struct {
	resp CompletionResponse
	err  error
}

func runCommandAsync(r *Router, ctx context.Context) <-chan commandResult {
	ch := make(chan commandResult, 1)
	go func() {
		resp, err := r.Complete(ctx, CompletionRequest{Pool: "cmd", UserPrompt: "ping"})
		ch <- commandResult{resp: resp, err: err}
	}()
	return ch
}

func TestCommandCancelPreservesContextCauseAndSingleAttempt(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	script := fmt.Sprintf("printf x > '%s'; exec sleep 30", ready)
	r := newCommandTestRouter(t, 60, script)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := runCommandAsync(r, ctx)
	waitCommandReady(t, ready)
	cancel()

	select {
	case got := <-done:
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("command cancellation must preserve context.Canceled, got %v", got.err)
		}
		if got.resp.Attempts != 1 {
			t.Fatalf("attempts=%d want 1 (no retry after cancellation)", got.resp.Attempts)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("command did not terminate after cancellation")
	}
}

func TestCommandDeadlinePreservesContextCause(t *testing.T) {
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	script := fmt.Sprintf("printf x > '%s'; exec sleep 30", ready)
	r := newCommandTestRouter(t, 1, script)
	done := runCommandAsync(r, context.Background())
	waitCommandReady(t, ready)

	select {
	case got := <-done:
		if !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("command deadline must preserve context.DeadlineExceeded, got %v", got.err)
		}
		if got.resp.Attempts != 1 {
			t.Fatalf("attempts=%d want 1 (no retry after deadline)", got.resp.Attempts)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("command did not terminate at its deadline")
	}
}

func TestCommandOrdinaryExitRemainsPlainFailure(t *testing.T) {
	r := newCommandTestRouter(t, 60, "exit 7")
	resp, err := r.Complete(context.Background(), CompletionRequest{Pool: "cmd", UserPrompt: "ping"})
	if err == nil {
		t.Fatal("exit 7 must fail")
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ordinary exit must not be classified as a context stop: %v", err)
	}
	if !strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("ordinary exit diagnostic lost exit status: %v", err)
	}
	if resp.Attempts != 1 {
		t.Fatalf("attempts=%d want 1", resp.Attempts)
	}
}
