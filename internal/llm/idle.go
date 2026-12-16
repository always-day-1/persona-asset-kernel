package llm

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// Stop reasons of an agent session the kernel ended before it finished on
// its own. They are content-free and recorded in traces and receipts.
const (
	StopReasonIdle       = "idle_timeout"
	StopReasonSessionCap = "session_cap"
	StopReasonDeadline   = "deadline"
)

// agentIdleError ends a session that made no progress for the idle limit. It
// matches context.DeadlineExceeded so every caller keeps the existing timeout
// path: partial evidence is harvested and the trajectory may be synthesized.
type agentIdleError struct{}

func (agentIdleError) Error() string {
	return "AGENT_IDLE_TIMEOUT: worktree agent session made no progress within the idle limit"
}

func (agentIdleError) Is(target error) bool { return target == context.DeadlineExceeded }

// ErrAgentIdleTimeout is returned for a session the idle watchdog ended.
var ErrAgentIdleTimeout error = agentIdleError{}

// activityWatch tracks the last sign of progress of one agent session: a
// model request starting, response bytes arriving, a request ending, or the
// CLI writing a stream event. While a model request is in flight the limit
// widens to the single-request timeout, which already bounds that request.
type activityWatch struct {
	idle     time.Duration
	inflight time.Duration

	mu      sync.Mutex
	last    time.Time
	pending int
}

func newActivityWatch(idle, inflight time.Duration) *activityWatch {
	return &activityWatch{idle: idle, inflight: max(idle, inflight), last: time.Now()}
}

func (w *activityWatch) touch() {
	w.mu.Lock()
	w.last = time.Now()
	w.mu.Unlock()
}

func (w *activityWatch) begin() {
	w.mu.Lock()
	w.pending++
	w.last = time.Now()
	w.mu.Unlock()
}

func (w *activityWatch) end() {
	w.mu.Lock()
	w.pending--
	w.last = time.Now()
	w.mu.Unlock()
}

func (w *activityWatch) stalled(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	limit := w.idle
	if w.pending > 0 {
		limit = w.inflight
	}
	return now.Sub(w.last) >= limit
}

// run calls stop once the session stalls and returns when ctx ends.
func (w *activityWatch) run(ctx context.Context, stop func()) {
	tick := min(max(w.idle/20, 10*time.Millisecond), 5*time.Second)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if w.stalled(now) {
				stop()
				return
			}
		}
	}
}

// activityWriter marks progress whenever the CLI writes stream output.
type activityWriter struct {
	w     io.Writer
	watch *activityWatch
}

func (a activityWriter) Write(p []byte) (int, error) {
	a.watch.touch()
	return a.w.Write(p)
}

// IsAgentIdleTimeout reports whether err comes from the idle watchdog.
func IsAgentIdleTimeout(err error) bool {
	return errors.Is(err, ErrAgentIdleTimeout)
}
