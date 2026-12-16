package mcp

import (
	"sync"
	"time"
)

// CodeRedactionCircuitOpen is returned by l2_worker_run while the outbound
// redaction breaker is open.
const CodeRedactionCircuitOpen = "REDACTION_CIRCUIT_OPEN"

// redactionBreaker fails l2_worker_run closed after a run of consecutive
// OUTBOUND_REDACTION_BLOCKED results. It lives on the Server, not the
// connection: the per-connection worker budget resets when an L1 client opens
// a new socket connection, so it cannot bound repeated probing of the gate.
type redactionBreaker struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	now       func() time.Time
	streak    int
	openUntil time.Time
}

// newRedactionBreaker returns nil (always closed) when threshold < 1.
func newRedactionBreaker(threshold int, cooldown time.Duration) *redactionBreaker {
	if threshold < 1 || cooldown <= 0 {
		return nil
	}
	return &redactionBreaker{threshold: threshold, cooldown: cooldown, now: time.Now}
}

// allow reports whether a worker run may start. A breaker whose cooldown has
// elapsed closes again with a fresh streak.
func (b *redactionBreaker) allow() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openUntil.IsZero() {
		return true
	}
	if b.now().Before(b.openUntil) {
		return false
	}
	b.openUntil, b.streak = time.Time{}, 0
	return true
}

// record notes the outcome of a finished worker run: blocked extends the
// streak and opens the breaker at the threshold, a delivered result clears it.
func (b *redactionBreaker) record(blocked bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !blocked {
		b.streak = 0
		return
	}
	b.streak++
	if b.streak >= b.threshold {
		b.openUntil = b.now().Add(b.cooldown)
	}
}
