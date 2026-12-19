package mcp

import (
	"sync"
	"time"
)

// CodeRedactionCircuitOpen is returned by l2_worker_run while the outbound
// redaction breaker is open.
const CodeRedactionCircuitOpen = "REDACTION_CIRCUIT_OPEN"

// breakerOutcome classifies the terminal result of one accepted run. Only
// breakerOutcomeBlocked feeds the rolling block window; upstream 429,
// timeouts and other transient failures are never counted as redaction
// blocks.
type breakerOutcome int

const (
	breakerOutcomeSuccess breakerOutcome = iota
	breakerOutcomeBlocked
	breakerOutcomeInconclusive
)

type breakerState int

const (
	breakerClosed breakerState = iota
	breakerOpen
	breakerHalfOpen
)

// breakerPermit is the admission token returned by allow. Its generation
// pins the state epoch the run was accepted in: records from a call accepted
// before the breaker reopened carry a stale generation and are ignored, so a
// late successful or blocked result can never extend or reset a newer epoch.
type breakerPermit struct {
	generation uint64
	probe      bool
}

// redactionBreaker fails l2_worker_run closed after RedactionBreakerThreshold
// OUTBOUND_REDACTION_BLOCKED results land inside a rolling window. It lives
// on the Server, not the connection: the per-connection worker budget resets
// when an L1 client opens a new socket connection, so it cannot bound
// repeated probing of the gate.
//
// State machine:
//
//	closed --window blocks>=threshold--> open --cooldown elapsed--> half-open
//	half-open --single probe blocked--> open
//	half-open --single probe success--> closed (window cleared)
//	half-open --probe inconclusive--> half-open (probe slot re-armed)
type redactionBreaker struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	window    time.Duration
	now       func() time.Time

	state         breakerState
	generation    uint64
	openUntil     time.Time
	probeInFlight bool
	blockTimes    []time.Time
}

// newRedactionBreaker returns nil (always closed) when threshold < 1 or
// cooldown <= 0.
func newRedactionBreaker(threshold int, cooldown, window time.Duration) *redactionBreaker {
	if threshold < 1 || cooldown <= 0 {
		return nil
	}
	if window <= 0 {
		window = 600 * time.Second
	}
	return &redactionBreaker{
		threshold:  threshold,
		cooldown:   cooldown,
		window:     window,
		now:        time.Now,
		state:      breakerClosed,
		generation: 1,
	}
}

// allow accepts one worker run. In closed state every caller is accepted.
// While open only calls after openUntil are accepted, and the transition to
// half-open accepts exactly one probe. While a probe is in flight (or while
// the breaker is still cooling down) callers are denied.
func (b *redactionBreaker) allow() (breakerPermit, bool) {
	if b == nil {
		return breakerPermit{}, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	switch b.state {
	case breakerClosed:
		b.pruneLocked(now)
		return breakerPermit{generation: b.generation}, true
	case breakerOpen:
		if now.Before(b.openUntil) {
			return breakerPermit{}, false
		}
		b.state = breakerHalfOpen
		b.generation++
		b.probeInFlight = true
		return breakerPermit{generation: b.generation, probe: true}, true
	case breakerHalfOpen:
		if b.probeInFlight {
			return breakerPermit{}, false
		}
		// A previous probe ended inconclusively (upstream error/timeout):
		// re-arm the single probe slot instead of reopening the cooldown.
		b.generation++
		b.probeInFlight = true
		return breakerPermit{generation: b.generation, probe: true}, true
	}
	return breakerPermit{}, false
}

// record settles an accepted run. Records whose generation is stale (a late
// result from an epoch that already transitioned) are dropped.
func (b *redactionBreaker) record(p breakerPermit, outcome breakerOutcome) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.generation != b.generation {
		return
	}
	now := b.now()
	switch b.state {
	case breakerClosed:
		if outcome != breakerOutcomeBlocked {
			// A delivered result or a non-block failure does not erase the
			// rolling block window: one success must not cancel earlier
			// attacks.
			return
		}
		b.pruneLocked(now)
		b.blockTimes = append(b.blockTimes, now)
		if len(b.blockTimes) >= b.threshold {
			b.openLocked(now)
		}
	case breakerHalfOpen:
		if !p.probe || !b.probeInFlight {
			return
		}
		b.probeInFlight = false
		switch outcome {
		case breakerOutcomeBlocked:
			b.openLocked(now)
		case breakerOutcomeSuccess:
			b.state = breakerClosed
			b.generation++
			b.openUntil = time.Time{}
			b.blockTimes = b.blockTimes[:0]
		default:
			// Inconclusive probe (429/timeout/other upstream failure): keep
			// half-open and let the next call become the probe.
		}
	}
}

// openLocked transitions to open and arms a fresh cooldown. openUntil is set
// ONLY here, on an actual state transition, never on every late block.
func (b *redactionBreaker) openLocked(now time.Time) {
	b.state = breakerOpen
	b.generation++
	b.openUntil = now.Add(b.cooldown)
	b.probeInFlight = false
	b.blockTimes = nil
}

// pruneLocked drops block timestamps older than the rolling window.
func (b *redactionBreaker) pruneLocked(now time.Time) {
	cutoff := now.Add(-b.window)
	kept := b.blockTimes[:0]
	for _, t := range b.blockTimes {
		if !t.Before(cutoff) {
			kept = append(kept, t)
		}
	}
	b.blockTimes = kept
}
