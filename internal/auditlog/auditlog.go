// Package auditlog writes and summarizes sanitized security/operations
// events as private JSONL. Every event is metadata only: logical handles,
// modes, pool names, stable rule/decision codes, counts, durations and SHA-256
// digests. Raw source, payload values, secrets and unprocessed object keys
// are never accepted into this package's typed helpers.
package auditlog

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/privatefile"
)

// Event kinds.
const (
	EventWorkerRun        = "worker_run"
	EventRedactionVerdict = "redaction_verdict"
	EventSecurityDecision = "security_decision"
	EventPoolFallback     = "pool_fallback"
)

// Security decision codes (stable strings, safe to aggregate).
const (
	DecisionRawIdentifierRejected = "raw_identifier_rejected"
	DecisionTierClaimRejected     = "tier_claim_rejected"
	DecisionBudgetExceeded        = "worker_call_budget_exceeded"
	DecisionCircuitOpen           = "redaction_circuit_open"
	DecisionFinalLeakBlocked      = "final_leak_blocked"
	DecisionGateBlocked           = "outbound_gate_blocked"
	DecisionPoolDenied            = "pool_denied"
	DecisionRefUnknown            = "asset_ref_unknown"
	DecisionModeDenied            = "mode_denied"
)

// Result categories for one l2_worker_run call.
const (
	ResultOK             = "ok"
	ResultBlocked        = "blocked"
	ResultBudgetExceeded = "budget_exceeded"
	ResultCircuitOpen    = "circuit_open"
	ResultRawIdentifier  = "raw_identifier_denied"
	ResultTierClaim      = "tier_claim_denied"
	ResultPoolDenied     = "pool_denied"
	ResultRefUnknown     = "ref_unknown"
	ResultModeDenied     = "mode_denied"
	ResultThinkingBudget = "thinking_budget_exhausted"
	// ResultCancelled is a deliberate caller/queue cancellation. It is its own
	// result dimension and must never be folded into ResultError: a cancellation
	// is not a kernel fault and does not feed the redaction breaker.
	ResultCancelled = "cancelled"
	// ResultTimeout is a commit/provider deadline (DOC_COMMIT_TIMEOUT or
	// context.DeadlineExceeded); like cancellation it stays out of ResultError.
	ResultTimeout = "timeout"
	ResultError   = "error"
)

// Logger appends one JSON object per line to a 0600 private JSONL file. A
// nil *Logger discards every event so callers can wire it optionally.
type Logger struct {
	path string
	mu   sync.Mutex

	active atomic.Int64
	peak   atomic.Int64
}

// New opens (or creates) the JSONL target. An empty path returns a discarding
// logger. The file is created 0600 and every append goes through the same
// O_NOFOLLOW/owner/flock hardening as the LLM trace store.
func New(path string) (*Logger, error) {
	if path == "" {
		return &Logger{}, nil
	}
	if err := privatefile.Append(path, nil); err != nil {
		return nil, err
	}
	return &Logger{path: path}, nil
}

// Enabled reports whether events are persisted.
func (l *Logger) Enabled() bool { return l != nil && l.path != "" }

// Emit serializes event with a UTC timestamp and appends it as one line.
// Emit is safe for concurrent use; each line is written under a lock.
func (l *Logger) Emit(event map[string]any) error {
	if l == nil || l.path == "" {
		return nil
	}
	if event == nil {
		event = map[string]any{}
	}
	if _, ok := event["ts"]; !ok {
		event["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(event)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return privatefile.Append(l.path, append(line, '\n'))
}

// EnterRun accounts for one in-flight worker call. The returned leave
// function must be called when the call finishes; it returns the active and
// peak concurrency observed at completion.
func (l *Logger) EnterRun() (active, peak int64, leave func()) {
	if l == nil {
		return 0, 0, func() {}
	}
	a := l.active.Add(1)
	for {
		p := l.peak.Load()
		if a <= p || l.peak.CompareAndSwap(p, a) {
			break
		}
	}
	peak = l.peak.Load()
	return a, peak, func() { l.active.Add(-1) }
}

// SanitizeErrorCode reduces an error string to its leading stable
// uppercase code. Messages, paths and provider text never reach the log.
func SanitizeErrorCode(message string) string {
	head := message
	if i := indexByte(head, ':'); i >= 0 {
		head = head[:i]
	}
	if i := indexByte(head, '('); i >= 0 {
		head = head[:i]
	}
	head = trimSpace(head)
	if head == "" || !isStableCode(head) {
		return "KERNEL_ERROR"
	}
	return head
}

func isStableCode(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9' && i > 0:
		case r == '_':
		default:
			return false
		}
	}
	return true
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n' || s[0] == '\r') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
