package llm

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/privatefile"
)

const TraceFileEnv = "ASSET_KERNEL_LLM_TRACE_FILE"

var (
	ErrTraceRequired   = errors.New("AUDIT_TRACE_REQUIRED")
	ErrWitnessRequired = errors.New("AUDIT_WITNESS_REQUIRED")
	ErrTraceWrite      = errors.New("AUDIT_TRACE_WRITE_FAILED")
)

func newAuditID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("AUDIT_ID_FAILED: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

func CheckAudit() error {
	path := strings.TrimSpace(os.Getenv(TraceFileEnv))
	if path == "" {
		return ErrTraceRequired
	}
	if WitnessDir() == "" {
		return ErrWitnessRequired
	}
	if err := ensurePrivateDir(WitnessDir()); err != nil {
		return fmt.Errorf("AUDIT_WITNESS_WRITE_FAILED: %w", err)
	}
	return appendTrace(path, nil)
}

// The 0600/O_NOFOLLOW/flock primitives live in internal/privatefile so the
// security event JSONL uses the exact same hardening. These small wrappers keep
// the trace/witness call sites in this package unchanged.

func readPrivate(path string) ([]byte, error) {
	return privatefile.Read(path)
}

func syncDirectory(dir string) error {
	return privatefile.SyncDir(dir)
}

func appendTrace(path string, line []byte) error {
	if err := privatefile.Append(path, line); err != nil {
		return fmt.Errorf("%w: %w", ErrTraceWrite, err)
	}
	return nil
}
