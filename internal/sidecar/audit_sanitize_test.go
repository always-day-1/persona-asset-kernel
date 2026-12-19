package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestFallbackAuditOmitsRejectedRefAndPoolEverywhere(t *testing.T) {
	const poolMarker = "POOL_CANARY_7F3A"
	const refMarker = "REF_CANARY_7F3A"
	cfg := config.Default()
	var stderr bytes.Buffer
	w := NewWorker(cfg, nil, nil, nil, nil)
	w.AuditLog = &stderr
	w.auditFallback(mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: refMarker, Pool: poolMarker, WorkerRunID: "run-1",
	}, poolMarker, redaction.CodeBlocked, errors.New(redaction.CodeBlocked))
	raw := stderr.String()
	if strings.Contains(raw, poolMarker) || strings.Contains(raw, refMarker) {
		t.Fatalf("fallback stderr audit leaked rejected values: %s", raw)
	}
	for _, want := range []string{`"event":"sidecar_pool_fallback"`, `"reason":"OUTBOUND_REDACTION_BLOCKED"`, `"outcome":"error"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("fallback audit missing %s: %s", want, raw)
		}
	}
}
