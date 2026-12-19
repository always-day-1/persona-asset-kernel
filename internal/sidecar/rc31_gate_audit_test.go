package sidecar

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestRC31EmitGateAuditKeepsDecisionTimeAndFormatError(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "security.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	w := &Worker{cfg: config.Default(), Security: logger}
	outcome := redaction.SelfHealOutcome{AuditTrail: []map[string]any{
		{"attempt": 1, "passed": false, "decided_at": "2026-12-17T16:26:15.225395011Z"},
		{"attempt": 1, "rewrite_error": true, "format_error": true, "decided_at": "2026-12-17T16:28:21.194150666Z"},
	}}
	w.emitGateAudit(mcp.SidecarWorkerRequest{Mode: "research"}, outcome)

	f, err := os.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []map[string]any
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var row map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d want 2", len(rows))
	}
	if got := rows[0]["decided_at"]; got != "2026-12-17T16:26:15.225395011Z" {
		t.Fatalf("verdict decided_at=%v", got)
	}
	if got := rows[1]["decided_at"]; got != "2026-12-17T16:28:21.194150666Z" {
		t.Fatalf("error decided_at=%v", got)
	}
	if format, _ := rows[1]["format_error"].(bool); !format {
		t.Fatalf("format_error dropped from security event: %+v", rows[1])
	}
}
