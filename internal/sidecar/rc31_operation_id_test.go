package sidecar

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// This kernel journal nonce contains a 20-digit decimal run and used to be
// replaced with "redacted" by sanitizeReceipt (S6 P1 #5).
const rc31LongNumericOperationID = "56922917169954028652b100d7d85a94-1"

func rc31DocGateOperationID(t *testing.T, receipt map[string]any) string {
	t.Helper()
	gate, ok := receipt["doc_gate"].(map[string]any)
	if !ok {
		t.Fatalf("doc_gate missing: %#v", receipt)
	}
	op, _ := gate["operation_id"].(string)
	return op
}

func TestRC31SanitizeReceiptPreservesSuccessOperationID(t *testing.T) {
	gate := redaction.New(redaction.Config{})
	meta := buildDocGateMeta(dockernel.WorkspaceCommitResult{
		Passed:          true,
		Revision:        "2",
		ChangedSections: []string{"blk_001"},
		ReadbackOK:      true,
		OperationID:     rc31LongNumericOperationID,
	}, SessionOutput{})
	meta["doc_gate"].(map[string]any)["committed"] = true

	if verdict := gate.InspectJSON(map[string]any{"verification": meta}); verdict.Passed {
		t.Fatal("fixture must trip the numeric identifier rule before receipt sanitization")
	}
	out := sanitizeReceipt(gate, meta)
	if got := rc31DocGateOperationID(t, out); got != rc31LongNumericOperationID {
		t.Fatalf("success operation_id=%q want %q", got, rc31LongNumericOperationID)
	}
	if committed, _ := out["doc_gate"].(map[string]any)["committed"].(bool); !committed {
		t.Fatalf("committed receipt fact lost: %#v", out)
	}
	if verdict := gate.InspectJSON(map[string]any{"verification": receiptScanCopy(out)}); !verdict.Passed {
		t.Fatalf("scan copy must pass while the original nonce is retained: %+v", verdict.Violations)
	}
}

func TestRC31SanitizeReceiptPreservesCancelOperationID(t *testing.T) {
	gate := redaction.New(redaction.Config{})
	// Cancellation during commit carries the same kernel nonce in doc_gate
	// whenever a deterministic receipt is sanitized.
	meta := map[string]any{
		"doc_gate": map[string]any{
			"operation_id":     rc31LongNumericOperationID,
			"write_started":    true,
			"uncertain":        true,
			"partial":          true,
			"changed_sections": []string{"blk_001"},
			"revision":         "2",
		},
	}
	if verdict := gate.InspectJSON(map[string]any{"verification": meta}); verdict.Passed {
		t.Fatal("cancel fixture must trip the numeric identifier rule before receipt sanitization")
	}
	out := sanitizeReceipt(gate, meta)
	if got := rc31DocGateOperationID(t, out); got != rc31LongNumericOperationID {
		t.Fatalf("cancel receipt operation_id=%q want %q", got, rc31LongNumericOperationID)
	}

	// The terminal cancel frame takes operation_id from DocCommitError details,
	// not from the verification receipt. Assert that path also preserves it.
	commitErr := &dockernel.DocCommitError{
		Code:         dockernel.CodeRequestCancelled,
		Phase:        "doc_commit",
		Action:       "doc_patch",
		Reason:       "cancelled",
		OperationID:  rc31LongNumericOperationID,
		WriteStarted: true,
		Uncertain:    true,
		Partial:      true,
	}
	details := commitErr.L1ErrorDetails()
	if got, _ := details["operation_id"].(string); got != rc31LongNumericOperationID {
		t.Fatalf("cancel terminal operation_id=%v want %q", details["operation_id"], rc31LongNumericOperationID)
	}
}

func TestRC31OperationIDExemptionIsPathAndFormatScoped(t *testing.T) {
	gate := redaction.New(redaction.Config{})
	meta := buildDocGateMeta(dockernel.WorkspaceCommitResult{
		Passed: true, Revision: "2", OperationID: rc31LongNumericOperationID,
	}, SessionOutput{})
	meta["findings"] = []any{map[string]any{"operation_id": rc31LongNumericOperationID}}

	out := sanitizeReceipt(gate, meta)
	if got := rc31DocGateOperationID(t, out); got != rc31LongNumericOperationID {
		t.Fatalf("kernel doc_gate operation_id was changed: %q", got)
	}
	findings, _ := out["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings lost: %#v", out["findings"])
	}
	item, _ := findings[0].(map[string]any)
	if got, _ := item["operation_id"].(string); got == rc31LongNumericOperationID {
		t.Fatalf("same operation_id under findings must remain gated/redacted: %#v", item)
	}

	invalid := map[string]any{"doc_gate": map[string]any{"operation_id": "12345678901234567890"}}
	invalidOut := sanitizeReceipt(gate, invalid)
	if got := rc31DocGateOperationID(t, invalidOut); got == "12345678901234567890" {
		t.Fatalf("non-kernel-format value must not be exempt: %#v", invalidOut)
	}
}
