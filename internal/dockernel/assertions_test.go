package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

const planSummary = "Revenue Q3=42, margin 17%. Draft notes for the quarter."

func planDoc(t *testing.T) *mockDocProvider {
	t.Helper()
	testJournal(t)
	t.Setenv(assertion.DirEnv, filepath.Join(t.TempDir(), "assertions"))
	p := newTestDocProvider()
	p.sections["sec_summary"] = planSummary
	return p
}

func countingPlan(calls *int, contents ...string) *mockLLM {
	return &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		*calls++
		content := contents[min(*calls, len(contents))-1]
		b, _ := json.Marshal(map[string]any{"patches": []map[string]string{{"section_id": "sec_summary", "content": content}}})
		return llm.CompletionResponse{Content: string(b)}, nil
	}}
}

func docPlanRequest(planID string, as ...assertion.Assertion) DocExecPacketRequest {
	return DocExecPacketRequest{
		TaskID: "doc-" + planID, DocID: "doc_100", ExpectedRevision: "rev-1", Intent: "finalize summary",
		AllowedSections: []string{"sec_summary"}, MaxOutputChars: 400,
		Request: assertion.Request{PlanID: planID, PreRegisteredAssertions: as, Registrant: "L1"},
	}
}

var docPlan = []assertion.Assertion{
	{ID: "keys", Kind: assertion.KindLiteralsPresent, Units: []string{"sec_summary"}, Literals: []string{"Q3=42", "17%"}},
	{ID: "frozen", Kind: assertion.KindUnitUntouched, Units: []string{"sec_secret"}},
	{ID: "rev", Kind: assertion.KindRevisionAdvanced},
	{ID: "ratio", Kind: assertion.KindMinLengthRatio, Units: []string{"sec_summary"}, Percent: 60},
	{ID: "no-tbd", Kind: assertion.KindPatternAbsent, Units: []string{"sec_summary"}, Pattern: `\bTBD\b`},
}

func docFailed(r receipt.ControlPlaneReceipt) map[string]string {
	out := map[string]string{}
	for _, row := range r.AssertionMatrix {
		if !row.Passed {
			out[row.AssertionID] = row.Diagnostic
		}
	}
	return out
}

func validDocReceipt(t *testing.T, r receipt.ControlPlaneReceipt) {
	t.Helper()
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt invalid: %v (%s)", err, raw)
	}
	for _, leaked := range []string{"Revenue", "Q3=42", "17%", "Do not touch"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("receipt leaked %q: %s", leaked, raw)
		}
	}
}

func TestDenyProtectedOrOutsideContent(t *testing.T) {
	provider := planDoc(t)
	calls := 0
	kernel := New(config.Default(), provider, countingPlan(&calls, "change"))
	ctx := context.Background()
	request := docPlanRequest("probe", assertion.Assertion{ID: "check", Kind: assertion.KindPatternAbsent, Units: []string{"sec_secret"}, Pattern: "probe"})
	if result := kernel.ExecPacket(ctx, request); result.Status != receipt.StatusPolicyDenied {
		t.Fatalf("%+v", result)
	}
	provider.outline[1].Protected = true
	if _, _, err := kernel.RegisterPlan(ctx, request.DocID, docPlanRequest("frozen", docPlan[1]).Request); err == nil {
		t.Fatal("protected registration")
	}
	request = docPlanRequest("probe2", docPlan[0])
	request.Invariants = []packet.Invariant{{ID: "outside", Paths: []string{"sec_*"}, Literal: "probe"}}
	if result := kernel.ExecPacket(ctx, request); result.Status != receipt.StatusPolicyDenied || calls != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestDocPlanReadbackMatrix(t *testing.T) {
	prov := planDoc(t)
	calls := 0
	r := New(config.Default(), prov, countingPlan(&calls, "Revenue Q3=42, margin 17%. Final notes for the quarter.")).
		ExecPacket(context.Background(), docPlanRequest("doc-ok", docPlan...))
	if r.Status != receipt.StatusOK || len(r.AssertionMatrix) != 5 || len(docFailed(r)) != 0 || len(prov.patched) != 1 {
		t.Fatalf("expected OK with a 5-row matrix judged on committed bytes, got %+v", r)
	}
	if r.PlanID != "doc-ok" || len(r.AssertionsSHA256) != 64 || !strings.Contains(r.GateSummary, "assertions=5/5") {
		t.Fatalf("plan binding missing: %+v", r)
	}
	validDocReceipt(t, r)
}

func TestDocPlanStopsFalseGreenBeforeWrite(t *testing.T) {
	prov := planDoc(t)
	calls := 0
	req := docPlanRequest("doc-false-green", docPlan...)
	req.MaxTurns = 2
	// Plausible rewrite that silently drops one key figure.
	r := New(config.Default(), prov, countingPlan(&calls, "Revenue Q3=42, margin improved. Final notes for the quarter.")).
		ExecPacket(context.Background(), req)
	if r.Status != receipt.StatusBudgetExceeded || len(prov.patched) != 0 || calls != 2 {
		t.Fatalf("a failing assertion must stop the write: %+v patched=%d", r, len(prov.patched))
	}
	if docFailed(r)["keys"] != "LITERALS_MISSING" || !strings.Contains(strings.Join(r.ErrorCodes, ","), "ASSERTION_FAILED:KEYS") {
		t.Fatalf("matrix must name the failed key assertion: %+v", r)
	}
	for _, row := range r.AssertionMatrix {
		if row.Kind == assertion.KindRevisionAdvanced {
			t.Fatal("revision_advanced cannot be judged before a write")
		}
	}
	validDocReceipt(t, r)
}

// lossyDoc commits less than it was sent, as a provider that drops
// unsupported content would.
type lossyDoc struct{ *mockDocProvider }

func (d lossyDoc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	req.Content = strings.ReplaceAll(req.Content, " 17%", "")
	return d.mockDocProvider.Patch(ctx, req)
}

func TestDocReadbackAssertionFailureHaltsTarget(t *testing.T) {
	prov := planDoc(t)
	calls := 0
	k := New(config.Default(), lossyDoc{prov}, countingPlan(&calls, "Revenue Q3=42, margin 17%. Final notes for the quarter."))
	r := k.ExecPacket(context.Background(), docPlanRequest("doc-lossy", docPlan...))
	codes := strings.Join(r.ErrorCodes, ",")
	if r.Status == receipt.StatusOK || len(prov.patched) != 1 || docFailed(r)["keys"] != "LITERALS_MISSING" ||
		!strings.Contains(codes, CodeReadbackAssertionFailed) || !strings.Contains(codes, "ASSERTION_TARGET_HALTED") {
		t.Fatalf("committed bytes failing a required assertion must halt the target: %+v", r)
	}
	validDocReceipt(t, r)

	// Every later kernel write to the document is refused before any read,
	// model call or provider write, with or without a plan.
	before := calls
	for _, req := range []DocExecPacketRequest{docPlanRequest("doc-retry", docPlan[0]), docPlanRequest("")} {
		req.ExpectedRevision = "rev-2"
		r = k.ExecPacket(context.Background(), req)
		if r.Status != receipt.StatusPolicyDenied || r.ErrorCodes[0] != "ASSERTION_TARGET_HALTED" {
			t.Fatalf("halted target accepted a packet: %+v", r)
		}
	}
	if _, err := k.Patch(context.Background(), PatchRequest{DocID: "doc_100", SectionID: "sec_summary", Content: "x", ExpectedRevision: "rev-2"}); !errors.Is(err, assertion.ErrHalted) {
		t.Fatalf("halted target accepted doc_patch: %v", err)
	}
	if calls != before || len(prov.patched) != 1 {
		t.Fatalf("halt must stop writes: calls=%d patched=%d", calls, len(prov.patched))
	}
}

func TestDocPlanTamperingAndUnknownSections(t *testing.T) {
	prov := planDoc(t)
	calls := 0
	k := New(config.Default(), prov, countingPlan(&calls, "Revenue Q3=42, margin 17%. Final notes for the quarter."))
	ctx := context.Background()
	rec, created, err := k.RegisterPlan(ctx, "doc_100", assertion.Request{PlanID: "doc-locked", PreRegisteredAssertions: docPlan, Registrant: "L1"})
	if err != nil || !created || len(rec.Assertions) != 5 {
		t.Fatalf("register: %+v %v", rec, err)
	}
	for name, tc := range map[string]struct {
		req  DocExecPacketRequest
		code string
	}{
		"drop no-touch zone": {docPlanRequest("doc-locked", docPlan[0], docPlan[2], docPlan[3], docPlan[4]), "ASSERTION_TAMPERED"},
		"unknown section":    {docPlanRequest("doc-ghost", assertion.Assertion{ID: "g", Kind: assertion.KindUnitUntouched, Units: []string{"sec_ghost"}}), "ASSERTION_INVALID"},
		"repo-only kind":     {docPlanRequest("doc-gate", assertion.Assertion{ID: "g", Kind: assertion.KindGatePass, Gate: "go_test"}), "ASSERTION_INVALID"},
	} {
		r := k.ExecPacket(ctx, tc.req)
		if r.Status != receipt.StatusPolicyDenied || r.ErrorCodes[0] != tc.code {
			t.Errorf("%s: want %s, got %+v", name, tc.code, r)
		}
	}
	if calls != 0 || len(prov.patched) != 0 {
		t.Fatalf("refusals must precede model and provider writes: calls=%d patched=%d", calls, len(prov.patched))
	}
	if _, err := assertion.Load("doc-ghost"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a plan naming unknown sections must never be registered: %v", err)
	}
	if _, _, err := k.RegisterPlan(ctx, "doc_100", assertion.Request{PlanID: "doc-ghost-2", PreRegisteredAssertions: []assertion.Assertion{{ID: "g", Kind: assertion.KindUnitUntouched, Units: []string{"sec_ghost"}}}}); !errors.Is(err, assertion.ErrInvalid) {
		t.Fatalf("registration must check sections against the outline: %v", err)
	}
	r := k.ExecPacket(ctx, docPlanRequest("doc-locked"))
	if r.Status != receipt.StatusOK || r.AssertionsSHA256 != rec.Fingerprint || len(r.AssertionMatrix) != 5 {
		t.Fatalf("plan reference must apply the registered set: %+v", r)
	}
}

// seedTrace writes one successful attempt line per tag, as the router would.
func seedTrace(t *testing.T, tags ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	var lines []string
	for _, tag := range tags {
		line, _ := json.Marshal(map[string]any{"trace_tag": tag, "attempt": 1, "attempt_status": llm.AttemptStatusOK, "artifact_sha256": ""})
		lines = append(lines, string(line))
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", path)
	return path
}

// witnessLockDoc commits faithfully but makes the assertion witness store
// read-only, so only the judgement of the committed bytes fails.
type witnessLockDoc struct {
	*mockDocProvider
	dir string
}

func (d witnessLockDoc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	_ = os.Chmod(filepath.Join(d.dir, "records", "assertion_matrix"), 0o500)
	return d.mockDocProvider.Patch(ctx, req)
}

func TestDocReadbackFailureLeavesTraceUnbound(t *testing.T) {
	path := seedTrace(t, "doc-doc-side/turn-1")
	witness := filepath.Join(t.TempDir(), "witness")
	t.Setenv(llm.WitnessDirEnv, witness)
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(witness, "records", "assertion_matrix"), 0o700) })
	prov := planDoc(t)
	calls := 0
	r := New(config.Default(), witnessLockDoc{prov, witness}, countingPlan(&calls, "Revenue Q3=42, margin 17%. Final notes for the quarter.")).
		ExecPacket(context.Background(), docPlanRequest("doc-side", docPlan...))
	if r.Status == receipt.StatusOK || !strings.Contains(strings.Join(r.ErrorCodes, ","), CodeReadbackAssertionFailed) {
		t.Fatalf("expected read-back assertion failure: %+v", r)
	}
	if r.Audit == nil || r.Audit.ArtifactBinding == receipt.BindingBound {
		t.Fatalf("failed write reported a bound artifact: %+v", r.Audit)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := llm.ResolveTraceRecords(raw)
	if err != nil || len(recs) != 1 || recs[0]["artifact_sha256"] != "" || strings.Contains(string(raw), llm.TraceBindingKind) {
		t.Fatalf("failed write left a bound digest in the trace: %s %v", raw, err)
	}

	// Control: the same packet with faithful commits binds its digest.
	t.Setenv(llm.WitnessDirEnv, filepath.Join(t.TempDir(), "witness"))
	path = seedTrace(t, "doc-doc-ok/turn-1")
	prov = planDoc(t)
	r = New(config.Default(), prov, countingPlan(&calls, "Revenue Q3=42, margin 17%. Final notes for the quarter.")).
		ExecPacket(context.Background(), docPlanRequest("doc-ok", docPlan...))
	raw, _ = os.ReadFile(path)
	recs, err = llm.ResolveTraceRecords(raw)
	if r.Status != receipt.StatusOK || err != nil || len(recs) != 1 || !llm.ValidSHA256Hex(recs[0]["artifact_sha256"].(string)) {
		t.Fatalf("successful write must bind its digest: %+v %s %v", r, raw, err)
	}
}
