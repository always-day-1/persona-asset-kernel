package dockernel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

// adapterDoc is an in-memory provider whose Patch behaviour can be replaced
// to simulate adapters that normalize, misplace or duplicate content.
type adapterDoc struct {
	mu       sync.Mutex
	outline  []OutlineNode
	sections map[string]string
	patches  int
	onPatch  func(d *adapterDoc, req PatchRequest)
}

func newAdapterDoc() *adapterDoc {
	return &adapterDoc{
		outline: []OutlineNode{
			{SectionID: "sec_01", Level: 1, Heading: "Background"},
			{SectionID: "sec_13", Level: 1, Heading: "Conclusion"},
			{SectionID: "sec_14", Level: 1, Heading: "Basis and Scope"},
		},
		sections: map[string]string{
			"sec_01": "Background body.",
			"sec_13": "Conclusion body with https://example.com/c.",
			"sec_14": "Old basis: 72 nodes. See https://example.com/basis.",
		},
	}
}

func (d *adapterDoc) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]OutlineNode(nil), d.outline...), nil
}
func (d *adapterDoc) Meta(ctx context.Context, docID string) (DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DocMeta{DocID: docID, Revision: strconv.Itoa(d.patches + 1), ConditionalWrite: true, Title: "Harness", DocType: "docx", URL: "https://docs.internal.example.com/" + docID}, nil
}
func (d *adapterDoc) Move(ctx context.Context, docID, targetFolder string) (MoveResult, error) {
	return MoveResult{DocID: docID, TargetFolder: targetFolder, Moved: true}, nil
}
func (d *adapterDoc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.ExpectedRevision != strconv.Itoa(d.patches+1) || req.OperationID == "" {
		return PatchResult{}, errBaseChanged
	}
	d.patches++
	if d.onPatch != nil {
		d.onPatch(d, req)
	} else {
		d.sections[req.SectionID] = req.Content
	}
	return PatchResult{DocID: req.DocID, SectionID: req.SectionID, Revision: strconv.Itoa(d.patches + 1), Applied: true}, nil
}
func (d *adapterDoc) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sections[sectionID], nil
}

// insertBefore inserts a node before the node with id at.
func (d *adapterDoc) insertBefore(at string, n OutlineNode, content string) {
	for i, o := range d.outline {
		if o.SectionID == at {
			d.outline = append(d.outline[:i], append([]OutlineNode{n}, d.outline[i:]...)...)
			break
		}
	}
	d.sections[n.SectionID] = content
}

const newBasis = "New basis: 72 nodes, verification revised. See https://example.com/basis."

func basisPlan() *mockLLM {
	return &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		b, _ := json.Marshal(map[string]any{"patches": []map[string]string{{"section_id": "sec_14", "mode": "replace", "content": newBasis}}})
		return llm.CompletionResponse{Content: string(b)}, nil
	}}
}

func basisRequest(taskID string) DocExecPacketRequest {
	return DocExecPacketRequest{
		ExpectedRevision: "1",
		TaskID:           taskID,
		DocID:            "doc_harness",
		Intent:           "refresh the basis section in place",
		AllowedSections:  []string{"sec_14"},
		MaxOutputChars:   400,
		MustChange:       []packet.MustChange{{ID: "revised", Path: "sec_14", Pattern: "verification revised"}},
		Invariants:       []packet.Invariant{{ID: "links", Paths: []string{"sec_14"}, Pattern: `https://`}},
	}
}

func hasCodes(t *testing.T, r receipt.ControlPlaneReceipt, codes ...string) {
	t.Helper()
	got := strings.Join(r.ErrorCodes, ",")
	for _, c := range codes {
		if !strings.Contains(got, c) {
			t.Fatalf("missing %s in %v (receipt %+v)", c, r.ErrorCodes, r)
		}
	}
}

func assertBlocked(t *testing.T, r receipt.ControlPlaneReceipt) {
	t.Helper()
	if r.Status == receipt.StatusOK {
		t.Fatalf("read-back violation must block OK: %+v", r)
	}
	if r.Audit == nil || r.Audit.ArtifactBinding == receipt.BindingBound || r.Audit.PacketStatus != r.Status {
		t.Fatalf("blocked packet must not report a bound artifact: %+v", r.Audit)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt invalid: %v", err)
	}
}

// The D3 failure: the adapter inserts a same-named top-level section before
// the old last section instead of replacing it, leaving the target intact.
func TestDocReadbackBlocksMisplacedDuplicateInsert(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	prov.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.insertBefore(req.SectionID, OutlineNode{SectionID: "sec_new", Level: 1, Heading: "Basis and Scope"}, req.Content)
	}
	r := New(config.Default(), prov, basisPlan()).ExecPacket(context.Background(), basisRequest("d3-misplaced"))
	assertBlocked(t, r)
	if r.Status != receipt.StatusGateFailed || prov.patches != 1 {
		t.Fatalf("expected GATE_FAILED after one write, got %+v patches=%d", r, prov.patches)
	}
	hasCodes(t, r, CodeReadbackTargetUnchanged, CodeReadbackDuplicateHeading, CodeReadbackBoundaryChanged)
}

// The target is replaced but the adapter also appends a duplicate top-level
// section: the duplicate and boundary gates fire on their own.
func TestDocReadbackBlocksDuplicateEvenWhenTargetChanged(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	prov.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.sections[req.SectionID] = req.Content
		d.outline = append(d.outline, OutlineNode{SectionID: "sec_dup", Level: 1, Heading: "basis  and scope"})
		d.sections["sec_dup"] = req.Content
	}
	r := New(config.Default(), prov, basisPlan()).ExecPacket(context.Background(), basisRequest("d3-dup"))
	assertBlocked(t, r)
	hasCodes(t, r, CodeReadbackDuplicateHeading, CodeReadbackBoundaryChanged)
	if strings.Contains(strings.Join(r.ErrorCodes, ","), CodeReadbackTargetUnchanged) {
		t.Fatalf("target did change; unexpected code: %v", r.ErrorCodes)
	}
}

// The adapter writes into the neighbouring section.
func TestDocReadbackBlocksWriteIntoProtectedSection(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	prov.onPatch = func(d *adapterDoc, req PatchRequest) { d.sections["sec_13"] = req.Content }
	r := New(config.Default(), prov, basisPlan()).ExecPacket(context.Background(), basisRequest("d3-neighbour"))
	assertBlocked(t, r)
	hasCodes(t, r, CodeReadbackTargetUnchanged, CodeReadbackProtectedChanged)
}

// The adapter drops the link while committing: the contract is re-checked on
// the committed bytes, not on the proposal.
func TestDocReadbackRechecksContractOnCommittedBytes(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	prov.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.sections[req.SectionID] = strings.ReplaceAll(req.Content, "https://example.com/basis", "[link]")
	}
	r := New(config.Default(), prov, basisPlan()).ExecPacket(context.Background(), basisRequest("d3-normalized"))
	assertBlocked(t, r)
	hasCodes(t, r, "INVARIANT_BROKEN:LINKS")
}

// Someone edits the target between prompting and writing: nothing is written.
func TestDocBaseChangedBeforeWriteIsNotWritten(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	llmc := &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		prov.mu.Lock()
		prov.sections["sec_14"] = "Concurrent edit."
		prov.mu.Unlock()
		return basisPlan().fn(req)
	}}
	r := New(config.Default(), prov, llmc).ExecPacket(context.Background(), basisRequest("d3-drift"))
	assertBlocked(t, r)
	hasCodes(t, r, "DOC_BASE_CHANGED")
	if prov.patches != 0 {
		t.Fatalf("no write may happen on a drifted base, got %d", prov.patches)
	}
}

// Binding failure (trace enabled but no successful trace line) blocks OK.
func TestDocArtifactBindFailureBlocksOK(t *testing.T) {
	testJournal(t)
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", filepath.Join(t.TempDir(), "missing", "trace.jsonl"))
	prov := newAdapterDoc()
	r := New(config.Default(), prov, basisPlan()).ExecPacket(context.Background(), basisRequest("d3-bindfail"))
	assertBlocked(t, r)
	if r.Status != receipt.StatusError || r.Audit.ArtifactBinding != receipt.BindingFailed {
		t.Fatalf("expected ERROR with binding failed, got %+v audit=%+v", r, r.Audit)
	}
	hasCodes(t, r, "TRACE_ARTIFACT_BIND_FAILED")
}

// Positive path through the real router: the adapter normalizes the text and
// adds a child heading inside the target. OK is returned, the artifact digest
// is computed from the read-back bytes (not the proposal), and the witness
// holds the pinned snapshot and the committed bytes.
func TestDocReadbackDigestUsesCommittedBytesAndWitness(t *testing.T) {
	testJournal(t)
	plan, _ := json.Marshal(map[string]any{"patches": []map[string]string{{"section_id": "sec_14", "content": newBasis}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-request-id", "gw-doc-rb")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "msg_doc_rb",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": string(plan)}}},
		})
	}))
	defer srv.Close()
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	witnessDir := filepath.Join(t.TempDir(), "witness")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	t.Setenv(llm.WitnessDirEnv, witnessDir)

	cfg := config.Default()
	cfg.InnerLLM = config.InnerLLMConfig{DefaultPool: "p", Pools: map[string]config.LLMPoolConfig{
		"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 256, TimeoutSeconds: 10},
	}}
	prov := newAdapterDoc()
	original := prov.sections["sec_14"]
	committed := newBasis + "\n"
	prov.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.sections[req.SectionID] = req.Content + "\n"
		d.outline = append(d.outline, OutlineNode{SectionID: "sec_14_1", Level: 2, Heading: "Notes"})
	}
	r := New(cfg, prov, llm.NewRouter(cfg.InnerLLM)).ExecPacket(context.Background(), basisRequest("d3-ok"))
	if r.Status != receipt.StatusOK || r.Audit == nil || r.Audit.ArtifactBinding != receipt.BindingBound || r.Audit.Attempts != 1 {
		t.Fatalf("expected OK with bound artifact, got %+v audit=%+v", r, r.Audit)
	}
	wantArt := computeDocArtifactSHA256("doc_harness", []string{"sec_14"}, map[string]string{"sec_14": committed})
	proposedArt := computeDocArtifactSHA256("doc_harness", []string{"sec_14"}, map[string]string{"sec_14": newBasis})
	if wantArt == proposedArt {
		t.Fatal("test precondition: committed bytes must differ from proposal")
	}
	data, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := llm.ResolveTraceRecords(data)
	if err != nil || len(recs) != 1 {
		t.Fatalf("trace: %v %v", recs, err)
	}
	rec := recs[0]
	if rec["artifact_sha256"] != wantArt || rec["attempt_status"] != llm.AttemptStatusOK || !llm.ValidSHA256Hex(rec["witness_sha256"].(string)) {
		t.Fatalf("trace must bind the committed digest: %v (want %s)", rec, wantArt)
	}

	// Attempt witness: the pinned section snapshot as fed to the model.
	attemptFiles, _ := filepath.Glob(filepath.Join(witnessDir, "attempts", "*", "*.json"))
	if len(attemptFiles) != 1 {
		t.Fatalf("expected one attempt witness, got %v", attemptFiles)
	}
	raw, _ := os.ReadFile(attemptFiles[0])
	if llm.SHA256Hex(raw) != rec["witness_sha256"] {
		t.Fatal("witness_sha256 must equal the witness file digest")
	}
	var aw struct {
		Inputs []llm.InputWitnessEntry `json:"inputs"`
	}
	_ = json.Unmarshal(raw, &aw)
	if len(aw.Inputs) != 1 || aw.Inputs[0].Path != "sec_14" || aw.Inputs[0].WorktreeFileSHA256 != llm.SHA256Hex([]byte(original)) {
		t.Fatalf("attempt witness inputs wrong: %+v", aw.Inputs)
	}

	// Read-back record: before/after snapshots kept as blobs.
	rbFiles, _ := filepath.Glob(filepath.Join(witnessDir, "records", "doc_readback", "*.json"))
	if len(rbFiles) != 1 {
		t.Fatalf("expected one read-back record, got %v", rbFiles)
	}
	raw, _ = os.ReadFile(rbFiles[0])
	var rbRec struct {
		ArtifactSHA256 string `json:"artifact_sha256"`
		Violations     []string
		Sections       []struct {
			SectionID    string `json:"section_id"`
			BeforeSHA256 string `json:"before_sha256"`
			AfterSHA256  string `json:"after_sha256"`
		} `json:"sections"`
	}
	_ = json.Unmarshal(raw, &rbRec)
	if rbRec.ArtifactSHA256 != wantArt || len(rbRec.Sections) != 1 {
		t.Fatalf("read-back record wrong: %s", raw)
	}
	for sum, want := range map[string]string{rbRec.Sections[0].BeforeSHA256: original, rbRec.Sections[0].AfterSHA256: committed} {
		blob, err := os.ReadFile(filepath.Join(witnessDir, "blobs", sum))
		if err != nil || string(blob) != want {
			t.Fatalf("blob %s mismatch: %q err=%v", sum, blob, err)
		}
	}
}

// countingDoc counts provider reads; with batch it also answers
// doc_read_snapshot for the current revision in one call.
type countingDoc struct {
	*adapterDoc
	batch            bool
	sectionReads     int
	snapshotRequests int
}

func (d *countingDoc) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	d.sectionReads++
	return d.adapterDoc.ReadSection(ctx, docID, sectionID)
}

func (d *countingDoc) snapshotAll(ctx context.Context, docID, revision string) (map[string]sectionSnapshot, error) {
	if !d.batch {
		return nil, errBatchUnsupported
	}
	d.snapshotRequests++
	meta, _ := d.adapterDoc.Meta(ctx, docID)
	if meta.Revision != revision {
		return nil, errBaseChanged
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	all := map[string]sectionSnapshot{}
	for _, node := range d.outline {
		text := d.sections[node.SectionID]
		all[node.SectionID] = sectionSnapshot{DocID: docID, SectionID: node.SectionID, Content: text, Revision: revision, Complete: true}
	}
	return all, nil
}

func TestDocReadbackBatchesProviderReads(t *testing.T) {
	plan := &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":[{"section_id":"sec_01","content":"first"},{"section_id":"sec_13","content":"second"},{"section_id":"sec_14","content":"third"}]}`}, nil
	}}
	request := DocExecPacketRequest{TaskID: "batch", DocID: "doc", Intent: "edit", ExpectedRevision: "1",
		AllowedSections: []string{"sec_01", "sec_13", "sec_14"}, MaxTurns: 1}
	run := func(batch bool) *countingDoc {
		testJournal(t)
		t.Setenv(llm.WitnessDirEnv, "")
		provider := &countingDoc{adapterDoc: newAdapterDoc(), batch: batch}
		result := New(config.Default(), provider, plan).ExecPacket(context.Background(), request)
		if result.Status != receipt.StatusOK || result.Metrics.DiffFilesCount != 3 {
			t.Fatalf("batch=%v: %+v", batch, result)
		}
		return provider
	}
	single, batched := run(false), run(true)
	// Planning, the pre-write base check and three read-backs (after the
	// first two writes and at the end) each pin one revision; a batching
	// adapter answers each of them in one call instead of one per section.
	if batched.snapshotRequests != 5 || batched.sectionReads != 0 || single.sectionReads != 15 {
		t.Fatalf("read-back not batched: single=%d batched=%d+%d", single.sectionReads, batched.sectionReads, batched.snapshotRequests)
	}
	t.Logf("provider calls per packet: per-section %d, batched %d", single.sectionReads, batched.sectionReads+batched.snapshotRequests)
}
