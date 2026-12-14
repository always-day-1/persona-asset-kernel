package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func loadOperation(t *testing.T, root string) operation {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, "*", "operation.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one operation: %v %v", files, err)
	}
	for path, mode := range map[string]os.FileMode{files[0]: 0o600, filepath.Dir(files[0]): 0o700, root: 0o700} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("private permissions required for %s: %v %v", path, info, err)
		}
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var op operation
	if err := json.Unmarshal(raw, &op); err != nil {
		t.Fatal(err)
	}
	return op
}

func TestDraftWithoutCASOrUserRevision(t *testing.T) {
	for _, missing := range []string{"capability", "expected_revision", "revision"} {
		t.Run(missing, func(t *testing.T) {
			root := testJournal(t)
			provider := newTestDocProvider()
			request := PatchRequest{DocID: "doc_100", ExpectedRevision: "rev-1", SectionID: "sec_summary", Content: "private draft"}
			switch missing {
			case "capability":
				provider.meta.ConditionalWrite = false
			case "expected_revision":
				request.ExpectedRevision = ""
			case "revision":
				provider.meta.Revision, request.ExpectedRevision = "", ""
			}
			result, err := New(config.Default(), provider, nil).Patch(context.Background(), request)
			if err != nil || result.Applied || !result.DraftOnly || result.ErrorCode != CodeDraftOnly || len(provider.patched) != 0 {
				t.Fatalf("draft required: %+v %v", result, err)
			}
			op := loadOperation(t, root)
			if op.ID != result.OperationID || op.State != "draft" || op.Steps[0].Content != request.Content ||
				op.Before[request.SectionID].Content != provider.sections[request.SectionID] {
				t.Fatalf("missing draft or preimage: %+v", op)
			}
			raw, _ := json.Marshal(result)
			if strings.Contains(string(raw), request.Content) {
				t.Fatal("draft exposed")
			}
		})
	}
}

func TestPacketDraftOrStaleVersion(t *testing.T) {
	root := testJournal(t)
	provider := newAdapterDoc()
	kernel := New(config.Default(), provider, basisPlan())
	request := basisRequest("packet-test")
	request.ExpectedRevision = "0"
	stale := kernel.ExecPacket(context.Background(), request)
	assertBlocked(t, stale)
	hasCodes(t, stale, "DOC_BASE_CHANGED")
	if stale.Metrics.Turns != 0 || provider.patches != 0 {
		t.Fatal("stale base must fail before planning")
	}
	request.ExpectedRevision = ""
	draft := kernel.ExecPacket(context.Background(), request)
	assertBlocked(t, draft)
	hasCodes(t, draft, CodeDraftOnly)
	op := loadOperation(t, root)
	if provider.patches != 0 || !strings.Contains(draft.GateSummary, op.ID) || op.State != "draft" {
		t.Fatalf("draft receipt not bound to local operation: %+v", draft)
	}
}

type interruptedDoc struct {
	*adapterDoc
	onWrite func(context.Context, PatchRequest) (PatchResult, error)
	onRead  func(context.Context, string, string) (string, error)
}

func (provider *interruptedDoc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	return provider.onWrite(ctx, req)
}

func (provider *interruptedDoc) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	if provider.onRead != nil {
		return provider.onRead(ctx, docID, sectionID)
	}
	return provider.adapterDoc.ReadSection(ctx, docID, sectionID)
}

func TestPartialFailureStopsReadsBackAndNeverRetries(t *testing.T) {
	for _, fault := range []string{"rejected", "ack_lost", "read_failed", "wrong_ack"} {
		t.Run(fault, func(t *testing.T) {
			root := testJournal(t)
			t.Setenv(llm.WitnessDirEnv, "")
			backend := newAdapterDoc()
			provider := &interruptedDoc{adapterDoc: backend}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			attempts := 0
			provider.onWrite = func(ctx context.Context, req PatchRequest) (PatchResult, error) {
				attempts++
				pending := loadOperation(t, root)
				if pending.State != "pending" || len(pending.Before) != 3 || len(pending.Steps) != 3 ||
					pending.Before["sec_01"].Content != "Background body." || pending.Steps[2].ExpectedContent != "third" {
					t.Fatalf("missing write-ahead snapshot: %+v", pending)
				}
				switch attempts {
				case 1:
					if req.ExpectedRevision != "1" {
						t.Fatal("first write lacks expected revision")
					}
					return backend.Patch(ctx, req)
				case 2:
					if pending.Steps[0].AckRevision != "2" || req.ExpectedRevision != "2" {
						t.Fatal("second write lacks revision chain")
					}
					cancel()
					switch fault {
					case "ack_lost":
						_, _ = backend.Patch(ctx, req)
						return PatchResult{}, context.DeadlineExceeded
					case "wrong_ack":
						return PatchResult{DocID: req.DocID, SectionID: "other", Applied: true, Revision: "3"}, nil
					default:
						return PatchResult{}, errors.New("private error data")
					}
				default:
					t.Fatal("unexpected write after failure")
					return PatchResult{}, nil
				}
			}
			recoveryReads := map[string]bool{}
			provider.onRead = func(ctx context.Context, docID, sectionID string) (string, error) {
				if attempts == 2 {
					if ctx.Err() != nil {
						t.Fatal("recovery must outlive caller cancellation")
					}
					recoveryReads[sectionID] = true
					if fault == "read_failed" && sectionID == "sec_01" {
						return "", errors.New("read failed")
					}
				}
				return backend.ReadSection(ctx, docID, sectionID)
			}
			client := &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: `{"patches":[{"section_id":"sec_01","content":"first"},{"section_id":"sec_13","content":"second"},{"section_id":"sec_14","content":"third"}]}`}, nil
			}}
			request := DocExecPacketRequest{TaskID: "partial", DocID: "doc", Intent: "edit", ExpectedRevision: "1",
				AllowedSections: []string{"sec_01", "sec_13", "sec_14"}, MaxTurns: 3}
			kernel := New(config.Default(), provider, client)
			result := kernel.ExecPacket(ctx, request)
			assertBlocked(t, result)
			hasCodes(t, result, CodeWriteUncertain, "DOC_PATCH_FAILED")
			op := loadOperation(t, root)
			if attempts != 2 || len(recoveryReads) != 3 || result.Metrics.DiffFilesCount != 1 ||
				op.State != "uncertain" || op.Steps[1].AckRevision != "" || op.Observed["sec_14"].Content != op.Before["sec_14"].Content {
				t.Fatalf("partial write recovery invalid: %+v %+v", result, op)
			}
			if fault == "read_failed" {
				hasCodes(t, result, "DOC_READBACK_FAILED")
			} else if op.Observed["sec_01"].Content != "first" {
				t.Fatal("first write absent from recovery snapshot")
			}
			if fault == "ack_lost" && (op.ObservedRevision != "3" || op.Observed["sec_13"].Content != "second") {
				t.Fatal("lost acknowledgement was treated as no write")
			}
			again := kernel.ExecPacket(context.Background(), request)
			hasCodes(t, again, "DOC_BASE_CHANGED")
			if attempts != 2 {
				t.Fatal("stale replay repeated an edit")
			}
		})
	}
}

func TestRejectUnstableIdentityAndUnsafeJournalBeforeWriting(t *testing.T) {
	for _, kind := range []string{"duplicate", "missing", "wrong_revision", "wrong_doc", "journal", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := testJournal(t)
			provider := newTestDocProvider()
			request := PatchRequest{DocID: "doc_100", SectionID: "sec_summary", ExpectedRevision: "rev-1", Content: "new"}
			switch kind {
			case "duplicate":
				provider.outline = append(provider.outline, provider.outline[0])
			case "missing":
				request.SectionID = "missing"
			case "wrong_revision":
				request.ExpectedRevision = "rev-0"
			case "wrong_doc":
				provider.meta.DocID = "other"
			case "journal":
				if err := os.WriteFile(root, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(t.TempDir(), root); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := New(config.Default(), provider, nil).Patch(context.Background(), request); err == nil || len(provider.patched) != 0 {
				t.Fatalf("unsafe patch accepted: %v", err)
			}
		})
	}
}

func TestCommandSnapshotValidation(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	provider := NewCommandDocProvider(config.CommandProviderConfig{Command: os.Args[0], Args: []string{"-test.run=^TestOfflineDocCommand$"}})
	t.Setenv("DOC_PROVIDER_TEST", "1")
	for _, mode := range []string{"ok", "truncated", "wrong_size", "missing_complete", "wrong_id", "wrong_revision", "duplicate"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("DOC_PROVIDER_CASE", mode)
			snap, err := provider.snapshot(context.Background(), "doc", "block", "1")
			if mode == "ok" {
				if err != nil || snap.Content != "text" || len(snap.Blocks) == 0 {
					t.Fatalf("valid snapshot rejected: %+v %v", snap, err)
				}
			} else if err == nil || snap.Content != "" {
				t.Fatalf("accepted invalid snapshot: %+v", snap)
			}
		})
	}
	for _, mode := range []string{"ok", "truncated"} {
		t.Setenv("DOC_PROVIDER_CASE", mode)
		outline, err := provider.Outline(context.Background(), "doc")
		if mode == "ok" && (err != nil || len(outline) != 1 || outline[0].SectionID != "block") ||
			mode == "truncated" && !errors.Is(err, errIncomplete) {
			t.Fatalf("outline validation failed: %s %v %v", mode, outline, err)
		}
	}
	request := PatchRequest{DocID: "doc", SectionID: "block", ExpectedRevision: "1", Mode: "replace", Content: "edit"}
	if _, err := provider.Patch(context.Background(), request); err == nil {
		t.Fatal("missing operation ID accepted")
	}
	request.OperationID = "test-operation"
	request.BeforeBlocks = json.RawMessage(`[{"block_id":"block"}]`)
	for _, mode := range []string{"ok", "wrong_ack"} {
		t.Setenv("DOC_PROVIDER_CASE", mode)
		result, err := provider.Patch(context.Background(), request)
		if mode == "ok" && (err != nil || !result.Applied || result.Revision != "2") ||
			mode == "wrong_ack" && err == nil {
			t.Fatalf("command acknowledgement check failed: %s %+v %v", mode, result, err)
		}
	}
}

func TestCommandBatchSnapshotAndFallback(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("DOC_PROVIDER_TEST", "1")
	provider := NewCommandDocProvider(config.CommandProviderConfig{Command: os.Args[0], Args: []string{"-test.run=^TestOfflineDocCommand$"}})
	t.Setenv("DOC_PROVIDER_CASE", "batch_ok")
	all, err := provider.snapshotAll(context.Background(), "doc", "1")
	if err != nil || len(all) != 1 || all["block"].Content != "text" {
		t.Fatalf("batch snapshot rejected: %v %v", all, err)
	}
	if _, err := provider.snapshotAll(context.Background(), "doc", "2"); !errors.Is(err, errBaseChanged) {
		t.Fatalf("batch at another revision accepted: %v", err)
	}
	t.Setenv("DOC_PROVIDER_CASE", "ok")
	if _, err := provider.snapshotAll(context.Background(), "doc", "1"); !errors.Is(err, errBatchUnsupported) || !provider.noBatch.Load() {
		t.Fatalf("unsupported batch must be remembered: %v", err)
	}
	// Reads fall back to the existing per-section protocol.
	kernel := New(config.Default(), provider, nil)
	reads := kernel.reads("doc", "1")
	snap, err := reads.snapshot(context.Background(), "block")
	if err != nil || snap.Content != "text" {
		t.Fatalf("per-section fallback failed: %+v %v", snap, err)
	}
}

func TestOfflineDocCommand(t *testing.T) {
	if os.Getenv("DOC_PROVIDER_TEST") != "1" {
		return
	}
	var req struct {
		Action string         `json:"action"`
		Params map[string]any `json:"params"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil || req.Params["doc_id"] != "doc" {
		os.Exit(2)
	}
	if req.Action == "doc_outline" {
		data := map[string]any{
			"doc_id": "doc", "complete": true, "truncated": os.Getenv("DOC_PROVIDER_CASE") == "truncated",
			"outline": []OutlineNode{{SectionID: "block", Level: 1}},
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "data": data})
		os.Exit(0)
	}
	if req.Action == "doc_read_snapshot" {
		if os.Getenv("DOC_PROVIDER_CASE") != "batch_ok" {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "error_code": "UNSUPPORTED_ACTION", "error": "unsupported"})
			os.Exit(1)
		}
		section := map[string]any{"doc_id": "doc", "section_id": "block", "revision": "1", "content": "text",
			"source_bytes": 4, "complete": true, "blocks": []any{map[string]string{"block_id": "block"}}}
		data := map[string]any{"doc_id": "doc", "revision": req.Params["expected_revision"], "complete": true, "sections": []any{section}}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "data": data})
		os.Exit(0)
	}
	if req.Params["expected_revision"] != "1" || req.Params["section_id"] != "block" {
		os.Exit(2)
	}
	if req.Action == "doc_patch" {
		if req.Params["operation_id"] != "test-operation" || req.Params["mode"] != "replace" || req.Params["content"] != "edit" {
			os.Exit(2)
		}
		blocks, _ := json.Marshal(req.Params["before_blocks"])
		if string(blocks) != `[{"block_id":"block"}]` {
			os.Exit(2)
		}
		result := PatchResult{DocID: "doc", SectionID: "block", Revision: "2", Applied: true, OperationID: req.Params["operation_id"].(string)}
		if os.Getenv("DOC_PROVIDER_CASE") == "wrong_ack" {
			result.OperationID = "another-operation"
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "data": result})
		os.Exit(0)
	}
	if req.Action != "doc_read_section" {
		os.Exit(2)
	}
	block := map[string]string{"block_id": "block"}
	data := map[string]any{
		"doc_id": "doc", "section_id": "block", "revision": "1", "content": "text",
		"source_bytes": 4, "complete": true, "blocks": []any{block},
	}
	switch os.Getenv("DOC_PROVIDER_CASE") {
	case "truncated":
		data["truncated"] = true
	case "wrong_size":
		data["source_bytes"] = 20000
	case "missing_complete":
		delete(data, "complete")
	case "wrong_id":
		block["block_id"] = "another"
	case "wrong_revision":
		data["revision"] = "2"
	case "duplicate":
		data["blocks"] = []any{block, block}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "data": data})
	os.Exit(0)
}
