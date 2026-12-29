package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// TestIssue20OperationConflictForcesWriteUnknown verifies that DOC_OPERATION_CONFLICT
// ALWAYS fails closed as write_unknown=true + reconcile_required=true (never
// uncertain=false or DOC_PATCH_REJECTED), regardless of whether it arrives via
// PatchResult{Uncertain:false} or an envelope error, and that applied_count
// only counts previously acknowledged sections.
func TestIssue20OperationConflictForcesWriteUnknown(t *testing.T) {
	t.Run("first section PatchResult uncertain=false still forces write_unknown", func(t *testing.T) {
		prov := newCASDoc()
		prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
			return PatchResult{
				DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
				Applied: false, Uncertain: false, ErrorCode: CodeOperationConflict,
			}, true
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# 背景\n更新 A",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) {
			t.Fatalf("want *DocCommitError, got %T %v", err, err)
		}
		if !res.ReconcileRequired || !res.WriteUnknown || res.CommitCode != CodeWriteUncertain || len(res.ChangedSections) != 0 {
			t.Fatalf("DOC_OPERATION_CONFLICT must force write_unknown=true & reconcile_required=true with 0 applied: %+v", res)
		}
		if ce.Code != CodeWriteUncertain || !ce.Uncertain || ce.ProviderCode != CodeOperationConflict {
			t.Fatalf("unexpected DocCommitError: %+v", ce)
		}
		details := ce.L1ErrorDetails()
		if details["code"] != CodeWriteUncertain || details["uncertain"] != true || details["provider_code"] != CodeOperationConflict {
			t.Fatalf("unexpected L1 details: %+v", details)
		}
	})

	t.Run("second section conflict keeps applied_count=1 and forces write_unknown", func(t *testing.T) {
		prov := newCASDoc()
		prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
			if req.SectionID == "sec_b" {
				return PatchResult{
					DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
					Applied: false, Uncertain: false, ErrorCode: CodeOperationConflict,
				}, true
			}
			return PatchResult{}, false
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# 背景\n已确认 A",
			"sec_b": "## 明细\n冲突 B",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) {
			t.Fatalf("want *DocCommitError, got %T %v", err, err)
		}
		if !res.ReconcileRequired || !res.WriteUnknown || res.CommitCode != CodeWriteUncertain {
			t.Fatalf("expected reconcile + write_unknown: %+v", res)
		}
		if len(res.ChangedSections) != 1 || res.ChangedSections[0] != "sec_a" {
			t.Fatalf("applied_count must count only acknowledged section sec_a, got %v", res.ChangedSections)
		}
		if ce.ProviderCode != CodeOperationConflict || !ce.Partial || !ce.Uncertain {
			t.Fatalf("unexpected DocCommitError: %+v", ce)
		}
	})

	t.Run("Kernel.Patch revision_checked refuses to downgrade DOC_OPERATION_CONFLICT to draft", func(t *testing.T) {
		root := testJournal(t)
		provider := newCheckedDoc()
		provider.onSubmit = func(PatchRequest) {}
		// Wrap provider to return DraftOnly=true, Uncertain=false, ErrorCode=DOC_OPERATION_CONFLICT.
		conflictProv := &opConflictCheckedDoc{checkedDoc: provider}
		res, err := New(config.Default(), conflictProv, nil).Patch(context.Background(), checkedRequest())
		op := loadOperation(t, root)
		if err == nil || res.Applied || res.DraftOnly || !res.Uncertain || op.State != "uncertain" || !strings.Contains(err.Error(), CodeWriteUncertain) {
			t.Fatalf("DOC_OPERATION_CONFLICT must never downgrade to draft: res=%+v op=%+v err=%v", res, op, err)
		}
	})
}

type opConflictCheckedDoc struct{ *checkedDoc }

func (d *opConflictCheckedDoc) Patch(_ context.Context, req PatchRequest) (PatchResult, error) {
	return PatchResult{
		DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
		Applied: false, DraftOnly: true, Uncertain: false, ErrorCode: CodeOperationConflict,
	}, nil
}

type draftUnsupportedCheckedDoc struct{ *checkedDoc }

func (d *draftUnsupportedCheckedDoc) Patch(_ context.Context, req PatchRequest) (PatchResult, error) {
	return PatchResult{
		DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
		Applied: false, DraftOnly: true, Uncertain: false, ErrorCode: CodeBlockUnsupported,
	}, nil
}

// TestIssue20WriteDisabledDeterministicZeroWrite verifies standardized
// DOC_WRITE_DISABLED semantics across PatchResult, envelope errors,
// CommitWorkspaceUpdates, Kernel.Patch, and L1 whitelist passthrough.
func TestIssue20WriteDisabledDeterministicZeroWrite(t *testing.T) {
	t.Run("zero-write workspace commit via PatchResult preserves DOC_WRITE_DISABLED without reconcile", func(t *testing.T) {
		prov := newCASDoc()
		prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
			return PatchResult{
				DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
				Applied: false, Uncertain: false, ErrorCode: CodeWriteDisabled,
			}, true
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# 背景\n更新 A",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) {
			t.Fatalf("want *DocCommitError, got %T %v", err, err)
		}
		if res.ReconcileRequired || res.WriteUnknown || res.FailureStage != "write_disabled" || res.CommitCode != CodeWriteDisabled || len(res.ChangedSections) != 0 {
			t.Fatalf("DOC_WRITE_DISABLED must be deterministic zero-write without reconcile: %+v", res)
		}
		if ce.Code != CodeWriteDisabled || ce.Uncertain || ce.Partial || ce.ProviderCode != CodeWriteDisabled {
			t.Fatalf("unexpected DocCommitError: %+v", ce)
		}
		details := ce.L1ErrorDetails()
		if details["code"] != CodeWriteDisabled || details["error_code"] != CodeWriteDisabled || details["provider_code"] != CodeWriteDisabled || details["recoverable"] != false {
			t.Fatalf("DOC_WRITE_DISABLED must pass L1 sanitizer intact: %+v", details)
		}
	})

	t.Run("zero-write workspace commit via CommandDocProvider envelope error", func(t *testing.T) {
		t.Setenv("GORACE", "atexit_sleep_ms=0")
		t.Setenv("ISSUE20_CMD_TEST", "1")
		t.Setenv("ISSUE20_CMD_MODE", "write_disabled_envelope")
		prov := NewCommandDocProvider(config.CommandProviderConfig{
			Command: os.Args[0],
			Args:    []string{"-test.run=^TestIssue20HelperCommand$"},
		})
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), "doc_i20")
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.CommitWorkspaceUpdates(context.Background(), "doc_i20", snap, map[string]string{
			"sec_a": "# A\nnew",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) || ce.Code != CodeWriteDisabled {
			t.Fatalf("want DOC_WRITE_DISABLED DocCommitError, got res=%+v err=%v", res, err)
		}
		if res.ReconcileRequired || res.WriteUnknown || res.CommitCode != CodeWriteDisabled {
			t.Fatalf("must be deterministic zero-write: %+v", res)
		}
	})

	t.Run("mid-commit policy flip to DOC_WRITE_DISABLED requires reconcile with WriteUnknown=false", func(t *testing.T) {
		prov := newCASDoc()
		prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
			if req.SectionID == "sec_b" {
				return PatchResult{
					DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
					Applied: false, Uncertain: false, ErrorCode: CodeWriteDisabled,
				}, true
			}
			return PatchResult{}, false
		}
		k := New(config.Default(), prov, nil)
		snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# 背景\n已写 A",
			"sec_b": "## 明细\n被禁用 B",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) {
			t.Fatalf("want *DocCommitError, got %v", err)
		}
		if !res.ReconcileRequired || res.WriteUnknown || res.CommitCode != CodePartialCommit || len(res.ChangedSections) != 1 || res.ChangedSections[0] != "sec_a" {
			t.Fatalf("expected deterministic partial commit with WriteUnknown=false: %+v", res)
		}
		if ce.Code != CodePartialCommit || ce.Uncertain || ce.ProviderCode != CodeWriteDisabled {
			t.Fatalf("unexpected DocCommitError: %+v", ce)
		}
	})

	t.Run("Kernel.Patch first-step DOC_WRITE_DISABLED is deterministic zero-write", func(t *testing.T) {
		root := testJournal(t)
		prov := newCASDoc()
		prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
			return PatchResult{
				DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
				Applied: false, Uncertain: false, ErrorCode: CodeWriteDisabled,
			}, true
		}
		res, err := New(config.Default(), prov, nil).Patch(context.Background(), PatchRequest{
			DocID: prov.docID, SectionID: "sec_a", ExpectedRevision: "1", Mode: "replace", Content: "new",
		})
		op := loadOperation(t, root)
		if err == nil || res.Applied || res.Uncertain || res.DraftOnly || res.ErrorCode != CodeWriteDisabled || op.State != "rejected" {
			t.Fatalf("expected deterministic zero-write DOC_WRITE_DISABLED: res=%+v op=%+v err=%v", res, op, err)
		}
	})
}

// TestIssue20TriStateCanPatchAndNoSubtreeInheritance tests tri-state can_patch
// (nil/true/false), backward compatibility for omitted can_patch, non-inheritance
// across subtrees, and pre-first-write refresh recheck.
func TestIssue20TriStateCanPatchAndNoSubtreeInheritance(t *testing.T) {
	t.Run("tri-state propagation, no subtree inheritance, and validateUpdates/Preview rejection", func(t *testing.T) {
		prov := &triStateDoc{
			docID: "doc_tri", revision: 1,
			nodes: []OutlineNode{
				{SectionID: "sec_rich_parent", Level: 1, Heading: "Rich Parent"},
				{SectionID: "sec_editable_child", Level: 2, Heading: "Editable Child"},
				{SectionID: "sec_legacy_nil", Level: 1, Heading: "Legacy Unknown"},
				{SectionID: "sec_explicit_true", Level: 1, Heading: "Explicit True"},
			},
			bodies: map[string]string{
				"sec_rich_parent":    "# Rich Parent\nrich",
				"sec_editable_child": "## Editable Child\nold child",
				"sec_legacy_nil":     "# Legacy Unknown\nold legacy",
				"sec_explicit_true":  "# Explicit True\nold true",
			},
			canPatch: map[string]*bool{
				"sec_rich_parent":    boolPtr(false),
				"sec_editable_child": boolPtr(true),
				"sec_legacy_nil":     nil, // omitted by legacy adapter
				"sec_explicit_true":  boolPtr(true),
			},
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		if !canPatchExplicitFalse(snap.Sections[0].CanPatch) {
			t.Fatalf("expected explicit false on sec_rich_parent, got %v", snap.Sections[0].CanPatch)
		}
		if !canPatchExplicitTrue(snap.Sections[1].CanPatch) {
			t.Fatalf("expected explicit true on sec_editable_child, got %v", snap.Sections[1].CanPatch)
		}
		if snap.Sections[2].CanPatch != nil {
			t.Fatalf("expected nil (unknown) on sec_legacy_nil, got %v", *snap.Sections[2].CanPatch)
		}

		// WithEffectiveProtection must NOT inherit can_patch: false to child.
		eff := snap.WithEffectiveProtection()
		if eff.Sections[1].Protected || canPatchExplicitFalse(eff.Sections[1].CanPatch) {
			t.Fatalf("can_patch: false must NOT inherit to child: %+v", eff.Sections[1])
		}

		// Editing explicit can_patch: false fails in PreviewWorkspaceUpdates with DOC_BLOCK_UNSUPPORTED.
		if _, err := k.PreviewWorkspaceUpdates(context.Background(), snap, map[string]string{
			"sec_rich_parent": "# Rich Parent\noverwrite",
		}, 0); err == nil || !strings.HasPrefix(err.Error(), CodeBlockUnsupported) {
			t.Fatalf("expected DOC_BLOCK_UNSUPPORTED for can_patch:false, got %v", err)
		}

		// Editing child of can_patch:false parent AND legacy nil section both succeed.
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_editable_child": "## Editable Child\nnew child",
			"sec_legacy_nil":     "# Legacy Unknown\nnew legacy",
		}, 0)
		if err != nil || !res.Passed || len(res.ChangedSections) != 2 {
			t.Fatalf("child of can_patch:false and nil can_patch must commit cleanly: res=%+v err=%v", res, err)
		}
	})

	t.Run("pre-first-write refresh detects live can_patch flip to false even when revision is unchanged", func(t *testing.T) {
		prov := &triStateDoc{
			docID: "doc_flip", revision: 1,
			nodes: []OutlineNode{{SectionID: "sec_a", Level: 1, Heading: "A"}},
			bodies: map[string]string{
				"sec_a": "# A\nold",
			},
			canPatch: map[string]*bool{
				"sec_a": boolPtr(true),
			},
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		// Flip can_patch to false before commit without changing revision.
		prov.mu.Lock()
		prov.canPatch["sec_a"] = boolPtr(false)
		prov.mu.Unlock()

		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# A\nnew",
		}, 0)
		var ce *DocCommitError
		if !errors.As(err, &ce) || ce.Code != CodeBlockUnsupported {
			t.Fatalf("expected DOC_BLOCK_UNSUPPORTED from pre-first-write refresh, got res=%+v err=%v", res, err)
		}
		if prov.patches.Load() != 0 || res.ReconcileRequired || res.WriteUnknown {
			t.Fatalf("must refuse before any Patch call: patches=%d res=%+v", prov.patches.Load(), res)
		}
	})

	t.Run("Kernel.Patch revision_checked preserves draft-only on DraftOnly DOC_BLOCK_UNSUPPORTED", func(t *testing.T) {
		root := testJournal(t)
		prov := &draftUnsupportedCheckedDoc{checkedDoc: newCheckedDoc()}
		res, err := New(config.Default(), prov, nil).Patch(context.Background(), checkedRequest())
		op := loadOperation(t, root)
		if err != nil || res.Applied || !res.DraftOnly || res.Uncertain || op.State != "draft" || len(op.Codes) < 2 || op.Codes[1] != CodeBlockUnsupported {
			t.Fatalf("revision_checked DraftOnly DOC_BLOCK_UNSUPPORTED must stay draft: res=%+v op=%+v err=%v", res, op, err)
		}
	})

	t.Run("Kernel.Patch conditional_write refuses explicit can_patch=false as deterministic zero-write", func(t *testing.T) {
		testJournal(t)
		prov := &triStateDoc{
			docID: "doc_kp", revision: 1,
			nodes:    []OutlineNode{{SectionID: "sec_rich", Level: 1, Heading: "Rich"}},
			bodies:   map[string]string{"sec_rich": "# Rich\nold"},
			canPatch: map[string]*bool{"sec_rich": boolPtr(false)},
		}
		res, err := New(config.Default(), prov, nil).Patch(context.Background(), PatchRequest{
			DocID: prov.docID, SectionID: "sec_rich", ExpectedRevision: "1", Mode: "replace", Content: "new",
		})
		if !errors.Is(err, errBlockUnsupported) || res.Applied || res.Uncertain || res.ErrorCode != CodeBlockUnsupported || prov.patches.Load() != 0 {
			t.Fatalf("Kernel.Patch conditional_write must refuse can_patch:false deterministically: res=%+v err=%v patches=%d", res, err, prov.patches.Load())
		}
	})

	t.Run("already-committed section becoming can_patch=false does not break subsequent rebase", func(t *testing.T) {
		prov := &triStateDoc{
			docID: "doc_rebase_cp", revision: 1,
			nodes: []OutlineNode{
				{SectionID: "sec_a", Level: 1, Heading: "A"},
				{SectionID: "sec_b", Level: 1, Heading: "B"},
				{SectionID: "sec_other", Level: 1, Heading: "Other"},
			},
			bodies: map[string]string{
				"sec_a":     "# A\nold A",
				"sec_b":     "# B\nold B",
				"sec_other": "# Other\nold O",
			},
			canPatch: map[string]*bool{
				"sec_a":     boolPtr(true),
				"sec_b":     boolPtr(true),
				"sec_other": boolPtr(true),
			},
			onAfterPatch: func(d *triStateDoc, req PatchRequest) {
				if req.SectionID == "sec_a" {
					// sec_a is now rich/non-patchable after its own write.
					d.canPatch["sec_a"] = boolPtr(false)
				}
			},
			onMeta: func(d *triStateDoc) {
				// After sec_a has been patched and read back (patches == 1),
				// simulate an unrelated edit bumping the revision before sec_b.
				if d.patches.Load() == 1 && !d.bumpedOnce {
					d.bumpedOnce = true
					d.bodies["sec_other"] = "# Other\nunrelated edit"
					d.revision++
				}
			},
		}
		k := New(config.Default(), prov, nil)
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
			"sec_a": "# A\nnew A",
			"sec_b": "# B\nnew B",
		}, 0)
		if err != nil || !res.Passed || len(res.ChangedSections) != 2 || res.RevisionRefreshes != 1 {
			t.Fatalf("already-committed sec_a turning can_patch=false must not fail sec_b rebase: res=%+v err=%v", res, err)
		}
	})
}

type triStateDoc struct {
	mu           sync.Mutex
	docID        string
	revision     int
	nodes        []OutlineNode
	bodies       map[string]string
	canPatch     map[string]*bool
	patches      atomic.Int32
	bumpedOnce   bool
	onAfterPatch func(d *triStateDoc, req PatchRequest)
	onMeta       func(d *triStateDoc)
}

func (d *triStateDoc) Meta(_ context.Context, docID string) (DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.onMeta != nil {
		d.onMeta(d)
	}
	return DocMeta{DocID: d.docID, Title: "TriState", DocType: "docx", Revision: strconv.Itoa(d.revision), ConditionalWrite: true}, nil
}

func (d *triStateDoc) Outline(context.Context, string) ([]OutlineNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]OutlineNode, len(d.nodes))
	copy(out, d.nodes)
	return out, nil
}

func (d *triStateDoc) ReadSection(_ context.Context, _, sid string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	body, ok := d.bodies[sid]
	if !ok {
		return "", errors.New("DOC_SECTION_NOT_FOUND")
	}
	return body, nil
}

func (d *triStateDoc) snapshot(_ context.Context, docID, sid, revision string) (sectionSnapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	body, ok := d.bodies[sid]
	if !ok {
		return sectionSnapshot{}, errIdentity
	}
	if revision != "" && revision != strconv.Itoa(d.revision) {
		return sectionSnapshot{}, errBaseChanged
	}
	size := len(body)
	blocks, _ := json.Marshal([]map[string]string{{"block_id": sid}})
	return sectionSnapshot{
		DocID: docID, SectionID: sid, Revision: strconv.Itoa(d.revision),
		Content: body, Blocks: blocks, Complete: true, SourceBytes: &size,
		CanPatch: cloneBoolPtr(d.canPatch[sid]),
	}, nil
}

func (d *triStateDoc) Patch(_ context.Context, req PatchRequest) (PatchResult, error) {
	d.patches.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.ExpectedRevision != strconv.Itoa(d.revision) {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, ErrorCode: CodeBaseChanged}, nil
	}
	if canPatchExplicitFalse(d.canPatch[req.SectionID]) {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, ErrorCode: CodeBlockUnsupported}, nil
	}
	d.bodies[req.SectionID] = req.Content
	d.revision++
	res := PatchResult{
		DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
		Applied: true, Revision: strconv.Itoa(d.revision),
	}
	if d.onAfterPatch != nil {
		d.onAfterPatch(d, req)
	}
	return res, nil
}

// TestIssue20SnapshotAllTruncationFailClosedAndReadCalls verifies:
// - outer truncated:true (even with complete:true) fails closed and discards batch sections
// - <excerpt> / pagination placeholders fail closed across outline, section, snapshot
// - only UNSUPPORTED_ACTION / UNSUPPORTED_OP permanently negative-cache noBatch
// - incomplete batch (missing section) discards all batch sections in both readPinned and docReads
// - ProviderReadCalls is unified across readPinned and docReads
func TestIssue20SnapshotAllTruncationFailClosedAndReadCalls(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("ISSUE20_CMD_TEST", "1")

	newProv := func(mode string) *CommandDocProvider {
		t.Setenv("ISSUE20_CMD_MODE", mode)
		return NewCommandDocProvider(config.CommandProviderConfig{
			Command: os.Args[0],
			Args:    []string{"-test.run=^TestIssue20HelperCommand$"},
		})
	}

	t.Run("batch outer complete=true truncated=true rejected and not permanently cached", func(t *testing.T) {
		prov := newProv("batch_complete_truncated")
		if _, err := prov.snapshotAll(context.Background(), "doc_i20", "1"); !errors.Is(err, errIncomplete) {
			t.Fatalf("expected errIncomplete, got %v", err)
		}
		if prov.noBatch.Load() {
			t.Fatal("truncated batch must NOT permanently set noBatch")
		}
	})

	t.Run("batch transient error not permanently cached", func(t *testing.T) {
		prov := newProv("batch_transient")
		if _, err := prov.snapshotAll(context.Background(), "doc_i20", "1"); err == nil {
			t.Fatal("expected transient batch error")
		}
		if prov.noBatch.Load() {
			t.Fatal("transient error must NOT permanently set noBatch")
		}
	})

	t.Run("UNSUPPORTED_OP permanently caches noBatch", func(t *testing.T) {
		prov := newProv("batch_unsupported_op")
		if _, err := prov.snapshotAll(context.Background(), "doc_i20", "1"); !errors.Is(err, errBatchUnsupported) {
			t.Fatalf("expected errBatchUnsupported, got %v", err)
		}
		if !prov.noBatch.Load() {
			t.Fatal("UNSUPPORTED_OP must permanently set noBatch")
		}
	})

	t.Run("excerpt and pagination placeholders rejected in outline, section, and batch", func(t *testing.T) {
		for _, mode := range []string{"section_excerpt", "section_has_more", "section_next_page_token", "section_complete_truncated"} {
			t.Run(mode, func(t *testing.T) {
				prov := newProv(mode)
				if _, err := prov.snapshot(context.Background(), "doc_i20", "sec_a", "1"); !errors.Is(err, errIncomplete) {
					t.Fatalf("%s: expected errIncomplete, got %v", mode, err)
				}
			})
		}
		for _, mode := range []string{"outline_excerpt", "outline_has_more", "outline_complete_truncated"} {
			t.Run(mode, func(t *testing.T) {
				prov := newProv(mode)
				if _, err := prov.outlineAt(context.Background(), "doc_i20", "1"); !errors.Is(err, errIncomplete) {
					t.Fatalf("%s: expected errIncomplete, got %v", mode, err)
				}
			})
		}
	})

	t.Run("docReads discards partial batch and unifies ProviderReadCalls", func(t *testing.T) {
		// Full batch: 1 unified ProviderReadCalls count across all sections.
		fullProv := newProv("batch_ok")
		kFull := New(config.Default(), fullProv, nil)
		readsFull := kFull.reads("doc_i20", "1", "sec_a", "sec_b")
		s1, err := readsFull.snapshot(context.Background(), "sec_a")
		if err != nil || s1.Content != "# A\nbody A" {
			t.Fatalf("sec_a failed: %+v %v", s1, err)
		}
		s2, err := readsFull.snapshot(context.Background(), "sec_b")
		if err != nil || s2.Content != "# B\nbody B" {
			t.Fatalf("sec_b failed: %+v %v", s2, err)
		}
		if got := kFull.ProviderReadCalls(); got != 1 {
			t.Fatalf("expected unified ProviderReadCalls=1 for full batch via docReads, got %d", got)
		}

		// Partial batch (missing sec_b): batch discarded whole; sec_a and sec_b both fall back to per-section reads!
		partProv := newProv("batch_missing_sec_b")
		kPart := New(config.Default(), partProv, nil)
		readsPart := kPart.reads("doc_i20", "1", "sec_a", "sec_b")
		p1, err := readsPart.snapshot(context.Background(), "sec_a")
		if err != nil || p1.Content != "# A\nper-section A" {
			t.Fatalf("partial batch sec_a must NOT reuse half-baked batch content, got %+v %v", p1, err)
		}
		p2, err := readsPart.snapshot(context.Background(), "sec_b")
		if err != nil || p2.Content != "# B\nbody B" {
			t.Fatalf("partial batch sec_b fallback failed: %+v %v", p2, err)
		}
		// 1 batch attempt + 2 per-section reads = 3.
		if got := kPart.ProviderReadCalls(); got != 3 {
			t.Fatalf("expected unified ProviderReadCalls=3 (1 batch + 2 fallback), got %d", got)
		}
	})

	t.Run("readOrdered and readPinned fail closed on cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := readOrdered(ctx, []string{"s1", "s2"}, 2, nil, func(_ context.Context, id string) (string, error) {
			return id, nil
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("readOrdered with cancelled ctx must return context.Canceled, got %v", err)
		}
		prov := newCASDoc()
		k := New(config.Default(), prov, nil)
		if _, err := k.readPinned(ctx, prov.docID, "1", []string{"sec_a"}, 2); !errors.Is(err, context.Canceled) {
			t.Fatalf("readPinned with cancelled ctx must return context.Canceled, got %v", err)
		}
	})
}

// TestIssue20ConfiguredProtectedSectionsUnionAndFailClosed verifies narrow
// Option B: union with provider protection, subtree inheritance, no override of
// provider protection, and fail-closed when a configured ID is missing.
func TestIssue20ConfiguredProtectedSectionsUnionAndFailClosed(t *testing.T) {
	t.Run("union with provider protection and subtree inheritance", func(t *testing.T) {
		cfg := config.Default()
		cfg.Domains.ControlledDocs = []string{"doc_cas"}
		cfg.Domains.DocProtectedSections = map[string][]string{
			"doc_cas": {"sec_a"}, // sec_b is level 2 child of sec_a!
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatal(err)
		}
		prov := newCASDoc()
		k := New(cfg, prov, nil)

		// Outline marks both provider-protected sec_prot AND config-protected sec_a.
		outline, err := k.Outline(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		if !outline[0].Protected || outline[1].Protected || !outline[2].Protected {
			t.Fatalf("unexpected raw outline protection union: %+v", outline)
		}

		// Skeleton marks sec_a, descendant sec_b, and provider sec_prot all ReadOnly.
		skel, _, err := k.Skeleton(context.Background(), prov.docID, false)
		if err != nil {
			t.Fatal(err)
		}
		if !skel[0].ReadOnly || !skel[1].ReadOnly || !skel[2].ReadOnly {
			t.Fatalf("expected sec_a, child sec_b, and provider sec_prot all ReadOnly: %+v", skel)
		}

		// ExportWorkspace + PreviewWorkspaceUpdates + CommitWorkspaceUpdates refuse
		// writes to sec_a (direct) AND sec_b (subtree descendant) AND sec_prot (provider).
		snap, err := k.ExportWorkspace(context.Background(), prov.docID)
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"sec_a", "sec_b", "sec_prot"} {
			if _, err := k.PreviewWorkspaceUpdates(context.Background(), snap, map[string]string{target: "tamper"}, 0); err == nil || !strings.HasPrefix(err.Error(), "DOC_PROTECTED_SECTION_DENIED") {
				t.Fatalf("expected DOC_PROTECTED_SECTION_DENIED for %s, got %v", target, err)
			}
			if _, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{target: "tamper"}, 0); err == nil || !strings.HasPrefix(err.Error(), "DOC_PROTECTED_SECTION_DENIED") {
				t.Fatalf("commit must refuse protected target %s, got %v", target, err)
			}
		}

		// Kernel.Patch also refuses child sec_b via subtree protection.
		if _, err := k.Patch(context.Background(), PatchRequest{
			DocID: prov.docID, SectionID: "sec_b", ExpectedRevision: "1", Mode: "replace", Content: "tamper",
		}); !errors.Is(err, errProtected) {
			t.Fatalf("Kernel.Patch must refuse descendant of config-protected section, got %v", err)
		}
	})

	t.Run("missing configured section ID fails closed across Outline, Export, Preview, Commit, and Patch", func(t *testing.T) {
		cfg := config.Default()
		cfg.Domains.ControlledDocs = []string{"doc_cas"}
		cfg.Domains.DocProtectedSections = map[string][]string{
			"doc_cas": {"sec_nonexistent"},
		}
		if err := cfg.NormalizeAndValidate(); err != nil {
			t.Fatal(err)
		}
		prov := newCASDoc()
		k := New(cfg, prov, nil)

		if _, err := k.Outline(context.Background(), prov.docID); !errors.Is(err, errProtectedSectionMissing) {
			t.Fatalf("Outline must fail closed on missing configured protected ID, got %v", err)
		}
		if _, err := k.ExportWorkspace(context.Background(), prov.docID); !errors.Is(err, errProtectedSectionMissing) {
			t.Fatalf("ExportWorkspace must fail closed on missing configured protected ID, got %v", err)
		}
		if _, err := k.Patch(context.Background(), PatchRequest{
			DocID: prov.docID, SectionID: "sec_a", ExpectedRevision: "1", Mode: "replace", Content: "edit",
		}); !errors.Is(err, errProtectedSectionMissing) {
			t.Fatalf("Patch must fail closed on missing configured protected ID, got %v", err)
		}
		manualSnap := WorkspaceSnapshot{
			DocID: prov.docID, Revision: "1",
			Sections: []WorkspaceSection{{SectionID: "sec_a", Level: 1, Heading: "A", Content: "old"}},
		}
		if _, err := k.PreviewWorkspaceUpdates(context.Background(), manualSnap, map[string]string{"sec_a": "new"}, 0); !errors.Is(err, errProtectedSectionMissing) {
			t.Fatalf("PreviewWorkspaceUpdates must fail closed on missing configured protected ID, got %v", err)
		}
		if _, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, manualSnap, map[string]string{"sec_a": "new"}, 0); !errors.Is(err, errProtectedSectionMissing) {
			t.Fatalf("CommitWorkspaceUpdates must fail closed on missing configured protected ID, got %v", err)
		}
		if len(prov.requests) != 0 {
			t.Fatalf("must send zero patches when configured protected ID is missing, sent %d", len(prov.requests))
		}
	})
}

func TestIssue20HelperCommand(t *testing.T) {
	if os.Getenv("ISSUE20_CMD_TEST") != "1" {
		return
	}
	var req struct {
		Action string         `json:"action"`
		Params map[string]any `json:"params"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		os.Exit(2)
	}
	mode := os.Getenv("ISSUE20_CMD_MODE")
	reply := func(v any) {
		_ = json.NewEncoder(os.Stdout).Encode(v)
		os.Exit(0)
	}
	sec := func(id, content string) map[string]any {
		return map[string]any{
			"doc_id": "doc_i20", "section_id": id, "revision": "1",
			"content": content, "source_bytes": len(content), "complete": true, "truncated": false,
			"blocks": []any{map[string]string{"block_id": id}},
		}
	}
	switch req.Action {
	case "doc_meta":
		reply(map[string]any{"ok": true, "data": map[string]any{
			"doc_id": "doc_i20", "title": "Issue20", "doc_type": "docx",
			"revision": "1", "conditional_write": true,
		}})
	case "doc_outline":
		data := map[string]any{
			"doc_id": "doc_i20", "revision": "1", "complete": true, "truncated": false,
			"outline": []OutlineNode{
				{SectionID: "sec_a", Level: 1, Heading: "A"},
				{SectionID: "sec_b", Level: 1, Heading: "B"},
			},
		}
		switch mode {
		case "outline_excerpt":
			data["outline"] = []OutlineNode{{SectionID: "sec_a", Level: 1, Heading: "<excerpt>A</excerpt>"}}
		case "outline_has_more":
			data["has_more"] = true
		case "outline_complete_truncated":
			data["complete"] = true
			data["truncated"] = true
		}
		reply(map[string]any{"ok": true, "data": data})
	case "doc_read_snapshot":
		switch mode {
		case "batch_complete_truncated":
			reply(map[string]any{"ok": true, "data": map[string]any{
				"doc_id": "doc_i20", "revision": "1", "complete": true, "truncated": true,
				"sections": []any{sec("sec_a", "# A\nbody A")},
			}})
		case "batch_transient":
			reply(map[string]any{"ok": false, "error_code": "DOC_PROVIDER_FAILED", "error": "temporary timeout"})
		case "batch_unsupported_op":
			reply(map[string]any{"ok": false, "error_code": "UNSUPPORTED_OP", "error": "unsupported"})
		case "batch_ok":
			reply(map[string]any{"ok": true, "data": map[string]any{
				"doc_id": "doc_i20", "revision": "1", "complete": true, "truncated": false,
				"sections": []any{sec("sec_a", "# A\nbody A"), sec("sec_b", "# B\nbody B")},
			}})
		case "batch_missing_sec_b":
			// Deliberately return different content for sec_a in batch vs per-section to prove
			// the partial batch is discarded whole rather than reusing sec_a!
			reply(map[string]any{"ok": true, "data": map[string]any{
				"doc_id": "doc_i20", "revision": "1", "complete": true, "truncated": false,
				"sections": []any{sec("sec_a", "# A\nstale-batch-A")},
			}})
		default:
			reply(map[string]any{"ok": false, "error_code": "UNSUPPORTED_ACTION", "error": "unsupported"})
		}
	case "doc_read_section":
		sid, _ := req.Params["section_id"].(string)
		s := sec(sid, "# A\nbody A")
		if sid == "sec_b" {
			s = sec(sid, "# B\nbody B")
		} else if mode == "batch_missing_sec_b" {
			s = sec(sid, "# A\nper-section A")
		}
		switch mode {
		case "section_excerpt":
			c := "# A\n<excerpt>partial</excerpt>"
			s["content"] = c
			s["source_bytes"] = len(c)
		case "section_has_more":
			s["has_more"] = true
		case "section_next_page_token":
			s["next_page_token"] = "tok-2"
		case "section_complete_truncated":
			s["complete"] = true
			s["truncated"] = true
		}
		reply(map[string]any{"ok": true, "data": s})
	case "doc_patch":
		if mode == "write_disabled_envelope" {
			reply(map[string]any{"ok": false, "error_code": CodeWriteDisabled, "error": "read-only policy"})
		}
		reply(map[string]any{"ok": false, "error_code": "DOC_PROVIDER_FAILED"})
	}
	os.Exit(2)
}
