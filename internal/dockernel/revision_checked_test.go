package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type checkedDoc struct {
	*adapterDoc
	fault    string
	reads    atomic.Int32
	writes   atomic.Int32
	onSubmit func(PatchRequest)
}

func newCheckedDoc() *checkedDoc {
	provider := &checkedDoc{adapterDoc: newAdapterDoc()}
	provider.sections["sec_01"] = "# Background\nold"
	return provider
}

func (provider *checkedDoc) Meta(ctx context.Context, docID string) (DocMeta, error) {
	meta, err := provider.adapterDoc.Meta(ctx, docID)
	meta.ConditionalWrite = false
	meta.RevisionCheckedWrite = true
	if provider.fault == "post_write_revision" && provider.writes.Load() > 0 {
		meta.Revision = "7"
	}
	return meta, err
}

func (provider *checkedDoc) snapshot(ctx context.Context, docID, sectionID, revision string) (sectionSnapshot, error) {
	text, err := provider.ReadSection(ctx, docID, sectionID)
	if err != nil {
		return sectionSnapshot{}, err
	}
	count := provider.reads.Add(1)
	size := len(text)
	identity := "body-" + sectionID
	if provider.fault == "replaced_block" && count > 1 {
		identity = "another-body"
	}
	blocks, _ := json.Marshal([]map[string]string{{"block_id": sectionID}, {"block_id": identity, "text": text}})
	snap := sectionSnapshot{DocID: docID, SectionID: sectionID, Revision: revision, Content: text,
		Blocks: blocks, Complete: true, CanPatch: true, SourceBytes: &size}
	switch provider.fault {
	case "incomplete":
		return sectionSnapshot{}, errIncomplete
	case "unsafe":
		snap.CanPatch = false
	case "read_only_context":
		snap.CanPatch = sectionID == "sec_01"
	case "last_moment_conflict":
		if sectionID == "sec_01" && count > 2 {
			return sectionSnapshot{}, errBaseChanged
		}
	case "readback_error":
		if provider.writes.Load() > 0 {
			return sectionSnapshot{}, errors.New("readback unavailable")
		}
	}
	return snap, nil
}

func (provider *checkedDoc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	attempt := provider.writes.Add(1)
	if provider.onSubmit != nil {
		provider.onSubmit(req)
	}
	result := PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID}
	if provider.fault == "refused" || provider.fault == "second_refused" && attempt == 2 {
		result.DraftOnly, result.ErrorCode = true, "DOC_BASE_CHANGED"
		return result, nil
	}
	if provider.fault == "uncertain" {
		result.Uncertain = true
		return result, nil
	}
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.patches++
	provider.sections[req.SectionID] = expectedContent(DocMeta{RevisionCheckedWrite: true}, provider.sections[req.SectionID], req.Mode, req.Content)
	result.Applied, result.Revision = true, strconv.Itoa(provider.patches+1)
	if provider.fault == "ack_mismatch" {
		result.OperationID = "wrong"
	}
	if provider.fault == "version_jump" {
		provider.patches++
		result.Revision = strconv.Itoa(provider.patches + 1)
	}
	return result, nil
}

func checkedRequest() PatchRequest {
	return PatchRequest{DocID: "doc", SectionID: "sec_01", Mode: "replace", ExpectedRevision: "1", Content: "new"}
}

func TestRevisionCheckedWrite(t *testing.T) {
	for _, mode := range []string{"replace", "append"} {
		t.Run(mode, func(t *testing.T) {
			root := testJournal(t)
			provider := newCheckedDoc()
			provider.onSubmit = func(req PatchRequest) {
				op := loadOperation(t, root)
				if op.State != "pending" || op.WriteMode != "revision_checked" || req.OperationID != op.ID+"-0" ||
					req.ExpectedRevision != "1" || len(req.BeforeBlocks) == 0 || string(req.BeforeBlocks) != string(op.Before["sec_01"].Blocks) {
					t.Fatalf("unbound operation: %+v", op)
				}
			}
			request := checkedRequest()
			request.Mode = mode
			result, err := New(config.Default(), provider, nil).Patch(context.Background(), request)
			op := loadOperation(t, root)
			want := "# Background\nnew"
			if mode == "append" {
				want = "# Background\nold\nnew"
			}
			if err != nil || result.Revision != "2" || !result.Applied || result.DraftOnly || result.Uncertain ||
				op.State != "verified" || op.Observed["sec_01"].Content != want || op.Steps[0].ExpectedContent != want {
				t.Fatalf("bad write or readback: %+v %+v %v", result, op, err)
			}
		})
	}
}

func TestRevisionCheckedConflictAndUncertainOutcomes(t *testing.T) {
	for _, fault := range []string{"stale", "incomplete", "unsafe", "replaced_block", "last_moment_conflict", "refused",
		"post_write_revision", "uncertain", "ack_mismatch", "readback_error", "version_jump"} {
		t.Run(fault, func(t *testing.T) {
			root := testJournal(t)
			provider := newCheckedDoc()
			provider.fault = fault
			request := checkedRequest()
			if fault == "stale" {
				request.ExpectedRevision = "0"
			}
			result, err := New(config.Default(), provider, nil).Patch(context.Background(), request)
			op := loadOperation(t, root)
			switch fault {
			case "post_write_revision", "uncertain", "ack_mismatch", "readback_error", "version_jump":
				if err == nil || result.Applied || !result.Uncertain || result.DraftOnly || op.State != "uncertain" ||
					provider.writes.Load() != 1 || !strings.Contains(err.Error(), CodeWriteUncertain) {
					t.Fatalf("expected uncertain state: %+v %+v %v", result, op, err)
				}
			default:
				if err != nil || result.Applied || result.Uncertain || !result.DraftOnly || op.State != "draft" ||
					op.Steps[0].Content != request.Content || provider.patches != 0 || fault != "refused" && provider.writes.Load() != 0 {
					t.Fatalf("expected uncommitted draft: %+v %+v %v", result, op, err)
				}
			}
		})
	}
}

func TestRevisionCheckedReadOnlyContext(t *testing.T) {
	testJournal(t)
	provider := newCheckedDoc()
	provider.fault = "read_only_context"
	client := &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":[{"section_id":"sec_01","content":"new"}]}`}, nil
	}}
	request := DocExecPacketRequest{TaskID: "packet", DocID: "doc", ExpectedRevision: "1", Intent: "edit",
		AllowedSections: []string{"sec_01", "sec_13"}}
	result := New(config.Default(), provider, client).ExecPacket(context.Background(), request)
	if result.Status != receipt.StatusOK || provider.writes.Load() != 1 {
		t.Fatalf("read-only context blocked a targeted update: %+v", result)
	}
}

func TestRevisionCheckedPacketStopsAfterPartialWrite(t *testing.T) {
	for _, fault := range []string{"", "second_refused"} {
		t.Run("packet_"+fault, func(t *testing.T) {
			root := testJournal(t)
			provider := newCheckedDoc()
			provider.fault = fault
			client := &mockLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: `{"patches":[{"section_id":"sec_01","content":"one"},{"section_id":"sec_13","content":"two"},{"section_id":"sec_14","content":"three"}]}`}, nil
			}}
			request := DocExecPacketRequest{TaskID: "packet", DocID: "doc", ExpectedRevision: "1", Intent: "edit",
				AllowedSections: []string{"sec_01", "sec_13", "sec_14"}}
			result := New(config.Default(), provider, client).ExecPacket(context.Background(), request)
			op := loadOperation(t, root)
			if fault == "" {
				if result.Status != receipt.StatusOK || op.State != "verified" || op.ObservedRevision != "4" || op.Steps[2].ExpectedRevision != "3" {
					t.Fatalf("packet failed: %+v %+v", result, op)
				}
				return
			}
			assertBlocked(t, result)
			hasCodes(t, result, CodeWriteUncertain)
			if provider.writes.Load() != 2 || op.State != "uncertain" || op.Observed["sec_01"].Content != "# Background\none" ||
				op.Observed["sec_14"].Content != op.Before["sec_14"].Content {
				t.Fatalf("partial write must stop and recheck: %+v", op)
			}
		})
	}
}

func TestRevisionCheckedCompetingLocalWrite(t *testing.T) {
	testJournal(t)
	provider := newCheckedDoc()
	started, resume := make(chan struct{}), make(chan struct{})
	provider.onSubmit = func(req PatchRequest) {
		close(started)
		<-resume
	}
	kernel := New(config.Default(), provider, nil)
	first := make(chan PatchResult, 1)
	go func() {
		result, _ := kernel.Patch(context.Background(), checkedRequest())
		first <- result
	}()
	select {
	case <-started:
	case result := <-first:
		t.Fatalf("initial write failed: %+v", result)
	}
	second, err := kernel.Patch(context.Background(), checkedRequest())
	close(resume)
	if initial := <-first; !initial.Applied || err != nil || !second.DraftOnly || provider.writes.Load() != 1 {
		t.Fatalf("concurrent submission: %+v %+v %v", initial, second, err)
	}
}
