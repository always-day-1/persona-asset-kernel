package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

type mockDocProvider struct {
	meta     DocMeta
	outline  []OutlineNode
	sections map[string]string
	movedTo  string
	patched  []PatchRequest
}

func (m *mockDocProvider) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	return m.outline, nil
}
func (m *mockDocProvider) Meta(ctx context.Context, docID string) (DocMeta, error) {
	return m.meta, nil
}
func (m *mockDocProvider) Move(ctx context.Context, docID, targetFolder string) (MoveResult, error) {
	m.movedTo = targetFolder
	return MoveResult{DocID: docID, TargetFolder: targetFolder, Moved: true, URL: m.meta.URL}, nil
}
func (m *mockDocProvider) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	m.patched = append(m.patched, req)
	m.sections[req.SectionID] = req.Content
	return PatchResult{DocID: req.DocID, SectionID: req.SectionID, Revision: "rev-2", Applied: true, URL: m.meta.URL}, nil
}
func (m *mockDocProvider) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	v, ok := m.sections[sectionID]
	if !ok {
		return "", errors.New("section not found")
	}
	return v, nil
}

type mockLLM struct {
	fn func(req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (m *mockLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	return m.fn(req)
}

func newTestDocProvider() *mockDocProvider {
	return &mockDocProvider{
		meta: DocMeta{
			DocID:    "doc_100",
			Title:    "Architecture Notes",
			DocType:  "docx",
			FolderID: "fld_root",
			Revision: "rev-1",
			URL:      "https://docs.internal.example.com/doc_100",
		},
		outline: []OutlineNode{
			{SectionID: "sec_summary", Level: 1, Heading: "Summary"},
			{SectionID: "sec_secret", Level: 1, Heading: "Restricted"},
		},
		sections: map[string]string{
			"sec_summary": "Old summary body.",
			"sec_secret":  "Do not touch.",
		},
	}
}

func TestDocPrimitivesZeroLLM(t *testing.T) {
	prov := newTestDocProvider()
	k := New(config.Default(), prov, nil) // nil LLM proves 0-LLM execution

	meta, err := k.Meta(context.Background(), "doc_100")
	if err != nil || meta.Title != "Architecture Notes" {
		t.Fatalf("Meta failed: %+v, err=%v", meta, err)
	}
	outline, err := k.Outline(context.Background(), "doc_100")
	if err != nil || len(outline) != 2 {
		t.Fatalf("Outline failed: %+v, err=%v", outline, err)
	}
	mv, err := k.Move(context.Background(), "doc_100", "fld_arch")
	if err != nil || !mv.Moved || prov.movedTo != "fld_arch" {
		t.Fatalf("Move failed: %+v, err=%v", mv, err)
	}
	patchRes, err := k.Patch(context.Background(), PatchRequest{
		DocID:     "doc_100",
		SectionID: "sec_summary",
		Mode:      "replace",
		Content:   "Updated summary.",
	})
	if err != nil || !patchRes.Applied || prov.sections["sec_summary"] != "Updated summary." {
		t.Fatalf("Patch failed: %+v, err=%v", patchRes, err)
	}
}

func TestDocExecPacketBoundedAndOOBBlocked(t *testing.T) {
	prov := newTestDocProvider()
	goodLLM := &mockLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{
				Content: `{"patches":[{"section_id":"sec_summary","mode":"replace","content":"Concise structured summary."}]}`,
			}, nil
		},
	}
	k := New(config.Default(), prov, goodLLM)
	r := k.ExecPacket(context.Background(), DocExecPacketRequest{
		TaskID:          "doc-task-1",
		DocID:           "doc_100",
		Intent:          "Rewrite summary concisely",
		AllowedSections: []string{"sec_summary"},
		MaxOutputChars:  200,
		MaxTurns:        2,
	})
	if r.Status != receipt.StatusOK {
		t.Fatalf("expected OK receipt, got %+v", r)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt failed control-plane validation: %v", err)
	}
	if strings.Contains(string(raw), "Concise structured summary") {
		t.Fatalf("control-plane receipt leaked document body: %s", string(raw))
	}

	// Out-of-bounds section edit attempt must be blocked without patching.
	prov2 := newTestDocProvider()
	oobLLM := &mockLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{
				Content: `{"patches":[{"section_id":"sec_secret","mode":"replace","content":"Tampered!"}]}`,
			}, nil
		},
	}
	k2 := New(config.Default(), prov2, oobLLM)
	r2 := k2.ExecPacket(context.Background(), DocExecPacketRequest{
		TaskID:          "doc-task-oob",
		DocID:           "doc_100",
		Intent:          "Rewrite summary only",
		AllowedSections: []string{"sec_summary"},
		MaxOutputChars:  200,
	})
	if r2.Status != receipt.StatusOutOfBoundsReverted {
		t.Fatalf("expected OUT_OF_BOUNDS_REVERTED, got %+v", r2)
	}
	if len(prov2.patched) != 0 || prov2.sections["sec_secret"] != "Do not touch." {
		t.Fatalf("out-of-bounds patch was mistakenly applied")
	}
}
