package dockernel

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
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
	if req.ExpectedRevision != m.meta.Revision || req.OperationID == "" {
		return PatchResult{}, errBaseChanged
	}
	m.patched = append(m.patched, req)
	m.sections[req.SectionID] = req.Content
	m.meta.Revision = "rev-2"
	return PatchResult{DocID: req.DocID, SectionID: req.SectionID, Revision: "rev-2", Applied: true, OperationID: req.OperationID, URL: m.meta.URL}, nil
}
func (m *mockDocProvider) ReadSection(ctx context.Context, docID, sectionID string) (string, error) {
	v, ok := m.sections[sectionID]
	if !ok {
		return "", errors.New("section not found")
	}
	return v, nil
}

func newTestDocProvider() *mockDocProvider {
	return &mockDocProvider{
		meta: DocMeta{
			DocID:            "doc_100",
			Title:            "Architecture Notes",
			DocType:          "docx",
			FolderID:         "fld_root",
			Revision:         "rev-1",
			ConditionalWrite: true,
			URL:              "https://docs.internal.example.com/doc_100",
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

func testJournal(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "operations")
	t.Setenv(DocJournalDirEnv, root)
	return root
}

func TestDocPrimitivesAndWorkspaceCommit(t *testing.T) {
	testJournal(t)
	prov := newTestDocProvider()
	k := New(config.Default(), prov, nil)

	meta, err := k.Meta(context.Background(), "doc_100")
	if err != nil || meta.Title != "Architecture Notes" {
		t.Fatalf("Meta failed: %+v, err=%v", meta, err)
	}
	outline, err := k.Outline(context.Background(), "doc_100")
	if err != nil || len(outline) != 2 {
		t.Fatalf("Outline failed: %+v, err=%v", outline, err)
	}
	patchRes, err := k.Patch(context.Background(), PatchRequest{
		DocID:            "doc_100",
		ExpectedRevision: "rev-1",
		SectionID:        "sec_summary",
		Mode:             "replace",
		Content:          "Updated summary.",
	})
	if err != nil || !patchRes.Applied || prov.sections["sec_summary"] != "Updated summary." {
		t.Fatalf("Patch failed: %+v, err=%v", patchRes, err)
	}

	// Verify ExportWorkspace + CommitWorkspaceUpdates bridge.
	prov2 := newTestDocProvider()
	prov2.outline[1].Protected = true
	k2 := New(config.Default(), prov2, nil)
	snap, err := k2.ExportWorkspace(context.Background(), "doc_100")
	if err != nil || snap.Revision != "rev-1" || len(snap.Sections) != 2 {
		t.Fatalf("ExportWorkspace failed: %+v err=%v", snap, err)
	}
	if _, err := k2.CommitWorkspaceUpdates(context.Background(), "doc_100", snap, map[string]string{
		"sec_secret": "tampered",
	}, 0); err == nil {
		t.Fatal("expected protected section commit to fail")
	}
	commitRes, err := k2.CommitWorkspaceUpdates(context.Background(), "doc_100", snap, map[string]string{
		"sec_summary": "## 核心结论与下一步\n建议进入验证。\n<svg viewBox=\"0 0 10 10\"></svg>",
	}, 1)
	if err != nil || !commitRes.Passed || !commitRes.ProtectedIntact || !commitRes.ReadbackOK || !commitRes.CraftPassed || commitRes.CardCount != 1 {
		t.Fatalf("CommitWorkspaceUpdates failed: %+v err=%v", commitRes, err)
	}
}
