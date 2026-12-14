package dockernel

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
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

func (d *adapterDoc) insertBefore(at string, n OutlineNode, content string) {
	for i, o := range d.outline {
		if o.SectionID == at {
			d.outline = append(d.outline[:i], append([]OutlineNode{n}, d.outline[i:]...)...)
			break
		}
	}
	d.sections[n.SectionID] = content
}

func TestDocReadbackBlocksMisplacedDuplicateAndProtectedTamper(t *testing.T) {
	testJournal(t)
	prov := newAdapterDoc()
	prov.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.insertBefore("sec_13", OutlineNode{SectionID: "sec_dup", Level: 1, Heading: "Basis and Scope"}, req.Content)
	}
	k := New(config.Default(), prov, nil)
	res, err := k.Patch(context.Background(), PatchRequest{
		DocID: "doc_harness", SectionID: "sec_14", ExpectedRevision: "1", Mode: "replace", Content: "Updated basis.",
	})
	if err == nil || res.Applied || !res.Uncertain || !strings.Contains(err.Error(), CodeReadbackDuplicateHeading) {
		t.Fatalf("expected duplicate heading readback failure, got %+v err=%v", res, err)
	}

	// Protected/sibling section mutation during Patch must trigger CodeReadbackProtectedChanged.
	prov2 := newAdapterDoc()
	prov2.onPatch = func(d *adapterDoc, req PatchRequest) {
		d.sections[req.SectionID] = req.Content
		d.sections["sec_13"] = "corrupted sibling"
	}
	k2 := New(config.Default(), prov2, nil)
	res2, err2 := k2.Patch(context.Background(), PatchRequest{
		DocID: "doc_harness", SectionID: "sec_14", ExpectedRevision: "1", Mode: "replace", Content: "Updated basis.",
	})
	if err2 == nil || res2.Applied || !strings.Contains(err2.Error(), CodeReadbackProtectedChanged) {
		t.Fatalf("expected protected/sibling change detection, got %+v err=%v", res2, err2)
	}
}
