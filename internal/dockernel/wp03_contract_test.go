package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// strictDoc is a faithful in-process model of lark_doc_provider.py's
// revision_checked path: it validates the <32hex>-<seq> operation id, the
// pending journal/step/before/BeforeBlocks contract and the heading-preserving
// block update rules before applying a one-revision increment.
type strictDoc struct {
	mu        sync.Mutex
	docID     string
	token     string
	revision  int
	sections  []*strictSection
	byID      map[string]*strictSection
	requests  []PatchRequest
	patchHook func(sid string, attempt int, req PatchRequest) (PatchResult, bool)
	patchN    map[string]int

	reads     atomic.Int64
	active    atomic.Int32
	maxActive atomic.Int32
}

type strictSection struct {
	ID        string
	Heading   string
	Level     int
	Protected bool
	Lines     []string // rendered content lines; line 0 is the heading
}

func newStrictDoc() *strictDoc {
	d := &strictDoc{
		docID: "doc_strict", token: "doc_token_strict", revision: 1,
		byID:   map[string]*strictSection{},
		patchN: map[string]int{},
	}
	d.add(&strictSection{ID: "sec_a", Heading: "# 背景", Level: 1, Lines: []string{"# 背景", "旧正文 A"}})
	d.add(&strictSection{ID: "sec_b", Heading: "## 明细", Level: 2, Lines: []string{"## 明细", "旧正文 B"}})
	d.add(&strictSection{ID: "sec_prot", Heading: "# 保护区", Level: 1, Protected: true, Lines: []string{"# 保护区", "锁定内容"}})
	return d
}

func (d *strictDoc) add(s *strictSection) {
	d.sections = append(d.sections, s)
	d.byID[s.ID] = s
}

func (d *strictDoc) blocksFor(s *strictSection) []map[string]any {
	blocks := make([]map[string]any, 0, len(s.Lines))
	for i, line := range s.Lines {
		blockType := 2
		if strings.HasPrefix(line, "#") {
			level := 0
			for level < 9 && strings.HasPrefix(line, strings.Repeat("#", level+1)+" ") {
				level++
			}
			blockType = level + 2
		}
		b := map[string]any{
			"block_id":   fmt.Sprintf("%s_block_%d", s.ID, i),
			"block_type": blockType,
			"parent_id":  d.token,
		}
		blocks = append(blocks, b)
	}
	return blocks
}

func (d *strictDoc) Meta(_ context.Context, docID string) (DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if docID != d.docID {
		return DocMeta{}, errors.New("DOC_NOT_FOUND")
	}
	return DocMeta{
		DocID: d.docID, Title: "严格契约文档", DocType: "docx",
		Revision:             strconv.Itoa(d.revision),
		RevisionCheckedWrite: true, ConditionalWrite: false,
	}, nil
}

func (d *strictDoc) Outline(_ context.Context, docID string) ([]OutlineNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]OutlineNode, 0, len(d.sections))
	for _, s := range d.sections {
		out = append(out, OutlineNode{SectionID: s.ID, Level: s.Level, Heading: s.Heading, Protected: s.Protected})
	}
	return out, nil
}

func (d *strictDoc) ReadSection(_ context.Context, _, sectionID string) (string, error) {
	d.reads.Add(1)
	d.active.Add(1)
	defer d.active.Add(-1)
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.byID[sectionID]
	if !ok {
		return "", errors.New("DOC_SECTION_NOT_FOUND")
	}
	return strings.Join(s.Lines, "\n"), nil
}

func (d *strictDoc) snapshot(_ context.Context, _, sectionID, revision string) (sectionSnapshot, error) {
	d.reads.Add(1)
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.byID[sectionID]
	if !ok {
		return sectionSnapshot{}, errIdentity
	}
	content := strings.Join(s.Lines, "\n")
	blocks, _ := json.Marshal(d.blocksFor(s))
	size := len(content)
	snap := sectionSnapshot{
		DocID: d.docID, SectionID: sectionID, Revision: strconv.Itoa(d.revision),
		Content: content, Blocks: blocks, Complete: true, Truncated: false,
		SourceBytes: &size, CanPatch: boolPtr(!s.Protected),
	}
	if revision != "" && revision != strconv.Itoa(d.revision) {
		return sectionSnapshot{}, errBaseChanged
	}
	return snap, nil
}

var strictOpID = regexp.MustCompile(`^([0-9a-f]{32})-([0-9]{1,6})$`)

func canonical(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// validateJournal mirrors lark_doc_provider.pending_step.
func (d *strictDoc) validateJournal(req PatchRequest, beforeBlocks []map[string]any, beforeContent string) error {
	m := strictOpID.FindStringSubmatch(req.OperationID)
	if m == nil {
		return errors.New("DOC_OPERATION_REQUIRED")
	}
	opHex, seqStr := m[1], m[2]
	root := os.Getenv(DocJournalDirEnv)
	raw, err := os.ReadFile(filepath.Join(root, opHex, "operation.json"))
	if err != nil {
		return fmt.Errorf("DOC_JOURNAL_FAILED: %w", err)
	}
	var op map[string]any
	if err := json.Unmarshal(raw, &op); err != nil {
		return errors.New("DOC_JOURNAL_FAILED")
	}
	seq, _ := strconv.Atoi(seqStr)
	steps, _ := op["steps"].([]any)
	if seq >= len(steps) {
		return errors.New("DOC_JOURNAL_FAILED")
	}
	step, _ := steps[seq].(map[string]any)
	if op["state"] != "pending" || op["write_mode"] != "revision_checked" || op["operation_id"] != opHex || op["doc_id"] != req.DocID {
		return errors.New("DOC_BASE_CHANGED")
	}
	for key, want := range map[string]string{
		"doc_id": req.DocID, "section_id": req.SectionID, "mode": req.Mode,
		"content": req.Content, "expected_revision": req.ExpectedRevision,
	} {
		if fmt.Sprint(step[key]) != want {
			return errors.New("DOC_BASE_CHANGED")
		}
	}
	if ack, ok := step["ack_revision"]; ok && ack != nil && ack != "" {
		return errors.New("DOC_BASE_CHANGED")
	}
	before, _ := op["before"].(map[string]any)
	saved, _ := before[req.SectionID].(map[string]any)
	if saved == nil {
		return errors.New("DOC_JOURNAL_FAILED")
	}
	if canonical(saved["blocks"]) != canonical(beforeBlocks) || fmt.Sprint(saved["content"]) != beforeContent {
		return errors.New("DOC_BASE_CHANGED")
	}
	if len(req.BeforeBlocks) == 0 || canonical(json.RawMessage(req.BeforeBlocks)) != canonical(beforeBlocks) {
		return errors.New("DOC_BASE_CHANGED")
	}
	return nil
}

// applyBlockUpdates mirrors lark_doc_provider.block_updates + readback rules.
func (d *strictDoc) applyBlockUpdates(req PatchRequest, step map[string]any, s *strictSection) error {
	if s.Protected {
		return errors.New("DOC_SECTION_PROTECTED")
	}
	expected, _ := step["expected_content"].(string)
	if expected == "" || strings.ContainsRune(expected, '\r') || len(expected) > HardMaxDocPatchBytes {
		return errors.New("DOC_BLOCK_UNSUPPORTED")
	}
	heading := s.Lines[0]
	old := s.Lines[1:]
	content := req.Content
	proposed := content
	if !strings.HasPrefix(content, "#") {
		proposed = heading + "\n" + content
	}
	proposedLines := strings.Split(proposed, "\n")
	title, new := proposedLines[0], proposedLines[1:]
	if title != heading || len(new) != len(old) {
		return errors.New("DOC_BLOCK_UNSUPPORTED")
	}
	if expected != proposed {
		return errors.New("DOC_BLOCK_UNSUPPORTED")
	}
	for _, line := range proposedLines[1:] {
		if regexp.MustCompile(`^#{1,9}\s`).MatchString(line) {
			return errors.New("DOC_BLOCK_UNSUPPORTED")
		}
	}
	updates := 0
	for i, prev := range old {
		if prev != new[i] {
			if strings.TrimSpace(new[i]) == "" {
				return errors.New("DOC_BLOCK_UNSUPPORTED")
			}
			updates++
		}
	}
	if updates == 0 || updates > 200 {
		return errors.New("DOC_BLOCK_UNSUPPORTED")
	}
	s.Lines = proposedLines
	return nil
}

func (d *strictDoc) Patch(_ context.Context, req PatchRequest) (PatchResult, error) {
	d.mu.Lock()
	attempt := d.patchN[req.SectionID] + 1
	d.patchN[req.SectionID] = attempt
	hook := d.patchHook
	d.mu.Unlock()
	if hook != nil {
		if result, handled := hook(req.SectionID, attempt, req); handled {
			return result, nil
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, req)
	s, ok := d.byID[req.SectionID]
	if !ok {
		return PatchResult{}, errors.New("DOC_SECTION_NOT_FOUND")
	}
	if req.ExpectedRevision != strconv.Itoa(d.revision) {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
			Applied: false, DraftOnly: true, ErrorCode: "DOC_BASE_CHANGED"}, nil
	}
	beforeContent := strings.Join(s.Lines, "\n")
	beforeBlocks := d.blocksFor(s)
	if err := d.validateJournal(req, beforeBlocks, beforeContent); err != nil {
		code := err.Error()
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
			Applied: false, DraftOnly: true, ErrorCode: code}, nil
	}
	// Pull expected_content from the journal step exactly like the provider.
	root := os.Getenv(DocJournalDirEnv)
	opHex := strictOpID.FindStringSubmatch(req.OperationID)[1]
	raw, _ := os.ReadFile(filepath.Join(root, opHex, "operation.json"))
	var op map[string]any
	_ = json.Unmarshal(raw, &op)
	seq, _ := strconv.Atoi(strictOpID.FindStringSubmatch(req.OperationID)[2])
	step := op["steps"].([]any)[seq].(map[string]any)
	if err := d.applyBlockUpdates(req, step, s); err != nil {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
			Applied: false, DraftOnly: true, ErrorCode: err.Error()}, nil
	}
	d.revision++
	return PatchResult{
		DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
		Applied: true, Revision: strconv.Itoa(d.revision),
	}, nil
}

func loadAllOperations(t *testing.T, root string) []operation {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, "*", "operation.json"))
	if err != nil {
		t.Fatal(err)
	}
	ops := make([]operation, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var op operation
		if err := json.Unmarshal(raw, &op); err != nil {
			t.Fatal(err)
		}
		ops = append(ops, op)
	}
	return ops
}

// The L2 workspace commit requires an atomic conditional write. A provider that
// only offers journaled revision-checked writes is refused before
// any patch is sent, and the document is left untouched.
func TestWP03RevisionCheckedOnlyProviderRefused(t *testing.T) {
	testJournal(t)
	prov := newStrictDoc()
	k := New(config.Default(), prov, nil)
	snap, err := k.ExportWorkspace(context.Background(), prov.docID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_a": "新正文 A",
		"sec_b": "## 明细\n新正文 B",
	}, 0)
	if err == nil || res.FailureStage != "conditional_write_required" || res.ReconcileRequired {
		t.Fatalf("revision-checked-only provider must be refused: %+v %v", res, err)
	}
	if len(prov.requests) != 0 || prov.revision != 1 || prov.sections[0].Lines[1] != "旧正文 A" {
		t.Fatalf("refused commit must not patch: requests=%d revision=%d", len(prov.requests), prov.revision)
	}
}

// casDoc is an in-memory provider with atomic conditional writes.
type casDoc struct {
	mu        sync.Mutex
	docID     string
	revision  int
	ids       []string
	body      map[string]string
	protected map[string]bool
	requests  []PatchRequest
	patchHook func(req PatchRequest) (PatchResult, bool)
}

func newCASDoc() *casDoc {
	return &casDoc{
		docID: "doc_cas", revision: 1,
		ids:       []string{"sec_a", "sec_b", "sec_prot"},
		body:      map[string]string{"sec_a": "# 背景\n旧正文 A", "sec_b": "## 明细\n旧正文 B", "sec_prot": "# 保护区\n锁定内容"},
		protected: map[string]bool{"sec_prot": true},
	}
}

func (d *casDoc) Meta(_ context.Context, docID string) (DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DocMeta{DocID: d.docID, Title: "条件写文档", DocType: "docx", Revision: strconv.Itoa(d.revision), ConditionalWrite: true}, nil
}

func (d *casDoc) Outline(context.Context, string) ([]OutlineNode, error) {
	levels := map[string]int{"sec_a": 1, "sec_b": 2, "sec_prot": 1}
	out := make([]OutlineNode, 0, len(d.ids))
	for _, id := range d.ids {
		out = append(out, OutlineNode{SectionID: id, Level: levels[id], Heading: id, Protected: d.protected[id]})
	}
	return out, nil
}

func (d *casDoc) ReadSection(_ context.Context, _ string, sid string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v, ok := d.body[sid]
	if !ok {
		return "", errors.New("DOC_SECTION_NOT_FOUND")
	}
	return v, nil
}

func (d *casDoc) Patch(_ context.Context, req PatchRequest) (PatchResult, error) {
	d.mu.Lock()
	hook := d.patchHook
	d.requests = append(d.requests, req)
	d.mu.Unlock()
	if hook != nil {
		if res, handled := hook(req); handled {
			return res, nil
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.ExpectedRevision != strconv.Itoa(d.revision) {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, ErrorCode: "DOC_BASE_CHANGED"}, nil
	}
	d.body[req.SectionID] = req.Content
	d.revision++
	return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, Applied: true, Revision: strconv.Itoa(d.revision)}, nil
}

// A later section keeps conflicting after the first acknowledged write: the
// receipt requires reconciliation, keeps the committed ids and revision, and
// mirrors DOC_PARTIAL_COMMIT. The failed section is untouched.
func TestWP03PartialCommitReceipt(t *testing.T) {
	prov := newCASDoc()
	prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
		if req.SectionID == "sec_b" {
			return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, ErrorCode: "DOC_BASE_CHANGED"}, true
		}
		return PatchResult{}, false
	}
	k := New(config.Default(), prov, nil)
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_a": "# 背景\n已提交 A",
		"sec_b": "## 明细\n永远失败 B",
	}, 0)
	var ce *DocCommitError
	if !errors.As(err, &ce) || ce.Code != CodePartialCommit || !ce.Partial || ce.Uncertain {
		t.Fatalf("want structured partial error, got %v", err)
	}
	if !res.ReconcileRequired || res.WriteUnknown || res.FailureStage != "conflict" || res.CommitCode != CodePartialCommit {
		t.Fatalf("want reconciliation receipt: %+v", res)
	}
	if len(res.ChangedSections) != 1 || res.ChangedSections[0] != "sec_a" || res.Revision != "2" || res.Passed {
		t.Fatalf("partial receipt must carry sec_a at rev 2 and Passed=false: %+v", res)
	}
	if prov.body["sec_a"] != "# 背景\n已提交 A" || prov.body["sec_b"] != "## 明细\n旧正文 B" {
		t.Fatalf("committed/failed section content wrong: %+v", prov.body)
	}
}

// An ambiguous later write marks the receipt write_unknown and mirrors
// DOC_WRITE_UNCERTAIN.
func TestWP03WriteUncertainReceipt(t *testing.T) {
	prov := newCASDoc()
	prov.patchHook = func(req PatchRequest) (PatchResult, bool) {
		if req.SectionID == "sec_b" {
			return PatchResult{DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID, Uncertain: true, ErrorCode: CodeWriteUncertain}, true
		}
		return PatchResult{}, false
	}
	k := New(config.Default(), prov, nil)
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_a": "# 背景\n已提交 A",
		"sec_b": "## 明细\n不确定 B",
	}, 0)
	var ce *DocCommitError
	if !errors.As(err, &ce) || ce.Code != CodeWriteUncertain || !ce.Uncertain {
		t.Fatalf("want structured uncertain error, got %v", err)
	}
	if res.CommitCode != CodeWriteUncertain || !res.WriteUnknown || !res.ReconcileRequired || len(res.ChangedSections) != 1 {
		t.Fatalf("want uncertain receipt with sec_a: %+v", res)
	}
}

// A target moved before the commit and nothing was written: DOC_BASE_CHANGED
// carries current_revision and the conflict section list.
func TestWP03BaseChangedCarriesRevisionAndSections(t *testing.T) {
	prov := newCASDoc()
	k := New(config.Default(), prov, nil)
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	prov.mu.Lock()
	prov.body["sec_a"] = "# 背景\n他人改写"
	prov.revision = 9
	prov.mu.Unlock()
	_, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_a": "# 背景\n我的修改",
	}, 0)
	var ce *DocCommitError
	if !errors.As(err, &ce) {
		t.Fatalf("want *DocCommitError, got %T %v", err, err)
	}
	if ce.Code != CodeBaseChanged || ce.CurrentRevision != "9" ||
		len(ce.ConflictSections) != 1 || ce.ConflictSections[0] != "sec_a" || len(prov.requests) != 0 {
		t.Fatalf("conflict details wrong: %+v requests=%d", ce, len(prov.requests))
	}
	if ce.Error() != "DOC_BASE_CHANGED" {
		t.Fatalf("legacy Error() must stay bare code: %q", ce.Error())
	}
	if details := ce.L1ErrorDetails(); details["current_revision"] != "9" {
		t.Fatalf("L1 details missing revision: %+v", details)
	}
}

// Concurrent commits to disjoint sections serialize via the per-doc lock and
// both succeed after a content-verified revision rebase.
func TestWP03ConcurrentSameDocQueued(t *testing.T) {
	prov := newCASDoc()
	k := New(config.Default(), prov, nil)
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, upd := range []map[string]string{
		{"sec_a": "# 背景\n并发 A"},
		{"sec_b": "## 明细\n并发 B"},
	} {
		wg.Add(1)
		go func(upd map[string]string) {
			defer wg.Done()
			_, e := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, upd, 0)
			errs <- e
		}(upd)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("queued concurrent commit failed: %v", e)
		}
	}
	if prov.revision != 3 {
		t.Fatalf("want exactly two increments -> rev 3, got %d", prov.revision)
	}
}

// A local edit is not blocked by a pre-existing oversize table in an untouched
// section; lint warnings are scoped to changed sections.
func TestWP03LocalEditNotBlockedByLegacyStyle(t *testing.T) {
	prov := newCASDoc()
	prov.body["sec_a"] = "# 旧宽表\n\n| c1 | c2 | c3 | c4 | c5 | c6 | c7 |\n|---|---|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 |\n"
	k := New(config.Default(), prov, nil)
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	res, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_b": "## 明细\n一处局部修正",
	}, 2)
	if err != nil {
		t.Fatalf("local edit must commit despite legacy wide table: %v", err)
	}
	if !res.Passed || res.CraftEnforced {
		t.Fatalf("integrity verdict must pass with advisory craft: %+v", res)
	}
	for _, w := range res.Warnings {
		if w.SectionID == "sec_a" {
			t.Fatalf("untouched legacy section must not be linted in commit warnings: %+v", w)
		}
	}
}

// Bounded, order-preserving concurrent reads with call counting.
func TestWP03ConcurrentOrderedReadsAndCounts(t *testing.T) {
	doc := &parallelReadDoc{ids: []string{"s1", "s2", "s3", "s4", "s5", "s6"}}
	cfg := config.Default()
	cfg.Sidecar.DocReadConcurrency = 4
	k := New(cfg, doc, nil)
	_, err := k.ExportWorkspace(context.Background(), "d")
	if err != nil {
		t.Fatal(err)
	}
	if doc.maxActive.Load() > 4 {
		t.Fatalf("concurrency cap violated: %d", doc.maxActive.Load())
	}
	if got := k.ProviderReadCalls(); got != int64(len(doc.ids)) {
		t.Fatalf("read count = %d, want %d", got, len(doc.ids))
	}
}

type parallelReadDoc struct {
	ids       []string
	active    atomic.Int32
	maxActive atomic.Int32
	mu        sync.Mutex
	gotOrder  []string
}

func (p *parallelReadDoc) Meta(context.Context, string) (DocMeta, error) {
	return DocMeta{DocID: "d", Revision: "1", RevisionCheckedWrite: true}, nil
}
func (p *parallelReadDoc) Outline(context.Context, string) ([]OutlineNode, error) {
	out := make([]OutlineNode, 0, len(p.ids))
	for _, id := range p.ids {
		out = append(out, OutlineNode{SectionID: id, Level: 1, Heading: id})
	}
	return out, nil
}
func (p *parallelReadDoc) Patch(context.Context, PatchRequest) (PatchResult, error) {
	return PatchResult{}, errors.New("no")
}
func (p *parallelReadDoc) ReadSection(_ context.Context, _ string, sectionID string) (string, error) {
	cur := p.active.Add(1)
	for {
		max := p.maxActive.Load()
		if cur <= max || p.maxActive.CompareAndSwap(max, cur) {
			break
		}
	}
	time.Sleep(5 * time.Millisecond)
	p.active.Add(-1)
	p.mu.Lock()
	p.gotOrder = append(p.gotOrder, sectionID)
	p.mu.Unlock()
	return "# " + sectionID + "\nbody", nil
}

func TestWP03OrderedResultsAssembled(t *testing.T) {
	doc := &parallelReadDoc{ids: []string{"s1", "s2", "s3"}}
	k := New(config.Default(), doc, nil)
	snap, err := k.ExportWorkspace(context.Background(), "d")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Sections) != 3 || snap.Sections[0].SectionID != "s1" || snap.Sections[2].SectionID != "s3" {
		t.Fatalf("order not preserved: %+v", snap.Sections)
	}
}

// A held in-flight single Patch makes a workspace commit return DOC_WRITE_BUSY
// rather than interleaving.
func TestWP03WorkspaceCommitBusy(t *testing.T) {
	testJournal(t)
	prov := newStrictDoc()
	started := make(chan struct{})
	release := make(chan struct{})
	prov.patchHook = func(sid string, attempt int, req PatchRequest) (PatchResult, bool) {
		if sid == "sec_a" && attempt == 1 {
			close(started)
			<-release
		}
		return PatchResult{}, false
	}
	k := New(config.Default(), prov, nil)
	// Hold inFlight via a raw Kernel.Patch in a goroutine.
	patchDone := make(chan struct{})
	go func() {
		defer close(patchDone)
		_, _ = k.Patch(context.Background(), PatchRequest{
			DocID: prov.docID, SectionID: "sec_a", ExpectedRevision: "1",
			Mode: "replace", Content: "blocked",
		})
	}()
	<-started
	snap, _ := k.ExportWorkspace(context.Background(), prov.docID)
	_, err := k.CommitWorkspaceUpdates(context.Background(), prov.docID, snap, map[string]string{
		"sec_b": "## 明细\n排队或忙碌",
	}, 0)
	close(release)
	<-patchDone
	var ce *DocCommitError
	if !errors.As(err, &ce) || ce.Code != CodeWriteBusy {
		t.Fatalf("want DOC_WRITE_BUSY structured error, got %v", err)
	}
}
