package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// wp1Doc is a minimal conditional-write DocProvider for lifecycle tests. It
// records call counts and can block a chosen section Patch until its ctx ends.
type wp1Doc struct {
	mu         sync.Mutex
	docID      string
	rev        int
	contents   map[string]string
	order      []string
	patchCount map[string]int
	metaCount  int
	patchEnter chan string
	block      map[string]bool
}

func newWP1Doc() *wp1Doc {
	return &wp1Doc{
		docID:      "wp1doc",
		rev:        1,
		contents:   map[string]string{"s1": "旧正文一", "s2": "旧正文二"},
		order:      []string{"s1", "s2"},
		patchCount: map[string]int{},
		patchEnter: make(chan string, 8),
		block:      map[string]bool{},
	}
}

func (d *wp1Doc) Meta(_ context.Context, docID string) (DocMeta, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.metaCount++
	return DocMeta{DocID: docID, Revision: fmt.Sprint(d.rev), ConditionalWrite: true}, nil
}

func (d *wp1Doc) Outline(_ context.Context, docID string) ([]OutlineNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]OutlineNode, 0, len(d.order))
	for _, id := range d.order {
		out = append(out, OutlineNode{SectionID: id, Level: 1, Heading: "# " + id})
	}
	return out, nil
}

func (d *wp1Doc) ReadSection(_ context.Context, docID, sectionID string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.contents[sectionID], nil
}

func (d *wp1Doc) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	d.mu.Lock()
	d.patchCount[req.SectionID]++
	block := d.block[req.SectionID]
	d.mu.Unlock()
	select {
	case d.patchEnter <- req.SectionID:
	default:
	}
	if block {
		<-ctx.Done()
		return PatchResult{}, ctx.Err()
	}
	d.mu.Lock()
	d.contents[req.SectionID] = req.Content
	d.rev++
	rev := fmt.Sprint(d.rev)
	d.mu.Unlock()
	return PatchResult{
		DocID: d.docID, SectionID: req.SectionID, Revision: rev,
		Applied: true, OperationID: req.OperationID,
	}, nil
}

func (d *wp1Doc) snapshotCount(sid string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.patchCount[sid]
}

func wp1Snapshot(d *wp1Doc) WorkspaceSnapshot {
	secs := make([]WorkspaceSection, 0, len(d.order))
	for _, id := range d.order {
		body := d.contents[id]
		secs = append(secs, WorkspaceSection{
			SectionID: id, Heading: "# " + id, Level: 1, Content: body, SHA256: sha256Hex(body),
		})
	}
	return WorkspaceSnapshot{DocID: d.docID, Revision: "1", Sections: secs}
}

func wp1Updates() map[string]string {
	return map[string]string{"s1": "新正文一\n\n结论：推进。", "s2": "新正文二\n\n结论：继续。"}
}

// B3 #4: cancelling while the first Patch is in flight stops the commit with
// REQUEST_CANCELLED, write_started=true, uncertain=true and no later section
// Patch. No ack means changed_sections stays empty.
func TestWP1CancelDuringCommitStopsFurtherPatches(t *testing.T) {
	testJournal(t)
	d := newWP1Doc()
	d.block["s1"] = true
	k := New(config.Default(), d, nil)
	snap := wp1Snapshot(d)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var res WorkspaceCommitResult
	go func() {
		r, err := k.CommitWorkspaceUpdates(ctx, d.docID, snap, wp1Updates(), 2)
		res = r
		done <- err
	}()
	select {
	case sid := <-d.patchEnter:
		if sid != "s1" {
			t.Fatalf("expected s1 patch first, got %s", sid)
		}
	case err := <-done:
		t.Fatalf("commit failed before first patch: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("first patch never started")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation error")
		}
		var dce *DocCommitError
		if !errors.As(err, &dce) {
			t.Fatalf("want *DocCommitError, got %T: %v", err, err)
		}
		if dce.Code != CodeRequestCancelled || dce.Phase != "doc_commit" || dce.Action != "doc_patch" {
			t.Fatalf("unexpected cancel envelope: %+v", dce)
		}
		if !dce.WriteStarted || !dce.Uncertain || dce.Partial {
			t.Fatalf("write started/uncertain but no ack expected: %+v", dce)
		}
		if len(dce.ChangedSections) != 0 || dce.OperationID == "" {
			t.Fatalf("expected no changed sections and an operation id: %+v", dce)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cause chain must preserve context.Canceled: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("commit did not return after cancel")
	}
	if got := d.snapshotCount("s2"); got != 0 {
		t.Fatalf("second section patch must not be issued after cancel, got %d", got)
	}
	if res.OperationID == "" {
		t.Fatal("receipt should carry operation id")
	}
}

// B3 #4 (ack variant): after s1 is acknowledged, cancelling during s2 keeps the
// durable s1 revision and reports partial + changed_sections=[s1].
func TestWP1CancelAfterFirstAckReportsPartial(t *testing.T) {
	testJournal(t)
	d := newWP1Doc()
	d.block["s2"] = true
	k := New(config.Default(), d, nil)
	snap := wp1Snapshot(d)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := k.CommitWorkspaceUpdates(ctx, d.docID, snap, wp1Updates(), 2)
		done <- err
	}()
	gotS2 := false
	deadline := time.Now().Add(2 * time.Second)
	for !gotS2 && time.Now().Before(deadline) {
		select {
		case sid := <-d.patchEnter:
			if sid == "s2" {
				gotS2 = true
			}
		case <-time.After(5 * time.Millisecond):
		}
	}
	if !gotS2 {
		t.Fatal("s2 patch never started")
	}
	cancel()
	select {
	case err := <-done:
		var dce *DocCommitError
		if !errors.As(err, &dce) {
			t.Fatalf("want DocCommitError, got %T %v", err, err)
		}
		if dce.Code != CodeRequestCancelled || !dce.Partial || !dce.Uncertain {
			t.Fatalf("want partial uncertain cancel: %+v", dce)
		}
		if len(dce.ChangedSections) != 1 || dce.ChangedSections[0] != "s1" {
			t.Fatalf("changed_sections must match acked s1 only: %+v", dce.ChangedSections)
		}
		if dce.Revision != "2" {
			t.Fatalf("revision must reflect acked s1 (2), got %q", dce.Revision)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("commit did not return after cancel")
	}
	if got := d.snapshotCount("s2"); got != 1 {
		t.Fatalf("s2 should be attempted exactly once, got %d", got)
	}
}

// B3 #5: a contended same-doc lock is cancellable and never reaches Meta.
func TestWP1DocCommitLockCancellable(t *testing.T) {
	testJournal(t)
	d := newWP1Doc()
	k := New(config.Default(), d, nil)
	snap := wp1Snapshot(d)

	holder, err := k.lockDocCommit(context.Background(), d.docID)
	if err != nil {
		t.Fatal(err)
	}
	defer holder()

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	_, err = k.CommitWorkspaceUpdates(cctx, d.docID, snap, wp1Updates(), 2)
	var dce *DocCommitError
	if !errors.As(err, &dce) || dce.Code != CodeRequestCancelled {
		t.Fatalf("want REQUEST_CANCELLED lock error, got %v", err)
	}
	if d.metaCount != 0 {
		t.Fatalf("no Meta may run while lock is contended, meta=%d", d.metaCount)
	}

	dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer dcancel()
	start := time.Now()
	_, err = k.CommitWorkspaceUpdates(dctx, d.docID, snap, wp1Updates(), 2)
	if time.Since(start) > time.Second {
		t.Fatal("lock wait must be bounded by ctx")
	}
	if !errors.As(err, &dce) || (dce.Code != CodeCommitTimeout && dce.Code != CodeRequestCancelled) {
		t.Fatalf("want timeout/cancel lock error, got %v", err)
	}
	if d.metaCount != 0 {
		t.Fatalf("no Meta may run after lock timeout, meta=%d", d.metaCount)
	}
}

// B3 #6: a provider process that writes a diagnostic stderr line then is
// killed on deadline preserves the typed cause and stable stderr hash, while
// the raw stderr never appears in Error() or the L1 envelope.
func TestWP1ProviderDeadlinePreservesStderr(t *testing.T) {
	marker := "WP1_STDERR_DIAG_MARKER_9c2f"
	script := writeProviderScript(t, `echo "`+marker+`" >&2
exec sleep 30
`)
	p := NewCommandDocProvider(config.CommandProviderConfig{
		Command:        "/bin/sh",
		Args:           []string{script},
		TimeoutSeconds: 60,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var out DocMeta
	err := p.call(ctx, "doc_meta", map[string]any{"doc_id": "d"}, &out)
	if err == nil {
		t.Fatal("expected deadline error")
	}
	var pce *ProviderCallError
	if !errors.As(err, &pce) {
		t.Fatalf("want ProviderCallError, got %T: %v", err, err)
	}
	if pce.Kind != "deadline_exceeded" && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("kind=%s err=%v", pce.Kind, err)
	}
	if !strings.Contains(pce.StderrTail, marker) {
		t.Fatalf("stderr tail must retain diagnostic: %q", pce.StderrTail)
	}
	wantHash := sha256Hex(marker + "\n")
	if pce.StderrSHA256 != wantHash {
		t.Fatalf("stderr hash %q want %q", pce.StderrSHA256, wantHash)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("Error() must not contain raw stderr: %q", err.Error())
	}
	dce := commitContextError(err, "doc_commit", "doc_meta")
	details := dce.L1ErrorDetails()
	b, _ := json.Marshal(details)
	if strings.Contains(string(b), marker) {
		t.Fatalf("L1 envelope must not contain raw stderr: %s", b)
	}
	if dce.StderrSHA256 == "" || dce.Code != CodeCommitTimeout {
		t.Fatalf("envelope should carry hash and timeout code: %+v", dce)
	}
}
