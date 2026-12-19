package dockernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// WorkspaceSection is one in-domain document section exported into an L2 doc
// worker's isolated workspace. Never returned to L1.
type WorkspaceSection struct {
	SectionID string `json:"section_id"`
	Heading   string `json:"heading"`
	Anchor    string `json:"anchor,omitempty"`
	Level     int    `json:"level"`
	Protected bool   `json:"protected"`
	Content   string `json:"content"`
	SHA256    string `json:"sha256"`
}

// WorkspaceSnapshot holds the full in-domain document state for an L2 doc
// worker session.
type WorkspaceSnapshot struct {
	DocID    string             `json:"doc_id"`
	Title    string             `json:"title"`
	Revision string             `json:"revision"`
	Sections []WorkspaceSection `json:"sections"`
}

// SectionCommitStatus is safe metadata for one section after commit (no body).
type SectionCommitStatus struct {
	SectionID string `json:"section_id"`
	Heading   string `json:"heading"`
	Protected bool   `json:"protected"`
	Changed   bool   `json:"changed"`
	CharCount int    `json:"char_count"`
}

// DocLintWarning is a non-blocking doc-craft advisory. It carries only a code,
// the registered section id and a generic message: never body text.
type DocLintWarning struct {
	Code      string `json:"code"`
	SectionID string `json:"section_id,omitempty"`
	Message   string `json:"message"`
}

// WorkspaceCommitResult summarizes a revision-checked, readback-verified
// commit into the configured DocProvider (e.g. LocalSandboxDocStore).
type WorkspaceCommitResult struct {
	Passed          bool                  `json:"passed"`
	Revision        string                `json:"revision"`
	ChangedSections []string              `json:"changed_sections"`
	ProtectedIntact bool                  `json:"protected_intact"`
	ReadbackOK      bool                  `json:"readback_ok"`
	CraftPassed     bool                  `json:"craft_passed"`
	CardCount       int                   `json:"card_count"`
	Summary         *DocSummary           `json:"summary,omitempty"`
	Sections        []SectionCommitStatus `json:"sections"`
	// On failure ChangedSections contains acknowledged writes only.
	// WriteUnknown means another patch may have reached the provider.
	ReconcileRequired bool   `json:"reconcile_required,omitempty"`
	WriteUnknown      bool   `json:"write_unknown,omitempty"`
	FailureStage      string `json:"failure_stage,omitempty"`
	RevisionRefreshes int    `json:"revision_refreshes,omitempty"`
	// CommitCode mirrors a reconciliation receipt as DOC_PARTIAL_COMMIT (some
	// sections acknowledged) or DOC_WRITE_UNCERTAIN (a write may have landed).
	CommitCode string `json:"commit_code,omitempty"`
	// Warnings are non-blocking doc-craft/lint advisories scoped to changed
	// sections.
	Warnings []DocLintWarning `json:"warnings,omitempty"`
	// CraftEnforced reports whether aesthetic lint was a hard gate for this run.
	CraftEnforced bool `json:"craft_enforced"`
	// ProviderReadCalls counts provider section reads issued for this commit.
	ProviderReadCalls int64 `json:"provider_read_calls,omitempty"`
	// OperationID is the idempotency key of the last patch attempt.
	OperationID string `json:"operation_id,omitempty"`
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ExportWorkspace reads metadata, outline, and all section bodies from the
// configured DocProvider so an isolated L2 doc worker can inspect protected
// sections read-only and edit non-protected sections safely.
func (k *Kernel) ExportWorkspace(ctx context.Context, docID string) (WorkspaceSnapshot, error) {
	return k.exportWorkspace(ctx, docID, k.readConcurrency())
}

// readPinned returns section bodies at revision in ids order: one optional
// doc_read_snapshot batch call, otherwise at most concurrency pinned reads.
func (k *Kernel) readPinned(ctx context.Context, docID, revision string, ids []string, concurrency int) ([]string, error) {
	if all, err := k.snapshotAll(ctx, docID, revision); err == nil && all != nil {
		bodies := make([]string, len(ids))
		complete := true
		for i, id := range ids {
			snap, ok := all[id]
			if !ok {
				complete = false
				break
			}
			bodies[i] = snap.Content
		}
		if complete {
			k.addProviderRead(1)
			return bodies, nil
		}
	}
	return readOrdered(ctx, ids, concurrency, nil, func(ctx context.Context, id string) (string, error) {
		snap, err := k.snapshot(ctx, docID, id, revision)
		return snap.Content, err
	})
}

// exportWorkspace brackets the section reads with two revision checks.
// Post-commit verification passes concurrency 1 so reads stay ordered.
func (k *Kernel) exportWorkspace(ctx context.Context, docID string, concurrency int) (WorkspaceSnapshot, error) {
	if strings.TrimSpace(docID) == "" {
		return WorkspaceSnapshot{}, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return WorkspaceSnapshot{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	meta, err := k.provider.Meta(ctx, docID)
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("DOC_META_FAILED: %w", err)
	}
	if meta.DocID != docID || strings.TrimSpace(meta.Revision) == "" {
		return WorkspaceSnapshot{}, errBaseChanged
	}
	outline, err := k.outlineAt(ctx, docID, meta.Revision)
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("DOC_OUTLINE_FAILED: %w", err)
	}
	ids := make([]string, 0, len(outline))
	seen := make(map[string]bool, len(outline))
	for _, node := range outline {
		if node.SectionID == "" || seen[node.SectionID] {
			return WorkspaceSnapshot{}, errIdentity
		}
		seen[node.SectionID] = true
		ids = append(ids, node.SectionID)
	}
	bodies, err := k.readPinned(ctx, docID, meta.Revision, ids, concurrency)
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("DOC_SECTION_READ_FAILED: %w", err)
	}
	sections := make([]WorkspaceSection, 0, len(outline))
	for i, node := range outline {
		content := bodies[i]
		sections = append(sections, WorkspaceSection{
			SectionID: node.SectionID,
			Heading:   node.Heading,
			Anchor:    node.Anchor,
			Level:     node.Level,
			Protected: node.Protected,
			Content:   content,
			SHA256:    sha256Hex(content),
		})
	}
	end, err := k.provider.Meta(ctx, docID)
	if err != nil || checkRevision(end, docID, meta.Revision) != nil {
		return WorkspaceSnapshot{}, errBaseChanged
	}
	return WorkspaceSnapshot{
		DocID:    docID,
		Title:    meta.Title,
		Revision: meta.Revision,
		Sections: sections,
	}, nil
}

// WithEffectiveProtection returns a private copy for editing and quality checks.
// Keep the original flags for sameOutline, even on already protected descendants.
func (s WorkspaceSnapshot) WithEffectiveProtection() WorkspaceSnapshot {
	sections := make([]WorkspaceSection, len(s.Sections))
	var locked bool
	var lockedLevel int
	for i, sec := range s.Sections {
		if locked && sec.Level <= lockedLevel {
			locked = false
		}
		if sec.Protected && !locked {
			locked, lockedLevel = true, sec.Level
		}
		sec.Protected = locked
		sections[i] = sec
	}
	s.Sections = sections
	return s
}

// validateUpdates refuses any update targeting an unknown or protected
// section or exceeding the patch size limit, and returns the IDs whose
// content actually changes, sorted.
func validateUpdates(before WorkspaceSnapshot, updates map[string]string) (map[string]WorkspaceSection, []string, error) {
	sectionByID := make(map[string]WorkspaceSection, len(before.Sections))
	for _, sec := range before.WithEffectiveProtection().Sections {
		sectionByID[sec.SectionID] = sec
	}
	ids := make([]string, 0, len(updates))
	for sid := range updates {
		ids = append(ids, sid)
	}
	sort.Strings(ids)
	changed := make([]string, 0, len(ids))
	for _, sid := range ids {
		sec, ok := sectionByID[sid]
		if !ok {
			return nil, nil, fmt.Errorf("DOC_SECTION_NOT_FOUND: %s", sid)
		}
		if sec.Protected {
			return nil, nil, fmt.Errorf("DOC_PROTECTED_SECTION_DENIED: %s", sid)
		}
		if updates[sid] == sec.Content {
			continue
		}
		if len(updates[sid]) > HardMaxDocPatchBytes {
			return nil, nil, fmt.Errorf("DOC_PATCH_TOO_LARGE: %d exceeds %d bytes", len(updates[sid]), HardMaxDocPatchBytes)
		}
		changed = append(changed, sid)
	}
	return sectionByID, changed, nil
}

// craftEnforced reports whether aesthetic lint is a hard gate for this kernel.
func (k *Kernel) craftEnforced() bool {
	return k.cfg != nil && k.cfg.Sidecar.DocCraftEnforce
}

// PreviewWorkspaceUpdates runs the doc_gate checks of CommitWorkspaceUpdates
// on before with updates applied, entirely in memory. Nothing is written, so
// a caller can refuse a write that would fail the gate or the outbound
// redaction gate. ReadbackOK stays false until a real commit reads back.
func (k *Kernel) PreviewWorkspaceUpdates(ctx context.Context, before WorkspaceSnapshot, updates map[string]string, minCards int) (WorkspaceCommitResult, error) {
	_, changed, err := validateUpdates(before, updates)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
	staged := before.WithEffectiveProtection()
	for i, sec := range staged.Sections {
		if body, ok := updates[sec.SectionID]; ok {
			staged.Sections[i].Content = body
		}
	}
	preview := &Kernel{cfg: k.cfg, provider: stagedDoc{staged}}
	nodes, summary, _, err := preview.SkeletonSummary(ctx, before.DocID, true)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
	stagedBodies := make(map[string]string, len(changed))
	for _, sid := range changed {
		stagedBodies[sid] = updates[sid]
	}
	enforce := k.craftEnforced()
	res := gateResult(nodes, summary, changed, true, false, before.Revision, minCards, enforce, craftWarningsForChanges(changed, stagedBodies, minCards))
	// No readback yet: the preview verdict is the in-memory precondition plus
	// the craft gate when doc_craft_enforce is set. Readback is judged on commit.
	res.Passed = len(changed) > 0 && (!enforce || res.CraftPassed && res.CardCount >= minCards)
	return res, nil
}

// stagedDoc serves a WorkspaceSnapshot as a read-only DocProvider.
type stagedDoc struct{ snap WorkspaceSnapshot }

func (d stagedDoc) Outline(_ context.Context, _ string) ([]OutlineNode, error) {
	return d.snap.outline(), nil
}

func (s WorkspaceSnapshot) outline() []OutlineNode {
	out := make([]OutlineNode, 0, len(s.Sections))
	for _, sec := range s.Sections {
		out = append(out, OutlineNode{SectionID: sec.SectionID, Level: sec.Level, Heading: sec.Heading, Anchor: sec.Anchor, Protected: sec.Protected})
	}
	return out
}

func (d stagedDoc) Meta(_ context.Context, docID string) (DocMeta, error) {
	return DocMeta{DocID: docID, Title: d.snap.Title, Revision: d.snap.Revision}, nil
}

func (d stagedDoc) Patch(context.Context, PatchRequest) (PatchResult, error) {
	return PatchResult{}, errors.New("DOC_PREVIEW_READ_ONLY")
}

func (d stagedDoc) ReadSection(_ context.Context, _ string, sectionID string) (string, error) {
	for _, sec := range d.snap.Sections {
		if sec.SectionID == sectionID {
			return sec.Content, nil
		}
	}
	return "", errors.New("DOC_SECTION_NOT_FOUND")
}

// gateResult assembles the doc_gate verdict shared by preview and commit.
// Integrity (a changed target, protected sections intact, readback OK) always
// gates Passed; craft and cards gate only when enforce is set.
func gateResult(nodes []SkeletonNode, summary *DocSummary, changed []string, protectedIntact, readbackOK bool, revision string, minCards int, enforce bool, warnings []DocLintWarning) WorkspaceCommitResult {
	changedSet := make(map[string]bool, len(changed))
	for _, sid := range changed {
		changedSet[sid] = true
	}
	statuses := make([]SectionCommitStatus, 0, len(nodes))
	for _, node := range nodes {
		chars := 0
		if node.Slots != nil {
			chars = node.Slots.Chars
		}
		statuses = append(statuses, SectionCommitStatus{
			SectionID: node.SectionID,
			Heading:   node.Heading,
			Protected: node.Protected,
			Changed:   changedSet[node.SectionID],
			CharCount: chars,
		})
	}
	craftPassed := summary != nil && summary.Revision == revision && summary.CraftChecksPassed && summary.UniqueTitles
	cardCount := 0
	if summary != nil {
		cardCount = summary.TotalCards
	}
	if warnings == nil {
		warnings = []DocLintWarning{}
	}
	integrity := len(changed) > 0 && protectedIntact && readbackOK
	return WorkspaceCommitResult{
		Passed:          integrity && (!enforce || craftPassed && cardCount >= minCards),
		Revision:        revision,
		ChangedSections: changed,
		ProtectedIntact: protectedIntact,
		ReadbackOK:      readbackOK,
		CraftPassed:     craftPassed,
		CardCount:       cardCount,
		Summary:         summary,
		Sections:        statuses,
		Warnings:        warnings,
		CraftEnforced:   enforce,
	}
}

// maxRevisionRefreshes bounds how often one commit rebases onto a newer
// document revision.
const maxRevisionRefreshes = 2

// isRevisionConflict reports an optimistic-lock rejection from a provider.
func isRevisionConflict(code string) bool {
	switch code {
	case "DOC_BASE_CHANGED", "DOC_REVISION_CONFLICT", "DOC_REVISION_MISMATCH", "REVISION_CONFLICT", "REVISION_MISMATCH":
		return true
	}
	return false
}

var errConditionalWriteRequired = errors.New("DOC_CONDITIONAL_WRITE_REQUIRED")

// refreshRevision returns the document's current revision when every section
// this commit depends on still holds the expected content, so a revision that
// moved because of unrelated edits is rebased instead of failing the commit.
// expected maps section IDs to the content they must hold right now.
func (k *Kernel) refreshRevision(ctx context.Context, docID, revision string, outline []OutlineNode, expected map[string]string) (string, bool, error) {
	meta, err := k.provider.Meta(ctx, docID)
	if err != nil {
		return "", false, errors.New("DOC_META_FAILED")
	}
	if meta.DocID != docID || strings.TrimSpace(meta.Revision) == "" {
		return "", false, errBaseChanged
	}
	// RevisionCheckedWrite alone leaves a race between check and write.
	if !meta.ConditionalWrite {
		return "", false, errConditionalWriteRequired
	}
	// Compare the ordered outline even at an acknowledged patch revision.
	current, err := k.outlineAt(ctx, docID, meta.Revision)
	if err != nil || !sameOutline(outline, current) {
		return "", false, errBaseChanged
	}
	if meta.Revision == revision {
		return revision, false, nil
	}
	for sid, want := range expected {
		got, readErr := k.snapshot(ctx, docID, sid, meta.Revision)
		if readErr != nil || got.Content != want {
			return "", false, errBaseChanged
		}
	}
	return meta.Revision, true, nil
}

// CommitWorkspaceUpdates commits modified non-protected sections with
// expected_revision optimistic locking, protected section immutability,
// readback verification and doc-craft gates. When the revision moved while
// the worker ran, it is refreshed and the write retried, as long as no
// section this commit edits or protects changed.
func (k *Kernel) CommitWorkspaceUpdates(
	ctx context.Context,
	docID string,
	before WorkspaceSnapshot,
	updates map[string]string,
	minCards int,
) (WorkspaceCommitResult, error) {
	if strings.TrimSpace(docID) == "" {
		return WorkspaceCommitResult{}, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return WorkspaceCommitResult{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	if before.DocID != docID || strings.TrimSpace(before.Revision) == "" {
		return WorkspaceCommitResult{}, errBaseChanged
	}
	sectionByID, targets, err := validateUpdates(before, updates)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
	enforce := k.craftEnforced()
	if len(targets) == 0 {
		return WorkspaceCommitResult{CommitCode: CodeNoChangedSections, Revision: before.Revision,
			ChangedSections: []string{}, Warnings: []DocLintWarning{}, CraftEnforced: enforce}, nil
	}
	unlock, lockErr := k.lockDocCommit(ctx, docID)
	if lockErr != nil {
		return WorkspaceCommitResult{}, commitContextError(lockErr, "doc_commit", "commit_lock")
	}
	defer unlock()
	// Never interleave with an in-flight single-section patch on this document.
	if _, busy := k.inFlight.LoadOrStore(docID, struct{}{}); busy {
		return WorkspaceCommitResult{}, &DocCommitError{Code: CodeWriteBusy, Phase: "doc_commit", Action: "commit_lock", Revision: before.Revision}
	}
	defer k.inFlight.Delete(docID)
	readBaseline := k.ProviderReadCalls()
	// expected holds the content each relevant section must have before the
	// next write: protected sections and targets start at the snapshot.
	expected := make(map[string]string)
	protectedHashes := make(map[string]string)
	for _, sec := range before.Sections {
		if sectionByID[sec.SectionID].Protected {
			protectedHashes[sec.SectionID] = sec.SHA256
			expected[sec.SectionID] = sec.Content
		}
	}
	for _, sid := range targets {
		expected[sid] = sectionByID[sid].Content
	}

	outline := before.outline()
	revision := before.Revision
	refreshes := 0
	// Record acknowledged writes before readback. A transport error can
	// hide a successful write even on the first request.
	progress := WorkspaceCommitResult{CraftEnforced: enforce}
	opID := ""
	fail := func(stage string, unknown bool, cause error) (WorkspaceCommitResult, error) {
		abortCode, abortReason, aborted := classifyAbort(ctx.Err())
		if !unknown && len(progress.ChangedSections) == 0 {
			zero := WorkspaceCommitResult{FailureStage: stage, RevisionRefreshes: refreshes, CraftEnforced: enforce,
				ProviderReadCalls: k.ProviderReadCalls() - readBaseline}
			if aborted {
				return zero, commitContextError(ctx.Err(), "doc_commit", "doc_patch")
			}
			if stage == "conflict" && errors.Is(cause, errBaseChanged) {
				// Nothing was written: hand L1 the moved revision and sections.
				current, conflicts := k.currentConflicts(ctx, docID, revision, expected)
				return zero, &DocCommitError{Code: CodeBaseChanged, Phase: "doc_commit", Action: "doc_refresh",
					CurrentRevision: current, ConflictSections: conflicts, ChangedSections: []string{}, Revision: revision, Cause: cause}
			}
			return zero, cause
		}
		progress.ReconcileRequired = true
		progress.FailureStage = stage
		progress.WriteUnknown = unknown
		progress.RevisionRefreshes = refreshes
		progress.OperationID = opID
		progress.ProviderReadCalls = k.ProviderReadCalls() - readBaseline
		progress.CommitCode = CodePartialCommit
		if unknown {
			progress.CommitCode = CodeWriteUncertain
		}
		dce := &DocCommitError{Code: progress.CommitCode, Phase: "doc_commit", Action: "doc_" + stage,
			WriteStarted: true, Partial: len(progress.ChangedSections) > 0, Uncertain: unknown,
			ChangedSections: sortedUniqueSections(progress.ChangedSections), Revision: progress.Revision,
			CurrentRevision: revision, OperationID: opID, Cause: cause}
		if aborted {
			dce.Code, dce.Reason, dce.Uncertain, dce.Cause = abortCode, abortReason, true, ctx.Err()
		}
		if dce.Cause == nil {
			dce.Cause = errors.New("DOC_RECONCILIATION_REQUIRED")
		}
		return progress, dce
	}
	for _, sid := range targets {
		newContent := updates[sid]
		conflict := false
		for {
			// Recheck the capability on every attempt, including after a rebase.
			rev, moved, refreshErr := k.refreshRevision(ctx, docID, revision, outline, expected)
			if errors.Is(refreshErr, errConditionalWriteRequired) {
				return fail("conditional_write_required", false, refreshErr)
			}
			if refreshErr != nil {
				return fail("conflict", false, refreshErr)
			}
			if moved {
				if refreshes >= maxRevisionRefreshes {
					return fail("conflict", false, errBaseChanged)
				}
				revision = rev
				refreshes++
				conflict = false
				continue
			}
			if conflict {
				return fail("conflict", false, errBaseChanged)
			}
			if ctx.Err() != nil {
				return fail("patch", false, ctx.Err())
			}
			// Bind the key to the exact request, including its optimistic lock.
			// The <32hex>-<seq> shape is the kernel operation-id format L1 receipts accept.
			opID = sha256Hex(fmt.Sprintf("%q", []string{docID, sid, revision, "replace", newContent}))[:32] + "-1"
			patch, patchErr := k.provider.Patch(ctx, PatchRequest{
				DocID: docID, SectionID: sid, ExpectedRevision: revision, OperationID: opID, Mode: "replace", Content: newContent,
			})
			if patch.Uncertain || (patch.OperationID != "" && patch.OperationID != opID) ||
				(patch.DocID != "" && patch.DocID != docID) || (patch.SectionID != "" && patch.SectionID != sid) {
				return fail("patch", true, nil)
			}
			if patch.Applied {
				if patchErr != nil || patch.DraftOnly || patch.ErrorCode != "" ||
					patch.OperationID != opID || patch.DocID != docID || patch.SectionID != sid ||
					strings.TrimSpace(patch.Revision) == "" || patch.Revision == revision {
					return fail("patch", true, nil)
				}
				revision = patch.Revision
				progress.Revision = revision
				progress.ChangedSections = append(progress.ChangedSections, sid)
				break
			}
			// Only an explicit lock rejection permits a bounded rebase.
			if patchErr != nil {
				if patchErr != errBaseChanged || patch.ErrorCode != "" {
					return fail("patch", true, nil)
				}
			} else if patch.OperationID != opID || patch.ErrorCode == "" {
				return fail("patch", true, nil)
			} else if !isRevisionConflict(patch.ErrorCode) {
				return fail("patch", false, errors.New("DOC_PATCH_REJECTED"))
			}
			conflict = true
		}
		got, readErr := k.snapshot(ctx, docID, sid, revision)
		if readErr != nil || got.Content != newContent {
			return fail("readback", false, nil)
		}
		expected[sid] = newContent
	}

	// Compare all targets again, including earlier writes. Compute quality
	// from these same bytes, with revision checks bracketing provider reads.
	after, err := k.exportWorkspace(ctx, docID, 1)
	if err != nil || after.Revision != revision {
		return fail("snapshot", false, errBaseChanged)
	}
	for _, sec := range after.Sections {
		if hash, ok := protectedHashes[sec.SectionID]; ok && sec.SHA256 != hash {
			return fail("protected", false, errors.New(CodeReadbackProtectedChanged))
		}
		if want, ok := expected[sec.SectionID]; ok {
			if sec.Content != want {
				return fail("readback", false, errBaseChanged)
			}
			delete(expected, sec.SectionID)
		}
	}
	if len(expected) != 0 || !sameOutline(outline, after.outline()) {
		return fail("readback", false, errBaseChanged)
	}
	verified := &Kernel{cfg: k.cfg, provider: stagedDoc{after.WithEffectiveProtection()}}
	nodes, summary, _, err := verified.SkeletonSummary(ctx, docID, true)
	if err != nil {
		return fail("summary", false, errors.New("DOC_SUMMARY_FAILED"))
	}
	end, err := k.provider.Meta(ctx, docID)
	if err != nil || checkRevision(end, docID, revision) != nil {
		return fail("snapshot", false, errBaseChanged)
	}
	changedBodies := make(map[string]string, len(progress.ChangedSections))
	for _, sid := range progress.ChangedSections {
		changedBodies[sid] = updates[sid]
	}
	warnings := craftWarningsForChanges(progress.ChangedSections, changedBodies, minCards)
	res := gateResult(nodes, summary, progress.ChangedSections, true, true, revision, minCards, enforce, warnings)
	res.RevisionRefreshes = refreshes
	res.ProviderReadCalls = k.ProviderReadCalls() - readBaseline
	if !res.Passed && len(res.ChangedSections) > 0 {
		res.ReconcileRequired = true
		res.FailureStage = "quality"
	}
	return res, nil
}

// lockDocCommit serializes all workspace commits for one document within this
// process. Cross-process exclusion is the provider's conditional write. The
// wait is cancellable: a cancelled or timed-out caller stops before any
// provider call. The stored value is a capacity-1 channel used as a semaphore.
func (k *Kernel) lockDocCommit(ctx context.Context, docID string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	actual, _ := k.commitLocks.LoadOrStore(docID, make(chan struct{}, 1))
	slot := actual.(chan struct{})
	select {
	case slot <- struct{}{}:
		return func() { <-slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// commitContextError classifies a context/provider interruption at a commit
// boundary into the structured DocCommitError. Provider-only metadata (exit
// code, code, stderr hash) is copied; raw stderr is never attached.
func commitContextError(cause error, phase, action string) *DocCommitError {
	dce := &DocCommitError{Phase: phase, Action: action, Cause: cause}
	if code, reason, ok := classifyAbort(cause); ok {
		dce.Code = code
		dce.Reason = reason
	} else {
		dce.Code = CodeMetaFailed
		dce.Reason = "provider_error"
	}
	var pce *ProviderCallError
	if errors.As(cause, &pce) {
		dce.ProviderCode = pce.ProviderCode
		dce.ExitCode = pce.ExitCode
		dce.StderrSHA256 = pce.StderrSHA256
		if dce.Reason == "provider_error" && pce.Kind != "" {
			dce.Reason = pce.Kind
		}
	}
	return dce
}

// currentConflicts reports the provider's current revision and, in sorted
// order, the expected sections whose content moved or could not be read. It
// runs only after a conflict with zero acknowledged writes.
func (k *Kernel) currentConflicts(ctx context.Context, docID, revision string, expected map[string]string) (string, []string) {
	current := revision
	if meta, err := k.provider.Meta(ctx, docID); err == nil && strings.TrimSpace(meta.Revision) != "" {
		current = meta.Revision
	}
	ids := make([]string, 0, len(expected))
	for id := range expected {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	conflicts := []string{}
	for _, id := range ids {
		got, err := k.provider.ReadSection(ctx, docID, id)
		k.addProviderRead(1)
		if err != nil || got != expected[id] {
			conflicts = append(conflicts, id)
		}
	}
	return current, conflicts
}
