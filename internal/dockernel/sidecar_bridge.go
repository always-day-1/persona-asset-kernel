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
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ExportWorkspace reads metadata, outline, and all section bodies from the
// configured DocProvider so an isolated L2 doc worker can inspect protected
// sections read-only and edit non-protected sections safely.
func (k *Kernel) ExportWorkspace(ctx context.Context, docID string) (WorkspaceSnapshot, error) {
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
	sections := make([]WorkspaceSection, 0, len(outline))
	seen := make(map[string]bool, len(outline))
	for _, node := range outline {
		if node.SectionID == "" || seen[node.SectionID] {
			return WorkspaceSnapshot{}, errIdentity
		}
		seen[node.SectionID] = true
		snap, readErr := k.snapshot(ctx, docID, node.SectionID, meta.Revision)
		content := snap.Content
		if readErr != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("DOC_SECTION_READ_FAILED: %w", readErr)
		}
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
	res := gateResult(nodes, summary, changed, true, false, before.Revision, minCards)
	res.Passed = len(changed) > 0 && res.CraftPassed && res.CardCount >= minCards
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

func (d stagedDoc) Move(context.Context, string, string) (MoveResult, error) {
	return MoveResult{}, errors.New("DOC_PREVIEW_READ_ONLY")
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
func gateResult(nodes []SkeletonNode, summary *DocSummary, changed []string, protectedIntact, readbackOK bool, revision string, minCards int) WorkspaceCommitResult {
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
	return WorkspaceCommitResult{
		Passed:          len(changed) > 0 && protectedIntact && readbackOK && craftPassed && cardCount >= minCards,
		Revision:        revision,
		ChangedSections: changed,
		ProtectedIntact: protectedIntact,
		ReadbackOK:      readbackOK,
		CraftPassed:     craftPassed,
		CardCount:       cardCount,
		Summary:         summary,
		Sections:        statuses,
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
	progress := WorkspaceCommitResult{}
	fail := func(stage string, unknown bool, cause error) (WorkspaceCommitResult, error) {
		if !unknown && len(progress.ChangedSections) == 0 {
			return WorkspaceCommitResult{FailureStage: stage, RevisionRefreshes: refreshes}, cause
		}
		progress.ReconcileRequired = true
		progress.FailureStage = stage
		progress.WriteUnknown = unknown
		progress.RevisionRefreshes = refreshes
		return progress, errors.New("DOC_RECONCILIATION_REQUIRED")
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
			// Bind the key to the exact request, including its optimistic lock.
			opID := "sidecar_" + sha256Hex(fmt.Sprintf("%q", []string{docID, sid, revision, "replace", newContent}))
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
	after, err := k.ExportWorkspace(ctx, docID)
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
	res := gateResult(nodes, summary, progress.ChangedSections, true, true, revision, minCards)
	res.RevisionRefreshes = refreshes
	if !res.Passed && len(res.ChangedSections) > 0 {
		res.ReconcileRequired = true
		res.FailureStage = "quality"
	}
	return res, nil
}
