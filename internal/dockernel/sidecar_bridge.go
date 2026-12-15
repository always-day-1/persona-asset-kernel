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
	// RevisionRefreshes counts rebases onto a newer revision during commit.
	RevisionRefreshes int `json:"revision_refreshes,omitempty"`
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
	outline, err := k.outlineAt(ctx, docID, meta.Revision)
	if err != nil {
		return WorkspaceSnapshot{}, fmt.Errorf("DOC_OUTLINE_FAILED: %w", err)
	}
	sections := make([]WorkspaceSection, 0, len(outline))
	for _, node := range outline {
		content, readErr := k.provider.ReadSection(ctx, docID, node.SectionID)
		if readErr != nil {
			return WorkspaceSnapshot{}, fmt.Errorf("DOC_SECTION_READ_FAILED: %w", readErr)
		}
		sections = append(sections, WorkspaceSection{
			SectionID: node.SectionID,
			Heading:   node.Heading,
			Level:     node.Level,
			Protected: node.Protected,
			Content:   content,
			SHA256:    sha256Hex(content),
		})
	}
	return WorkspaceSnapshot{
		DocID:    docID,
		Title:    meta.Title,
		Revision: meta.Revision,
		Sections: sections,
	}, nil
}

// validateUpdates refuses any update targeting an unknown or protected
// section or exceeding the patch size limit, and returns the IDs whose
// content actually changes, sorted.
func validateUpdates(before WorkspaceSnapshot, updates map[string]string) (map[string]WorkspaceSection, []string, error) {
	sectionByID := make(map[string]WorkspaceSection, len(before.Sections))
	for _, sec := range before.Sections {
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
	staged := before
	staged.Sections = make([]WorkspaceSection, len(before.Sections))
	for i, sec := range before.Sections {
		if body, ok := updates[sec.SectionID]; ok {
			sec.Content = body
		}
		staged.Sections[i] = sec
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
	out := make([]OutlineNode, 0, len(d.snap.Sections))
	for _, sec := range d.snap.Sections {
		out = append(out, OutlineNode{SectionID: sec.SectionID, Level: sec.Level, Heading: sec.Heading, Protected: sec.Protected})
	}
	return out, nil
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
	if summary != nil && summary.Revision != "" {
		revision = summary.Revision
	}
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
	craftPassed := summary != nil && summary.CraftChecksPassed && summary.UniqueTitles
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
	head, _, _ := strings.Cut(code, ":")
	head, _, _ = strings.Cut(strings.TrimSpace(head), "(")
	switch head {
	case "DOC_BASE_CHANGED", "DOC_REVISION_CONFLICT", "DOC_REVISION_MISMATCH", "REVISION_CONFLICT", "REVISION_MISMATCH":
		return true
	}
	return false
}

// refreshRevision returns the document's current revision when every section
// this commit depends on still holds the expected content, so a revision that
// moved because of unrelated edits is rebased instead of failing the commit.
// expected maps section IDs to the content they must hold right now.
func (k *Kernel) refreshRevision(ctx context.Context, docID, revision string, expected map[string]string) (string, bool, error) {
	meta, err := k.provider.Meta(ctx, docID)
	if err != nil {
		return "", false, fmt.Errorf("DOC_META_FAILED: %w", err)
	}
	if meta.Revision == "" || meta.Revision == revision {
		return revision, false, nil
	}
	for sid, want := range expected {
		got, readErr := k.provider.ReadSection(ctx, docID, sid)
		if readErr != nil || got != want {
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
	sectionByID, targets, err := validateUpdates(before, updates)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
	// expected holds the content each relevant section must have before the
	// next write: protected sections and targets start at the snapshot.
	expected := make(map[string]string)
	protectedHashes := make(map[string]string)
	for _, sec := range before.Sections {
		if sec.Protected {
			protectedHashes[sec.SectionID] = sec.SHA256
			expected[sec.SectionID] = sec.Content
		}
	}
	for _, sid := range targets {
		expected[sid] = sectionByID[sid].Content
	}

	revision := before.Revision
	refreshes := 0
	if len(targets) > 0 {
		rev, moved, refreshErr := k.refreshRevision(ctx, docID, revision, expected)
		if refreshErr != nil {
			return WorkspaceCommitResult{}, refreshErr
		}
		if moved {
			revision = rev
			refreshes++
		}
	}

	changed := make([]string, 0, len(targets))
	for _, sid := range targets {
		newContent := updates[sid]
		var patchRes PatchResult
		for {
			opID := fmt.Sprintf("sidecar_%s_%s", sid, revision)
			patchRes, err = k.provider.Patch(ctx, PatchRequest{
				DocID:            docID,
				SectionID:        sid,
				ExpectedRevision: revision,
				OperationID:      opID,
				Mode:             "replace",
				Content:          newContent,
			})
			code := ""
			if err != nil {
				code = err.Error()
			} else if !patchRes.Applied {
				code = patchRes.ErrorCode
			}
			if code == "" || !isRevisionConflict(code) || refreshes >= maxRevisionRefreshes {
				break
			}
			rev, moved, refreshErr := k.refreshRevision(ctx, docID, revision, expected)
			if refreshErr != nil {
				return WorkspaceCommitResult{}, refreshErr
			}
			if !moved {
				break
			}
			revision = rev
			refreshes++
		}
		if err != nil {
			return WorkspaceCommitResult{}, err
		}
		if !patchRes.Applied {
			code := patchRes.ErrorCode
			if code == "" {
				code = "DOC_PATCH_REJECTED"
			}
			return WorkspaceCommitResult{}, errors.New(code)
		}
		if patchRes.Revision != "" {
			revision = patchRes.Revision
		}
		// Authoritative readback verification after commit.
		committedText, readErr := k.provider.ReadSection(ctx, docID, sid)
		if readErr != nil || committedText != newContent {
			return WorkspaceCommitResult{}, errors.New("DOC_READBACK_MISMATCH")
		}
		expected[sid] = newContent
		changed = append(changed, sid)
	}

	// Verify every protected section remained byte-identical after writes.
	for sid, expectedHash := range protectedHashes {
		afterText, readErr := k.provider.ReadSection(ctx, docID, sid)
		if readErr != nil || sha256Hex(afterText) != expectedHash {
			return WorkspaceCommitResult{}, errors.New(CodeReadbackProtectedChanged)
		}
	}

	// Deterministic doc-craft & structural summary check via SkeletonSummary.
	nodes, summary, _, err := k.SkeletonSummary(ctx, docID, true)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
	res := gateResult(nodes, summary, changed, true, true, revision, minCards)
	res.RevisionRefreshes = refreshes
	return res, nil
}
