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

// CommitWorkspaceUpdates commits modified non-protected sections through
// Kernel.Patch (enforcing expected_revision optimistic locking, protected
// section immutability, readback verification, and doc-craft gates).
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

	sectionByID := make(map[string]WorkspaceSection, len(before.Sections))
	protectedHashes := make(map[string]string)
	for _, sec := range before.Sections {
		sectionByID[sec.SectionID] = sec
		if sec.Protected {
			protectedHashes[sec.SectionID] = sec.SHA256
		}
	}

	// Refuse any update targeting an unknown or protected section before writing.
	orderedIDs := make([]string, 0, len(updates))
	for sid := range updates {
		orderedIDs = append(orderedIDs, sid)
	}
	sort.Strings(orderedIDs)
	for _, sid := range orderedIDs {
		sec, ok := sectionByID[sid]
		if !ok {
			return WorkspaceCommitResult{}, fmt.Errorf("DOC_SECTION_NOT_FOUND: %s", sid)
		}
		if sec.Protected {
			return WorkspaceCommitResult{}, fmt.Errorf("DOC_PROTECTED_SECTION_DENIED: %s", sid)
		}
	}

	revision := before.Revision
	changed := make([]string, 0, len(orderedIDs))
	readbackOK := true

	for _, sid := range orderedIDs {
		newContent := updates[sid]
		orig := sectionByID[sid]
		if newContent == orig.Content {
			continue
		}
		if len(newContent) > HardMaxDocPatchBytes {
			return WorkspaceCommitResult{}, fmt.Errorf("DOC_PATCH_TOO_LARGE: %d exceeds %d bytes", len(newContent), HardMaxDocPatchBytes)
		}
		opID := fmt.Sprintf("sidecar_%s_%s", sid, revision)
		patchRes, err := k.provider.Patch(ctx, PatchRequest{
			DocID:            docID,
			SectionID:        sid,
			ExpectedRevision: revision,
			OperationID:      opID,
			Mode:             "replace",
			Content:          newContent,
		})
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
			readbackOK = false
			return WorkspaceCommitResult{}, errors.New("DOC_READBACK_MISMATCH")
		}
		changed = append(changed, sid)
	}

	// Verify every protected section remained byte-identical after writes.
	protectedIntact := true
	for sid, expectedHash := range protectedHashes {
		afterText, readErr := k.provider.ReadSection(ctx, docID, sid)
		if readErr != nil || sha256Hex(afterText) != expectedHash {
			protectedIntact = false
			return WorkspaceCommitResult{}, errors.New(CodeReadbackProtectedChanged)
		}
	}

	// Deterministic doc-craft & structural summary check via SkeletonSummary.
	nodes, summary, _, err := k.SkeletonSummary(ctx, docID, true)
	if err != nil {
		return WorkspaceCommitResult{}, err
	}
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
	passed := len(changed) > 0 && protectedIntact && readbackOK && craftPassed && cardCount >= minCards

	return WorkspaceCommitResult{
		Passed:          passed,
		Revision:        revision,
		ChangedSections: changed,
		ProtectedIntact: protectedIntact,
		ReadbackOK:      readbackOK,
		CraftPassed:     craftPassed,
		CardCount:       cardCount,
		Summary:         summary,
		Sections:        statuses,
	}, nil
}
