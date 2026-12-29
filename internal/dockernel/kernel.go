package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

const (
	HardMaxDocPatchBytes = 65536
)

type Kernel struct {
	cfg      *config.Config
	provider DocProvider
	llm      llm.Client
	inFlight sync.Map
	// commitLocks serializes workspace commits for one doc id so multi-section
	// commits never interleave at the journal/write boundary.
	commitLocks sync.Map
	// providerReadCalls counts section-read provider calls (observability).
	providerReadCalls atomic.Int64
}

func New(cfg *config.Config, provider DocProvider, llmClient llm.Client) *Kernel {
	return &Kernel{
		cfg:      cfg,
		provider: provider,
		llm:      llmClient,
	}
}

// Outline returns section structure from the configured DocProvider with
// domains.doc_protected_sections unioned in (failing closed if a configured
// protected section ID is missing from the outline).
func (k *Kernel) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	if strings.TrimSpace(docID) == "" {
		return nil, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return nil, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	outline, err := k.provider.Outline(ctx, docID)
	if err != nil {
		return nil, err
	}
	return k.applyConfiguredProtection(docID, outline)
}

// Meta returns document metadata from the configured DocProvider.
func (k *Kernel) Meta(ctx context.Context, docID string) (DocMeta, error) {
	if strings.TrimSpace(docID) == "" {
		return DocMeta{}, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return DocMeta{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	return k.provider.Meta(ctx, docID)
}

// Patch applies a bounded, revision-checked section patch with protected-section
// immutability and authoritative read-back verification.
func (k *Kernel) Patch(ctx context.Context, req PatchRequest) (PatchResult, error) {
	if strings.TrimSpace(req.DocID) == "" || strings.TrimSpace(req.SectionID) == "" {
		return PatchResult{}, errors.New("doc_id and section_id are required")
	}
	if len(req.Content) > HardMaxDocPatchBytes {
		return PatchResult{}, fmt.Errorf("DOC_PATCH_TOO_LARGE: %d exceeds %d bytes", len(req.Content), HardMaxDocPatchBytes)
	}
	if req.Mode == "" {
		req.Mode = "replace"
	}
	if req.Mode != "replace" && req.Mode != "append" {
		return PatchResult{}, fmt.Errorf("unsupported patch mode %q (expected replace or append)", req.Mode)
	}
	if k.provider == nil {
		return PatchResult{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	meta, err := k.provider.Meta(ctx, req.DocID)
	if err != nil {
		// Preserve the cause (context deadline/cancel, ProviderCallError) so
		// callers can classify timeout vs cancel instead of losing it to a
		// bare head code.
		return PatchResult{}, fmt.Errorf("%s: %w", CodeMetaFailed, err)
	}
	beforeWriteError := func(err error) (PatchResult, error) {
		if meta.ConditionalWrite || !meta.RevisionCheckedWrite || meta.DocID != req.DocID {
			return PatchResult{}, err
		}
		base := docBaseline{revision: meta.Revision, draftReason: err.Error()}
		out := k.executeWrites(ctx, "", req.DocID, base, []writeStep{{PatchRequest: req}}, nil)
		return patchOutcome(req, meta, out)
	}
	if err := checkRevision(meta, req.DocID, req.ExpectedRevision); err != nil {
		return beforeWriteError(err)
	}
	outline, err := k.outlineAt(ctx, req.DocID, meta.Revision)
	if err != nil {
		if errors.Is(err, errProtectedSectionMissing) {
			return PatchResult{}, err
		}
		return beforeWriteError(errors.New(snapshotError(err)))
	}
	allowed := map[string]bool{req.SectionID: true}
	if err := validateTargets(outline, allowed); errors.Is(err, errProtected) {
		return PatchResult{}, err
	} else if err != nil {
		return beforeWriteError(err)
	}
	snap, err := k.snapshot(ctx, req.DocID, req.SectionID, meta.Revision)
	if err != nil {
		return beforeWriteError(errors.New(snapshotError(err)))
	}
	if meta.ConditionalWrite && canPatchExplicitFalse(snap.CanPatch) {
		return PatchResult{DocID: req.DocID, SectionID: req.SectionID, ErrorCode: CodeBlockUnsupported}, errBlockUnsupported
	}
	pinned := pinSections(outline, map[string]string{req.SectionID: snap.Content}, map[string]json.RawMessage{req.SectionID: snap.Blocks})
	base, err := k.captureBaseline(ctx, req.DocID, req.ExpectedRevision, meta, outline, pinned, allowed)
	if err != nil {
		if errors.Is(err, errProtectedSectionMissing) {
			return PatchResult{}, err
		}
		if meta.ConditionalWrite || !meta.RevisionCheckedWrite {
			return PatchResult{}, errors.New(snapshotError(err))
		}
		base.checked, base.draftReason = false, snapshotError(err)
	}
	expected := expectedContent(meta, snap.Content, req.Mode, req.Content)
	out := k.executeWrites(ctx, "", req.DocID, base,
		[]writeStep{{PatchRequest: req, ExpectedContent: expected}}, []string{req.SectionID})
	return patchOutcome(req, meta, out)
}

func expectedContent(meta DocMeta, before, mode, content string) string {
	if mode == "append" {
		return before + "\n" + content
	}
	heading, _, found := strings.Cut(before, "\n")
	if meta.RevisionCheckedWrite && !meta.ConditionalWrite && found && strings.HasPrefix(heading, "#") && !strings.HasPrefix(content, "#") {
		return heading + "\n" + content
	}
	return content
}

func patchOutcome(req PatchRequest, meta DocMeta, out writeOutcome) (PatchResult, error) {
	result := PatchResult{
		DocID: req.DocID, SectionID: req.SectionID, OperationID: out.id,
		Applied: len(out.codes) == 0, DraftOnly: slices.Contains(out.codes, CodeDraftOnly),
		Uncertain: slices.Contains(out.codes, CodeWriteUncertain),
	}
	if len(out.codes) > 0 {
		result.ErrorCode = out.codes[0]
		if !result.DraftOnly {
			return result, fmt.Errorf("%s(operation_id=%s)", strings.Join(out.codes, ","), out.id)
		}
	} else {
		result.Revision = out.revision
		result.URL = meta.URL
	}
	return result, nil
}
