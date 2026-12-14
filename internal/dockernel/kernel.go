package dockernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

const (
	DefaultMaxDocOutputChars = 16000
	HardMaxDocOutputChars    = 32000
	HardMaxDocPatchBytes     = 65536
	maxReadOnlyContextBytes  = 48000
	maxReadOnlySectionBytes  = 16000
)

type Kernel struct {
	cfg      *config.Config
	provider DocProvider
	llm      llm.Client
	inFlight sync.Map
}

func New(cfg *config.Config, provider DocProvider, llmClient llm.Client) *Kernel {
	return &Kernel{
		cfg:      cfg,
		provider: provider,
		llm:      llmClient,
	}
}

// Outline is a 0-LLM deterministic primitive returning section structure.
func (k *Kernel) Outline(ctx context.Context, docID string) ([]OutlineNode, error) {
	if strings.TrimSpace(docID) == "" {
		return nil, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return nil, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	return k.provider.Outline(ctx, docID)
}

// Meta is a 0-LLM deterministic primitive returning document metadata.
func (k *Kernel) Meta(ctx context.Context, docID string) (DocMeta, error) {
	if strings.TrimSpace(docID) == "" {
		return DocMeta{}, errors.New("doc_id is required")
	}
	if k.provider == nil {
		return DocMeta{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	return k.provider.Meta(ctx, docID)
}

// Move is a 0-LLM deterministic primitive moving a document to a target folder.
func (k *Kernel) Move(ctx context.Context, docID, targetFolder string) (MoveResult, error) {
	if strings.TrimSpace(docID) == "" || strings.TrimSpace(targetFolder) == "" {
		return MoveResult{}, errors.New("doc_id and target_folder are required")
	}
	if k.provider == nil {
		return MoveResult{}, errors.New("DOC_PROVIDER_UNCONFIGURED")
	}
	return k.provider.Move(ctx, docID, targetFolder)
}

// Patch is a 0-LLM deterministic primitive applying a bounded section patch.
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
	if assertion.Halted(assertion.DomainDoc, req.DocID) {
		return PatchResult{}, assertion.ErrHalted
	}
	meta, err := k.provider.Meta(ctx, req.DocID)
	if err != nil {
		return PatchResult{}, errors.New("DOC_META_FAILED")
	}
	beforeWriteError := func(err error) (PatchResult, error) {
		if meta.ConditionalWrite || !meta.RevisionCheckedWrite || meta.DocID != req.DocID {
			return PatchResult{}, err
		}
		base := docBaseline{revision: meta.Revision, draftReason: err.Error()}
		out := k.executeWrites(ctx, "", req.DocID, base, []writeStep{{PatchRequest: req}}, nil, nil)
		return patchOutcome(req, meta, out)
	}
	if err := checkRevision(meta, req.DocID, req.ExpectedRevision); err != nil {
		return beforeWriteError(err)
	}
	outline, err := k.outlineAt(ctx, req.DocID, meta.Revision)
	if err != nil {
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
	pinned := pinSections(outline, map[string]string{req.SectionID: snap.Content}, map[string]json.RawMessage{req.SectionID: snap.Blocks})
	base, err := k.captureBaseline(ctx, req.DocID, req.ExpectedRevision, meta, outline, pinned, allowed)
	if err != nil {
		if meta.ConditionalWrite || !meta.RevisionCheckedWrite {
			return PatchResult{}, errors.New(snapshotError(err))
		}
		base.checked, base.draftReason = false, snapshotError(err)
	}
	expected := expectedContent(meta, snap.Content, req.Mode, req.Content)
	out := k.executeWrites(ctx, "", req.DocID, base,
		[]writeStep{{PatchRequest: req, ExpectedContent: expected}}, []string{req.SectionID}, &packet.Compiled{})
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

type DocExecPacketRequest struct {
	TaskID           string   `json:"task_id"`
	DocID            string   `json:"doc_id"`
	ExpectedRevision string   `json:"expected_revision,omitempty"`
	Intent           string   `json:"intent"`
	AllowedSections  []string `json:"allowed_sections"`
	MaxOutputChars   int      `json:"max_output_chars,omitempty"`
	MaxTurns         int      `json:"max_turns,omitempty"`
	Pool             string   `json:"pool,omitempty"`

	// Acceptance contract over section ids (units are allowed_sections).
	MustChange []packet.MustChange `json:"must_change,omitempty"`
	MustNot    []packet.MustNot    `json:"must_not,omitempty"`
	Invariants []packet.Invariant  `json:"invariants,omitempty"`

	assertion.Request
}

// sectionView adapts proposed section content to packet.Snapshot.
type sectionView struct {
	units  []string
	before map[string]string
	after  map[string]string
}

func (v sectionView) Units() []string           { return v.units }
func (v sectionView) Before(unit string) string { return v.before[unit] }
func (v sectionView) After(unit string) string {
	if a, ok := v.after[unit]; ok {
		return a
	}
	return v.before[unit]
}

func violationCodes(vs []packet.Violation) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.ErrorCode())
	}
	return out
}

type docLLMPlan struct {
	Patches []struct {
		SectionID string   `json:"section_id"`
		Mode      string   `json:"mode,omitempty"`
		Content   *string  `json:"content"`
		Chunks    []string `json:"chunks,omitempty"`
	} `json:"patches"`
}

// ExecPacket executes a bounded inner-model document transformation over explicit
// allowed_sections and returns a strictly redacted ControlPlaneReceipt. The
// write is judged on what the provider committed: sections are pinned by id,
// heading, level and content before the write, read back by the same ids
// afterwards, and OK requires every patched section to have changed, no new
// duplicate heading, intact boundaries and protected sections, the contract
// to hold on the committed bytes, and the artifact digest to be bound.
func (k *Kernel) ExecPacket(ctx context.Context, req DocExecPacketRequest) receipt.ControlPlaneReceipt {
	start := time.Now()
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		taskID = fmt.Sprintf("doc-%d", start.UnixMilli())
	}

	var attempts llm.AttemptTally
	var bound *assertion.Binding
	binding := receipt.BindingNone
	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersion
		r.TaskID = taskID
		r.Domain = "doc"
		if bound != nil {
			r.PlanID, r.AssertionsSHA256 = bound.PlanID, bound.Fingerprint
		}
		r.Metrics.DurationMs = time.Since(start).Milliseconds()
		if r.Status != receipt.StatusOK && binding == receipt.BindingBound {
			binding = receipt.BindingNone
		}
		r.Audit = &receipt.AuditStatus{
			Level:           receipt.AuditLevelPacket,
			Attempts:        attempts.Total,
			AttemptsOK:      attempts.Total - attempts.Failed,
			AttemptsError:   attempts.Failed,
			ArtifactBinding: binding,
		}
		clean, _ := receipt.RedactWithPolicy(r, receipt.Policy{AllowedArtifactHosts: k.cfg.Receipt.AllowedArtifactHosts})
		return clean
	}

	if strings.TrimSpace(req.DocID) == "" || strings.TrimSpace(req.Intent) == "" {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "INVALID_INPUT",
			ErrorCodes:     []string{"DOC_PACKET_INVALID_INPUT"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}
	if len(req.AllowedSections) == 0 {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "MISSING_ALLOWED_SECTIONS",
			ErrorCodes:     []string{"DOC_SCOPE_REQUIRED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	contract, cErr := packet.Contract{MustChange: req.MustChange, MustNot: req.MustNot, Invariants: req.Invariants}.Compile()
	if cErr != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "CONTRACT_INVALID",
			ErrorCodes:     []string{packet.CodeContractInvalid},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if k.provider == nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "PROVIDER_MISSING",
			ErrorCodes:     []string{"DOC_PROVIDER_UNCONFIGURED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if k.llm == nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "INNER_LLM_MISSING",
			ErrorCodes:     []string{"INNER_LLM_UNCONFIGURED"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	// A target halted by a failed read-back assertion accepts no further
	// writes; pre-registered assertions bind before any read or model call.
	if assertion.Halted(assertion.DomainDoc, req.DocID) {
		return finalize(planDenied(assertion.ErrHalted))
	}
	if req.PlanID == "" && (len(req.PreRegisteredAssertions) > 0 || req.AssertionsSHA256 != "") {
		return finalize(planDenied(assertion.ErrPlanRequired))
	}

	maxOutput := req.MaxOutputChars
	if maxOutput <= 0 {
		maxOutput = DefaultMaxDocOutputChars
	}
	if maxOutput > HardMaxDocOutputChars {
		maxOutput = HardMaxDocOutputChars
	}
	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		if k.cfg != nil && k.cfg.DefaultMaxTurns > 0 {
			maxTurns = k.cfg.DefaultMaxTurns
		} else {
			maxTurns = 3
		}
	}
	if maxTurns > config.HardMaxTurns {
		maxTurns = config.HardMaxTurns
	}

	allowedSet := map[string]bool{}
	for _, s := range req.AllowedSections {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			allowedSet[trimmed] = true
		}
	}

	meta, err := k.provider.Meta(ctx, req.DocID)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "DOC_META_FAIL",
			ErrorCodes:     []string{"DOC_META_FAILED"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}

	if err := checkRevision(meta, req.DocID, req.ExpectedRevision); err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "DOC_BASE_CHANGED",
			ErrorCodes: []string{errBaseChanged.Error()}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	outline, err := k.outlineAt(ctx, req.DocID, meta.Revision)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "DOC_OUTLINE_FAIL",
			ErrorCodes:     []string{"DOC_OUTLINE_FAILED"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}

	if err := validateTargets(outline, allowedSet); err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "DOC_SCOPE_INVALID",
			ErrorCodes: []string{err.Error()}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	for _, inv := range req.Invariants {
		for _, selector := range inv.Paths {
			matched := false
			for _, node := range outline {
				if packet.MatchGlob(selector, node.SectionID) {
					if !allowedSet[node.SectionID] || node.Protected {
						return finalize(planDenied(assertion.ErrInvalid))
					}
					matched = true
				}
			}
			if !matched {
				return finalize(planDenied(assertion.ErrInvalid))
			}
		}
	}
	// Assertions bind once the outline is known, before any section body is
	// read; a set naming unknown sections is never registered.
	var bindErr error
	if bound, bindErr = assertion.Bind(req.PlanID, req.PreRegisteredAssertions, req.AssertionsSHA256, assertion.DomainDoc, req.DocID, req.Registrant,
		func(c *assertion.Compiled) error {
			if !unitsInOutline(outline, c.Units()) {
				return fmt.Errorf("%w: unknown section", assertion.ErrInvalid)
			}
			for _, check := range c.Assertions {
				if check.ReadsContent() {
					for _, section := range check.Units {
						if !allowedSet[section] {
							return assertion.ErrInvalid
						}
					}
				}
			}
			return nil
		}); bindErr != nil {
		return finalize(planDenied(bindErr))
	}
	var planUnits []string
	if bound != nil {
		planUnits = bound.Units()
	}

	sectionContext := map[string]string{}
	blocks := map[string]json.RawMessage{}
	planReads := k.reads(req.DocID, meta.Revision)
	for secID := range allowedSet {
		snap, readErr := planReads.snapshot(ctx, secID)
		if readErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "DOC_READ_FAIL",
				ErrorCodes:     []string{snapshotError(readErr)},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		sectionContext[secID] = snap.Content
		blocks[secID] = snap.Blocks
	}
	// Sections named only by assertions (e.g. no-touch zones) are read for
	// verification; they are never sent to the model.
	planBefore := map[string]string{}
	for sec, text := range sectionContext {
		planBefore[sec] = text
	}
	for _, sec := range planUnits {
		if _, ok := planBefore[sec]; ok {
			continue
		}
		snap, readErr := planReads.snapshot(ctx, sec)
		if readErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status: receipt.StatusError, GateSummary: "DOC_READ_FAIL",
				ErrorCodes: []string{snapshotError(readErr)}, NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		planBefore[sec] = snap.Content
	}
	planAll := make([]string, 0, len(planBefore))
	for sec := range planBefore {
		planAll = append(planAll, sec)
	}
	sort.Strings(planAll)

	// Collect bounded in-domain read-only reference context from the rest of
	// the document (prioritizing protected data/anchor sections, then sibling
	// sections). This stays strictly inside L2 and is never patchable.
	type outlineEntry struct {
		SectionID string `json:"section_id"`
		Level     int    `json:"level"`
		Heading   string `json:"heading"`
		Protected bool   `json:"protected,omitempty"`
	}
	docOutline := make([]outlineEntry, 0, len(outline))
	firstEditableSection := ""
	var refOrder []string
	var siblingOrder []string
	for _, node := range outline {
		docOutline = append(docOutline, outlineEntry{
			SectionID: node.SectionID,
			Level:     node.Level,
			Heading:   node.Heading,
			Protected: node.Protected,
		})
		if firstEditableSection == "" && !node.Protected {
			firstEditableSection = node.SectionID
		}
		if allowedSet[node.SectionID] {
			continue
		}
		if node.Protected {
			refOrder = append(refOrder, node.SectionID)
		} else {
			siblingOrder = append(siblingOrder, node.SectionID)
		}
	}
	refOrder = append(refOrder, siblingOrder...)
	readOnlyContext := map[string]string{}
	readOnlyFull := map[string]string{}
	refBudget := maxReadOnlyContextBytes
	for _, secID := range refOrder {
		snap, readErr := planReads.snapshot(ctx, secID)
		if readErr != nil {
			continue
		}
		readOnlyFull[secID] = snap.Content
		if refBudget <= 0 {
			continue
		}
		snippet := snap.Content
		if len(snippet) > maxReadOnlySectionBytes {
			snippet = truncateUTF8(snippet, maxReadOnlySectionBytes) + "\n...[truncated]"
		}
		if len(snippet) > refBudget {
			if refBudget < 512 {
				continue
			}
			snippet = truncateUTF8(snippet, refBudget) + "\n...[truncated]"
		}
		readOnlyContext[secID] = snippet
		refBudget -= len(snippet)
	}

	var sectionUnits []string
	for secID := range allowedSet {
		sectionUnits = append(sectionUnits, secID)
	}
	sort.Strings(sectionUnits)

	// Pin the stable identity of every allowed section before any write and
	// describe exactly what the model is fed (full section snapshots).
	pinned := pinSections(outline, sectionContext, blocks)
	inputs := &llm.InputWitness{}
	keepBlobs := llm.WitnessEnabled()
	for _, sec := range sectionUnits {
		text := sectionContext[sec]
		lines := countLines(text)
		sum := llm.SHA256Hex([]byte(text))
		if keepBlobs {
			inputs.AddBlob([]byte(text))
		}
		var ranges [][2]int
		if lines > 0 {
			ranges = [][2]int{{1, lines}}
		}
		inputs.Entries = append(inputs.Entries, llm.InputWitnessEntry{
			Path: sec, Mode: "section", WorktreeFileSHA256: sum, SourceBytes: len(text), SourceLines: lines,
			RawSliceSHA256: sum, RawBytes: len(text), EffectiveStartLine: min(1, lines), EffectiveEndLine: lines,
			EffectiveBytes: len(text), EffectiveRanges: ranges, EffectiveSliceSHA256: sum,
		})
	}

	var lastErrCodes []string
	var executedTraceTags []string
	var matrix []receipt.AssertionRow
	turnsUsed := 0
	baseCtxAudit, _ := llm.TraceAuditFromContext(ctx)
	for turn := 1; turn <= maxTurns; turn++ {
		turnsUsed = turn
		docAudit := llm.NotApplicableSliceAudit()
		docAudit.Witness = inputs
		if baseCtxAudit.ArtifactSHA256 != "" {
			docAudit.ArtifactSHA256 = baseCtxAudit.ArtifactSHA256
		}
		traceTag := fmt.Sprintf("%s/turn-%d", taskID, turn)
		turnCtx := llm.WithTraceAudit(ctx, docAudit)
		acceptance := map[string]any{
			"must_change": req.MustChange,
			"must_not":    req.MustNot,
			"invariants":  req.Invariants,
		}
		if bound != nil {
			acceptance["pre_registered_assertions"] = bound.Assertions
		}
		promptPayload, _ := json.Marshal(map[string]any{
			"intent":               req.Intent,
			"doc_id":               req.DocID,
			"allowed_sections":     req.AllowedSections,
			"max_output_chars":     maxOutput,
			"document_outline":     docOutline,
			"sections":             sectionContext,
			"read_only_context":    readOnlyContext,
			"acceptance_contract":  acceptance,
			"previous_error_codes": lastErrCodes,
		})
		resp, callErr := k.llm.Complete(turnCtx, llm.CompletionRequest{
			FormatFeedback: func(raw string) string {
				if plan, err := decodeDocPlan(raw); err != nil || len(plan.Patches) == 0 {
					return "patches must be a nonempty array with exactly one of content or chunks per patch"
				}
				return ""
			},
			Pool:       req.Pool,
			TraceTag:   traceTag,
			TraceAudit: &docAudit,
			SystemPrompt: "You are a bounded document editor inside an asset kernel. " +
				"Return ONLY JSON matching {\"patches\":[{\"section_id\":\"...\",\"mode\":\"replace|append\",\"content\":\"...\"}]}. " +
				"For large sections use chunks (1-8 strings, joined verbatim) instead of content. One patch per section, up to 65536 UTF-8 bytes after joining. " +
				"Touch ONLY allowed_sections and obey max_output_chars. Treat document_outline and read_only_context as strictly READ-ONLY reference (never emit patches for them), and ground facts, figures, and terminology accurately in sections and read_only_context without inventing unverified numbers or silently dropping verified metrics; clearly separate verified facts, plans, and gaps. " +
				"Follow document craft rules: keep Markdown headings at depth <= 3 (never use #### or deeper; use bold text instead); keep every Markdown table <= 12 data rows and <= 6 columns; never emit boilerplate fluff or native whiteboard tags/links (<whiteboard or 原生画板链接/嵌入); never emit external http(s) src/href links. " +
				"When editing the document's first non-protected section, include clear conclusion/summary AND decision/next-step/risk markers within the first 30 lines. " +
				"When visual cards are requested, emit one self-contained top-level <svg ...>...</svg> block per card (inline styles only, no external links, avoid nested <div style=...> wrappers). " +
				"Satisfy acceptance_contract: change every must_change section, never add lines matching must_not, and keep invariant counts (key numbers, links) unchanged. " +
				"If previous_error_codes is non-empty, fix every listed code before returning.",
			UserPrompt: string(promptPayload),
		})
		attempts.Add(resp, callErr)
		if callErr != nil {
			errCode := "INNER_LLM_CALL_FAILED"
			status := receipt.StatusError
			auditCode := llm.AuditFailureCode(callErr)
			switch {
			case auditCode != "":
				errCode = auditCode
			case strings.Contains(callErr.Error(), "POLICY_DENIED"):
				errCode = "INNER_LLM_POOL_DENIED"
				status = receipt.StatusPolicyDenied
			case strings.Contains(callErr.Error(), "AUDIT_WITNESS"):
				errCode = "AUDIT_WITNESS_FAILED"
			}
			return finalize(receipt.ControlPlaneReceipt{
				Status:         status,
				GateSummary:    "INNER_LLM_BLOCKED",
				ErrorCodes:     []string{errCode},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionConfirmPolicy,
			})
		}
		executedTraceTags = append(executedTraceTags, traceTag)

		plan, parseErr := decodeDocPlan(resp.Content)
		if parseErr != nil || len(plan.Patches) == 0 {
			lastErrCodes = []string{"DOC_PLAN_INVALID_JSON"}
			continue
		}

		// Deterministic pre-apply validation: scope & character budget.
		scopeViolation := false
		budgetViolation := false
		totalChars := 0
		seen := map[string]bool{}
		contents := make(map[string]string)
		for _, p := range plan.Patches {
			if !allowedSet[p.SectionID] || seen[p.SectionID] ||
				(p.Mode != "" && p.Mode != "replace" && p.Mode != "append") {
				scopeViolation = true
				break
			}
			seen[p.SectionID] = true
			if p.Content != nil {
				contents[p.SectionID] = *p.Content
			} else {
				contents[p.SectionID] = strings.Join(p.Chunks, "")
			}
			totalChars += utf8.RuneCountInString(contents[p.SectionID])
			if totalChars > maxOutput || len(contents[p.SectionID]) > HardMaxDocPatchBytes {
				budgetViolation = true
				break
			}
		}
		if scopeViolation {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusOutOfBoundsReverted,
				GateSummary:    "SCOPE_VIOLATION_BLOCKED",
				ErrorCodes:     []string{receipt.CodeOutOfBoundsReverted, "DOC_SECTION_OUT_OF_BOUNDS"},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		if budgetViolation {
			lastErrCodes = []string{"DOC_OUTPUT_BUDGET_EXCEEDED"}
			continue
		}

		// Acceptance contract is checked on the proposed content before any
		// write reaches the provider.
		proposed := map[string]string{}
		var steps []writeStep
		for _, p := range plan.Patches {
			sec := p.SectionID
			if p.Mode == "" {
				p.Mode = "replace"
			}
			proposed[sec] = expectedContent(meta, sectionContext[sec], p.Mode, contents[sec])
			steps = append(steps, writeStep{
				PatchRequest:    PatchRequest{DocID: req.DocID, SectionID: sec, Mode: p.Mode, Content: contents[sec]},
				ExpectedContent: proposed[sec],
			})
		}
		var changes []packet.Change
		for _, sec := range sectionUnits {
			if after, ok := proposed[sec]; ok {
				changes = append(changes, packet.Change{Path: sec, Before: sectionContext[sec], After: after, BeforeExists: true, AfterExists: true})
			}
		}
		if vs := contract.CheckMustNot(changes); len(vs) > 0 {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusPolicyDenied,
				GateSummary:    fmt.Sprintf("MUST_NOT_BLOCKED(hits=%d)", len(vs)),
				ErrorCodes:     violationCodes(vs),
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		vs := contract.CheckMustChange(changes)
		vs = append(vs, contract.CheckInvariants(sectionView{units: sectionUnits, before: sectionContext, after: proposed})...)
		if len(vs) > 0 {
			lastErrCodes = violationCodes(vs)
			continue
		}
		if craftErrs := checkProposedCraft(proposed, firstEditableSection, turn < maxTurns); len(craftErrs) > 0 {
			lastErrCodes = craftErrs
			continue
		}
		// Pre-registered assertions are judged on the proposal before any
		// write; a failing required assertion stops the write and is fed back.
		if bound != nil {
			rows, evalErr := evaluateDocPlan(taskID, bound, planView{units: planAll, before: planBefore, after: proposed}, meta.Revision, "")
			if evalErr != nil {
				return finalize(receipt.ControlPlaneReceipt{
					Status: receipt.StatusError, GateSummary: "ARTIFACT_AUDIT_FAILED",
					ErrorCodes: []string{"AUDIT_WITNESS_FAILED"}, Metrics: receipt.Metrics{Turns: turnsUsed},
					NextActionType: receipt.NextActionEscalateInnerBrain,
				})
			}
			matrix = rows
			if codes := bound.Failures(rows); len(codes) > 0 {
				lastErrCodes = codes
				continue
			}
		}

		// Re-read right before writing: the base must be exactly what the
		// model saw, and protected sections are snapshotted for read-back.
		base, baseErr := k.captureBaseline(ctx, req.DocID, req.ExpectedRevision, meta, outline, pinned, allowedSet)
		if baseErr != nil && meta.RevisionCheckedWrite && !meta.ConditionalWrite {
			base.checked, base.draftReason = false, snapshotError(baseErr)
		} else if baseErr != nil {
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "DOC_BASE_CHECK_FAIL",
				ErrorCodes:     []string{snapshotError(baseErr)},
				Metrics:        receipt.Metrics{Turns: turnsUsed},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		out := k.executeWrites(ctx, taskID, req.DocID, base, steps, sectionUnits, contract)
		patched, rb := out.patched, out.readback
		appliedCount := len(patched)
		// The read-back verifier judges every registered assertion on the
		// committed bytes. A failure halts the target: no later kernel write
		// reaches it until an operator reconciles it.
		judgeCommitted := func() []string {
			committed := map[string]string{}
			for sec, text := range rb.committed {
				committed[sec] = text
			}
			unreadable := false
			for _, sec := range planUnits {
				if _, ok := committed[sec]; ok {
					continue
				}
				var snap sectionSnapshot
				var readErr error
				if rb.reads != nil && rb.reads.revision == out.revision {
					snap, readErr = rb.reads.snapshot(ctx, sec)
				} else {
					snap, readErr = k.snapshot(ctx, req.DocID, sec, out.revision)
				}
				unreadable = unreadable || readErr != nil
				committed[sec] = snap.Content
			}
			rows, evalErr := evaluateDocPlan(taskID, bound, planView{units: planAll, before: planBefore, after: committed}, base.revision, out.revision)
			matrix = rows
			codes := bound.Blocking(rows)
			if unreadable {
				codes = append(codes, "DOC_READBACK_FAILED")
			}
			if evalErr != nil {
				codes = append(codes, "AUDIT_WITNESS_FAILED")
			}
			if len(codes) == 0 {
				return nil
			}
			codes = append([]string{CodeReadbackAssertionFailed}, codes...)
			if err := assertion.Halt(assertion.DomainDoc, req.DocID, bound.PlanID, CodeReadbackAssertionFailed); err != nil {
				return append(codes, "ASSERTION_REGISTRY_FAILED")
			}
			return append(codes, assertion.ErrHalted.Error())
		}
		if len(out.codes) > 0 {
			status := receipt.StatusGateFailed
			if slices.Contains(out.codes, CodeDraftOnly) {
				status = receipt.StatusPolicyDenied
			} else if slices.Contains(out.codes, CodeJournalFailed) {
				status = receipt.StatusError
			}
			if rb.observed != nil {
				rb.codes = out.codes
				if err := writeDocReadbackWitness(taskID, req.DocID, executedTraceTags, base, rb, patched, sectionUnits, ""); err != nil {
					out.codes = append(out.codes, "AUDIT_WITNESS_FAILED")
				}
			}
			// Something reached the document: judge what was committed.
			var rows []receipt.AssertionRow
			if bound != nil && appliedCount > 0 {
				out.codes = append(out.codes, judgeCommitted()...)
				rows = matrix
			}
			return finalize(receipt.ControlPlaneReceipt{
				Status:          status,
				GateSummary:     fmt.Sprintf("%s(op=%s)", out.codes[0], out.id),
				ErrorCodes:      out.codes,
				AssertionMatrix: rows,
				Metrics:         receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
				NextActionType:  receipt.NextActionEscalateInnerBrain,
			})
		}
		// The committed bytes are judged before any artifact digest is bound:
		// a write that fails read-back must never leave a bound digest in the
		// trace, only an unbound read-back witness.
		summary := ""
		planSHA := ""
		if bound != nil {
			if codes := judgeCommitted(); len(codes) > 0 {
				if rb.observed != nil {
					rb.codes = codes
					if err := writeDocReadbackWitness(taskID, req.DocID, executedTraceTags, base, rb, patched, sectionUnits, ""); err != nil {
						codes = append(codes, "AUDIT_WITNESS_FAILED")
					}
				}
				return finalize(receipt.ControlPlaneReceipt{
					Status:          receipt.StatusGateFailed,
					GateSummary:     fmt.Sprintf("%s(%s)", CodeReadbackAssertionFailed, assertion.Summary(matrix)),
					ErrorCodes:      codes,
					AssertionMatrix: matrix,
					Metrics:         receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
					NextActionType:  receipt.NextActionEscalateInnerBrain,
				})
			}
			summary = "," + assertion.Summary(matrix)
			planSHA = bound.Fingerprint
		}
		artSHA := computeDocArtifactSHA256(req.DocID, sectionUnits, committedPatched(rb.committed, patched))
		witnessErr := writeDocReadbackWitness(taskID, req.DocID, executedTraceTags, base, rb, patched, sectionUnits, artSHA)
		auditErr := witnessErr
		if auditErr == nil {
			if artSHA == "" {
				auditErr = errors.New("TRACE_ARTIFACT_BIND_FAILED: empty artifact digest")
			} else {
				binding, auditErr = bindDocArtifact(executedTraceTags, artSHA, attempts, k.cfg.InnerLLM.RequireAudit)
			}
		}
		if auditErr != nil {
			code := "TRACE_ARTIFACT_BIND_FAILED"
			if witnessErr != nil {
				code = "AUDIT_WITNESS_FAILED"
			}
			binding = receipt.BindingFailed
			return finalize(receipt.ControlPlaneReceipt{
				Status:         receipt.StatusError,
				GateSummary:    "ARTIFACT_AUDIT_FAILED",
				ErrorCodes:     []string{code},
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		committedAll := map[string]string{}
		for sec, text := range readOnlyFull {
			committedAll[sec] = text
		}
		for sec, text := range sectionContext {
			committedAll[sec] = text
		}
		for sec, text := range rb.committed {
			committedAll[sec] = text
		}
		docSum := summarizeDocumentBodies(outline, out.revision, committedAll)
		craftFlag := 0
		if docSum.CraftChecksPassed {
			craftFlag = 1
		}
		gateSummary := fmt.Sprintf("PASS(sections=%d,chars=%d/%d,cards=%d,craft=%d,tbl=%dx%d%s)",
			appliedCount, totalChars, maxOutput, docSum.TotalCards, craftFlag, docSum.MaxTableRows, docSum.MaxTableCols, summary)
		if !receipt.ValidGateSummary(gateSummary) {
			gateSummary = fmt.Sprintf("PASS(sections=%d,chars=%d/%d%s)", appliedCount, totalChars, maxOutput, summary)
		}

		return finalize(receipt.ControlPlaneReceipt{
			Status:           receipt.StatusOK,
			Revision:         out.revision,
			CheckpointSHA256: receipt.Checkpoint("doc", []any{req, k.cfg.InnerLLM, planSHA}, []any{base.revision, base.outline, base.pinned, base.protected}, artSHA),
			GateSummary:      gateSummary,
			AssertionMatrix:  matrix,
			ErrorCodes:       []string{},
			Metrics:          receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
			NextActionType:   receipt.NextActionNone,
		})
	}

	return finalize(receipt.ControlPlaneReceipt{
		Status:          receipt.StatusBudgetExceeded,
		GateSummary:     fmt.Sprintf("FAIL(turns=%d/%d)", turnsUsed, maxTurns),
		AssertionMatrix: matrix,
		ErrorCodes:      append([]string{receipt.CodeBudgetExceeded}, lastErrCodes...),
		Metrics:         receipt.Metrics{Turns: turnsUsed},
		NextActionType:  receipt.NextActionEscalateInnerBrain,
	})
}

func planDenied(err error) receipt.ControlPlaneReceipt {
	code := assertion.Code(err)
	return receipt.ControlPlaneReceipt{
		Status: receipt.StatusPolicyDenied, GateSummary: code,
		ErrorCodes: []string{code}, NextActionType: receipt.NextActionConfirmPolicy,
	}
}

// committedPatched keeps the read-back bytes of the sections that were patched.
func committedPatched(committed map[string]string, patched map[string]bool) map[string]string {
	out := map[string]string{}
	for sec, text := range committed {
		if patched[sec] {
			out[sec] = text
		}
	}
	return out
}

// bindDocArtifact strictly binds artSHA to the packet's successful trace
// lines; a disabled trace is reported as such and is not an error.
func bindDocArtifact(traceTags []string, artSHA string, attempts llm.AttemptTally, required bool) (string, error) {
	if err := attempts.BindTraceArtifacts(traceTags, artSHA, required); err != nil {
		if !required && errors.Is(err, llm.ErrTraceDisabled) {
			return receipt.BindingDisabled, nil
		}
		return receipt.BindingFailed, err
	}
	return receipt.BindingBound, nil
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(strings.TrimSuffix(s, "\n"), "\n") + 1
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// checkProposedCraft performs deterministic document-craft checks on proposed
// section patches before any write reaches the provider so the inner model can
// self-repair structural defects within its turn budget.
func checkProposedCraft(proposed map[string]string, firstEditableSection string, allowFirstScreenRepair bool) []string {
	var codes []string
	add := func(code string) {
		if !slices.Contains(codes, code) {
			codes = append(codes, code)
		}
	}
	for sec, text := range proposed {
		slots := sectionSlots(text)
		if slots.DeepHeadings > 0 {
			add("DOC_CRAFT_DEEP_HEADING")
		}
		if slots.MaxTableRows > 12 || slots.MaxTableCols > 6 {
			add("DOC_CRAFT_TABLE_LIMIT")
		}
		if slots.WhiteboardRefs > 0 {
			add("DOC_CRAFT_WHITEBOARD_RESIDUAL")
		}
		if slots.ExternalMediaRefs > 0 {
			add("DOC_CRAFT_EXTERNAL_MEDIA")
		}
		if allowFirstScreenRepair && sec == firstEditableSection && utf8.RuneCountInString(text) >= 200 && !hasFirstScreenConclusion(text) {
			add("DOC_CRAFT_FIRST_SCREEN_MISSING")
		}
	}
	return codes
}

// computeDocArtifactSHA256 digests the committed (read-back) bytes of the
// patched sections, identified by their stable section ids.
func computeDocArtifactSHA256(docID string, sectionUnits []string, committed map[string]string) string {
	type secDigest struct {
		DocID         string `json:"doc_id"`
		SectionID     string `json:"section_id"`
		ContentSHA256 string `json:"content_sha256"`
	}
	items := make([]secDigest, 0, len(committed))
	for _, sec := range sectionUnits {
		after, ok := committed[sec]
		if !ok {
			continue
		}
		items = append(items, secDigest{
			DocID:         strings.TrimSpace(docID),
			SectionID:     sec,
			ContentSHA256: llm.SHA256Hex([]byte(after)),
		})
	}
	if len(items) == 0 {
		return ""
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return llm.SHA256Hex(raw)
}

func decodeDocPlan(raw string) (docLLMPlan, error) {
	cleaned := extractJSONPayload(raw)
	var plan docLLMPlan
	if err := json.Unmarshal([]byte(cleaned), &plan); err != nil {
		return docLLMPlan{}, err
	}
	for _, patch := range plan.Patches {
		if (patch.Content != nil) == (patch.Chunks != nil) || patch.Chunks != nil && (len(patch.Chunks) == 0 || len(patch.Chunks) > 8) {
			return docLLMPlan{}, errors.New("DOC_PATCH_INVALID")
		}
	}
	return plan, nil
}

func extractJSONPayload(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "```json"); idx >= 0 {
		sub := s[idx+len("```json"):]
		if end := strings.Index(sub, "```"); end >= 0 {
			return strings.TrimSpace(sub[:end])
		}
	}
	if idx := strings.Index(s, "```"); idx >= 0 {
		sub := s[idx+len("```"):]
		if end := strings.Index(sub, "```"); end >= 0 {
			cand := strings.TrimSpace(sub[:end])
			if strings.HasPrefix(cand, "{") {
				return cand
			}
		}
	}
	first := strings.Index(s, "{")
	last := strings.LastIndex(s, "}")
	if first >= 0 && last > first {
		return strings.TrimSpace(s[first : last+1])
	}
	return s
}
