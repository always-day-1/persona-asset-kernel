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

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

const (
	DefaultMaxDocOutputChars = 4000
	HardMaxDocOutputChars    = 16000
	HardMaxDocPatchBytes     = 32768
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
	if err := validateTargets(outline, allowed); err != nil {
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
		SectionID string `json:"section_id"`
		Mode      string `json:"mode,omitempty"`
		Content   string `json:"content"`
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
	binding := receipt.BindingNone
	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersion
		r.TaskID = taskID
		r.Domain = "doc"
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
		for i, u := range r.ArtifactURLs {
			r.ArtifactURLs[i] = receipt.NormalizeArtifactURL(u)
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

	maxOutput := req.MaxOutputChars
	if maxOutput <= 0 {
		maxOutput = DefaultMaxDocOutputChars
	}
	if maxOutput > HardMaxDocOutputChars {
		maxOutput = HardMaxDocOutputChars
	}
	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 1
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

	sectionContext := map[string]string{}
	blocks := map[string]json.RawMessage{}
	for secID := range allowedSet {
		snap, readErr := k.snapshot(ctx, req.DocID, secID, meta.Revision)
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
		promptPayload, _ := json.Marshal(map[string]any{
			"intent":           req.Intent,
			"doc_id":           req.DocID,
			"allowed_sections": req.AllowedSections,
			"max_output_chars": maxOutput,
			"sections":         sectionContext,
			"acceptance_contract": map[string]any{
				"must_change": req.MustChange,
				"must_not":    req.MustNot,
				"invariants":  req.Invariants,
			},
			"previous_error_codes": lastErrCodes,
		})
		resp, callErr := k.llm.Complete(turnCtx, llm.CompletionRequest{
			Pool:       req.Pool,
			TraceTag:   traceTag,
			TraceAudit: &docAudit,
			SystemPrompt: "You are a bounded document editor inside an asset kernel. " +
				"Return ONLY JSON matching {\"patches\":[{\"section_id\":\"...\",\"mode\":\"replace|append\",\"content\":\"...\"}]}. " +
				"Touch ONLY allowed_sections and obey max_output_chars. Satisfy acceptance_contract: change every must_change section, " +
				"never add lines matching must_not, and keep invariant counts (key numbers, links) unchanged.",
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
		for _, p := range plan.Patches {
			if !allowedSet[p.SectionID] || seen[p.SectionID] ||
				(p.Mode != "" && p.Mode != "replace" && p.Mode != "append") || len(p.Content) > HardMaxDocPatchBytes {
				scopeViolation = true
				break
			}
			seen[p.SectionID] = true
			totalChars += len([]rune(p.Content))
			if totalChars > maxOutput {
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
			proposed[sec] = expectedContent(meta, sectionContext[sec], p.Mode, p.Content)
			steps = append(steps, writeStep{
				PatchRequest:    PatchRequest{DocID: req.DocID, SectionID: sec, Mode: p.Mode, Content: p.Content},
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
			return finalize(receipt.ControlPlaneReceipt{
				Status:         status,
				GateSummary:    fmt.Sprintf("%s(op=%s)", out.codes[0], out.id),
				ErrorCodes:     out.codes,
				Metrics:        receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}
		var urls []string
		if meta.URL != "" {
			urls = append(urls, meta.URL)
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
				ArtifactURLs:   urls,
				NextActionType: receipt.NextActionEscalateInnerBrain,
			})
		}

		return finalize(receipt.ControlPlaneReceipt{
			Status:           receipt.StatusOK,
			CheckpointSHA256: receipt.Checkpoint("doc", []any{req, k.cfg.InnerLLM}, []any{base.revision, base.outline, base.pinned, base.protected}, artSHA),
			GateSummary:      fmt.Sprintf("PASS(sections=%d,chars=%d/%d)", appliedCount, totalChars, maxOutput),
			ErrorCodes:       []string{},
			Metrics:          receipt.Metrics{Turns: turnsUsed, DiffFilesCount: appliedCount},
			ArtifactURLs:     urls,
			NextActionType:   receipt.NextActionNone,
		})
	}

	return finalize(receipt.ControlPlaneReceipt{
		Status:         receipt.StatusBudgetExceeded,
		GateSummary:    fmt.Sprintf("FAIL(turns=%d/%d)", turnsUsed, maxTurns),
		ErrorCodes:     append([]string{receipt.CodeBudgetExceeded}, lastErrCodes...),
		Metrics:        receipt.Metrics{Turns: turnsUsed},
		NextActionType: receipt.NextActionEscalateInnerBrain,
	})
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
