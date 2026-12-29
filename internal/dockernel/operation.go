package dockernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DocJournalDirEnv   = "ASSET_KERNEL_DOC_JOURNAL_DIR"
	CodeDraftOnly      = "DOC_DRAFT_ONLY"
	CodeWriteUncertain = "DOC_WRITE_UNCERTAIN"
	CodeJournalFailed  = "DOC_JOURNAL_FAILED"
)

// errProtected refuses any write that covers a provider-marked protected
// section, without the draft fallback of other pre-write refusals.
var errProtected = errors.New("DOC_SECTION_PROTECTED")

func validateTargets(outline []OutlineNode, allowed map[string]bool) error {
	if len(allowed) == 0 {
		return errors.New("DOC_SCOPE_REQUIRED")
	}
	seen := map[string]bool{}
	inside, ancestor := outlineScopes(outline, allowed)
	for index, node := range outline {
		if strings.TrimSpace(node.SectionID) == "" || seen[node.SectionID] || node.Level < 1 {
			return errors.New("DOC_BLOCK_IDENTITY_INVALID")
		}
		if inside[index] && allowed[node.SectionID] {
			return errors.New("DOC_TARGETS_OVERLAP")
		}
		if node.Protected && (inside[index] || ancestor[index] || allowed[node.SectionID]) {
			return errProtected
		}
		seen[node.SectionID] = true
	}
	for section := range allowed {
		if !seen[section] || section == "0" || section == "-1" {
			return errors.New("DOC_SECTION_NOT_FOUND")
		}
	}
	return nil
}

func checkRevision(meta DocMeta, docID, expected string) error {
	if meta.DocID != docID || expected != "" && expected != meta.Revision {
		return errBaseChanged
	}
	return nil
}

func snapshotError(err error) string {
	switch {
	case errors.Is(err, errIncomplete):
		return errIncomplete.Error()
	case errors.Is(err, errBaseChanged):
		return errBaseChanged.Error()
	case errors.Is(err, errIdentity):
		return errIdentity.Error()
	case errors.Is(err, errProtectedSectionMissing):
		return errProtectedSectionMissing.Error()
	default:
		return "DOC_READ_SECTION_FAILED"
	}
}

type writeStep struct {
	PatchRequest
	ExpectedContent string `json:"expected_content"`
	AckRevision     string `json:"ack_revision,omitempty"`
}

type operation struct {
	ID               string                     `json:"operation_id"`
	TaskID           string                     `json:"task_id,omitempty"`
	DocID            string                     `json:"doc_id"`
	State            string                     `json:"state"`
	WriteMode        string                     `json:"write_mode"`
	Revision         string                     `json:"base_revision"`
	Before           map[string]pinnedSection   `json:"before"`
	Outline          []OutlineNode              `json:"outline"`
	Protected        map[string]string          `json:"protected"`
	Steps            []writeStep                `json:"steps"`
	ObservedRevision string                     `json:"observed_revision,omitempty"`
	Observed         map[string]sectionSnapshot `json:"observed,omitempty"`
	ObservedOutline  []OutlineNode              `json:"observed_outline,omitempty"`
	Codes            []string                   `json:"codes,omitempty"`
	dir              string
}

func (op *operation) prepare() error {
	root := os.Getenv(DocJournalDirEnv)
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		root = filepath.Join(home, ".local", "state", "persona-asset-kernel", "doc-operations")
	}
	if !filepath.IsAbs(root) {
		return errors.New(CodeJournalFailed)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New(CodeJournalFailed)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	op.ID = hex.EncodeToString(nonce[:])
	op.dir = filepath.Join(root, op.ID)
	if err := os.Mkdir(op.dir, 0o700); err != nil {
		return err
	}
	return syncDir(root)
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

func (op *operation) save(state string) error {
	op.State = state
	file, err := os.CreateTemp(op.dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(op)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(op.dir, "operation.json")); err != nil {
		return err
	}
	return syncDir(op.dir)
}

type writeOutcome struct {
	id        string
	revision  string
	patched   map[string]bool
	readback  readbackResult
	codes     []string
	failCode  string
	uncertain bool
	// writeAttempted is true once the first Patch call was emitted (the write
	// may still be unacknowledged).
	writeAttempted bool
	// abortCode/abortReason capture a context deadline/cancel that stopped the
	// write loop, so the commit boundary can emit DOC_COMMIT_TIMEOUT /
	// REQUEST_CANCELLED instead of a generic failure.
	abortCode   string
	abortReason string
	abortCause  error
}

// classifyAbort maps a context/provider interruption to the stable lifecycle
// code and reason. It returns ok=false for ordinary deterministic failures.
func classifyAbort(err error) (code, reason string, ok bool) {
	if err == nil {
		return "", "", false
	}
	var pce *ProviderCallError
	if errors.As(err, &pce) {
		switch pce.Kind {
		case "deadline_exceeded":
			return CodeCommitTimeout, "deadline_exceeded", true
		case "cancelled":
			return CodeRequestCancelled, "cancelled", true
		}
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return CodeCommitTimeout, "deadline_exceeded", true
	case errors.Is(err, context.Canceled):
		return CodeRequestCancelled, "cancelled", true
	}
	return "", "", false
}

func (op *operation) saveDraft(reason string) writeOutcome {
	op.Codes = []string{CodeDraftOnly}
	if reason != "" {
		op.Codes = append(op.Codes, reason)
	}
	if err := op.save("draft"); err != nil {
		return writeOutcome{id: op.ID, codes: []string{CodeJournalFailed}}
	}
	return writeOutcome{id: op.ID, codes: op.Codes}
}

func nextRevision(current string) string {
	version, err := strconv.ParseUint(current, 10, 63)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != current {
		return ""
	}
	return strconv.FormatUint(version+1, 10)
}

func (k *Kernel) checkedPreflight(ctx context.Context, docID, revision string, target pinnedSection) error {
	snap, err := k.snapshot(ctx, docID, target.SectionID, revision)
	if err != nil {
		return err
	}
	if snap.Revision != revision || !canPatchExplicitTrue(snap.CanPatch) || !snap.Complete || snap.Truncated ||
		snap.Content != target.Content || !slices.Equal(snap.Blocks, target.Blocks) {
		return errBaseChanged
	}
	current, err := k.provider.Meta(ctx, docID)
	if err != nil {
		return err
	}
	if !current.RevisionCheckedWrite || checkRevision(current, docID, revision) != nil {
		return errBaseChanged
	}
	return nil
}

func (k *Kernel) executeWrites(ctx context.Context, taskID, docID string, base docBaseline, steps []writeStep, units []string) writeOutcome {
	op := operation{
		TaskID: taskID, DocID: docID, Revision: base.revision, Before: base.pinned,
		Outline: base.outline, Protected: base.protected, Steps: steps,
	}
	out := writeOutcome{patched: map[string]bool{}, revision: base.revision}
	if err := op.prepare(); err != nil {
		out.codes = []string{CodeJournalFailed}
		return out
	}
	out.id = op.ID
	switch {
	case base.conditional:
		op.WriteMode = "conditional"
		for _, step := range steps {
			if canPatchExplicitFalse(base.pinned[step.SectionID].CanPatch) {
				op.Codes = []string{CodeBlockUnsupported}
				if saveErr := op.save("rejected"); saveErr != nil {
					return writeOutcome{id: op.ID, codes: []string{CodeJournalFailed}}
				}
				return writeOutcome{id: op.ID, revision: out.revision, patched: out.patched, codes: []string{CodeBlockUnsupported}}
			}
		}
	case base.checked:
		op.WriteMode = "revision_checked"
		if nextRevision(base.revision) == "" {
			return op.saveDraft("DOC_REVISION_INVALID")
		}
		for _, step := range steps {
			if !canPatchExplicitTrue(base.pinned[step.SectionID].CanPatch) {
				return op.saveDraft("DOC_BLOCK_UNSUPPORTED")
			}
		}
		if _, busy := k.inFlight.LoadOrStore(docID, struct{}{}); busy {
			return op.saveDraft("DOC_WRITE_BUSY")
		}
		defer k.inFlight.Delete(docID)
	default:
		op.WriteMode = "draft"
		return op.saveDraft(base.draftReason)
	}
	for index := range steps {
		step := &steps[index]
		step.ExpectedRevision = out.revision
		step.OperationID = op.ID + "-" + strconv.Itoa(index)
		if base.checked {
			step.BeforeBlocks = base.pinned[step.SectionID].Blocks
		}
		if err := op.save("pending"); err != nil {
			out.codes = []string{CodeJournalFailed}
			if index == 0 {
				return out
			}
			break
		}
		if base.checked {
			if err := k.checkedPreflight(ctx, docID, out.revision, base.pinned[step.SectionID]); err != nil {
				if index == 0 {
					return op.saveDraft(snapshotError(err))
				}
				out.codes = []string{snapshotError(err)}
				break
			}
		}
		out.writeAttempted = true
		result, err := k.provider.Patch(ctx, step.PatchRequest)
		// DOC_WRITE_DISABLED and DOC_BLOCK_UNSUPPORTED on the first step with
		// zero writes are deterministic policy/capability refusals (zero-write,
		// no reconciliation required).
		sameTarget := (result.DocID == "" || result.DocID == docID) &&
			(result.SectionID == "" || result.SectionID == step.SectionID)
		if index == 0 && len(out.patched) == 0 && !result.Applied && !result.Uncertain && sameTarget {
			var zeroWriteCode string
			switch {
			case (errors.Is(err, errWriteDisabled) && result.ErrorCode == "") ||
				(err == nil && result.OperationID == step.OperationID && result.ErrorCode == CodeWriteDisabled):
				zeroWriteCode = CodeWriteDisabled
			case !(base.checked && result.DraftOnly) &&
				((errors.Is(err, errBlockUnsupported) && result.ErrorCode == "") ||
					(err == nil && result.OperationID == step.OperationID && result.ErrorCode == CodeBlockUnsupported)):
				zeroWriteCode = CodeBlockUnsupported
			}
			if zeroWriteCode != "" {
				op.Codes = []string{zeroWriteCode}
				if saveErr := op.save("rejected"); saveErr != nil {
					return writeOutcome{id: op.ID, codes: []string{CodeJournalFailed}}
				}
				return writeOutcome{id: op.ID, revision: out.revision, patched: out.patched, codes: []string{zeroWriteCode}}
			}
		}
		// DOC_OPERATION_CONFLICT never downgrades to a safe draft: the prior
		// operation's outcome is unknown unless verified.
		opConflict := errors.Is(err, errOperationConflict) || result.ErrorCode == CodeOperationConflict
		if !opConflict && base.checked && index == 0 && err == nil && result.DraftOnly && !result.Applied && !result.Uncertain &&
			result.DocID == docID && result.SectionID == step.SectionID && result.OperationID == step.OperationID {
			switch result.ErrorCode {
			case "DOC_BASE_CHANGED", "DOC_BLOCK_UNSUPPORTED", "DOC_BLOCK_IDENTITY_INVALID", "DOC_SNAPSHOT_INCOMPLETE":
				return op.saveDraft(result.ErrorCode)
			default:
				return op.saveDraft("")
			}
		}
		if err != nil || !result.Applied || result.Uncertain || result.DraftOnly || opConflict ||
			base.checked && (result.OperationID != step.OperationID || result.Revision != nextRevision(out.revision)) ||
			result.DocID != docID || result.SectionID != step.SectionID ||
			strings.TrimSpace(result.Revision) == "" || result.Revision == out.revision {
			out.uncertain = result.Uncertain || opConflict ||
				slices.Contains([]string{"DOC_ACK_INVALID", "DOC_READBACK_MISMATCH", CodeOperationConflict}, result.ErrorCode)
			out.codes = []string{patchFailureCode(err, result)}
			if code, reason, ok := classifyAbort(err); ok {
				out.abortCode, out.abortReason, out.abortCause = code, reason, err
			}
			break
		}
		step.AckRevision = result.Revision
		out.revision = result.Revision
		out.patched[step.SectionID] = true
		if err := op.save("acknowledged"); err != nil {
			out.codes = []string{CodeJournalFailed}
			break
		}
		if index+1 < len(steps) {
			if ctx.Err() != nil {
				// Cancellation landed after this ack but before the next step:
				// do not start another Meta/readback or Patch.
				code, reason, _ := classifyAbort(ctx.Err())
				if code == "" {
					code, reason = CodeWriteUncertain, "interrupted"
				}
				out.abortCode, out.abortReason, out.abortCause = code, reason, ctx.Err()
				out.codes = []string{code}
				break
			}
			current, err := k.provider.Meta(ctx, docID)
			if err != nil || base.conditional && !current.ConditionalWrite || base.checked && !current.RevisionCheckedWrite ||
				checkRevision(current, docID, out.revision) != nil {
				out.codes = []string{errBaseChanged.Error()}
				break
			}
			interim := k.readBack(ctx, docID, out.revision, base, out.patched, units)
			if len(interim.codes) != 0 || !matchesProposal(interim.committed[step.SectionID], step.ExpectedContent) {
				out.codes = []string{"DOC_READBACK_FAILED"}
				break
			}
		}
	}

	var rb readbackResult
	var afterRevision string
	if ctx.Err() != nil {
		// The write context was cancelled/timed out: do NOT start new Meta or
		// readback reads (a patch may already be in flight). Record the abort
		// code and persist an uncertain journal entry so the ack state is
		// recoverable instead of being reported as a clean no-write.
		code, reason, _ := classifyAbort(ctx.Err())
		if code == "" {
			code, reason = out.abortCode, out.abortReason
		}
		if out.abortCause == nil {
			out.abortCause = ctx.Err()
		}
		if out.abortCode == "" && code != "" {
			out.abortCode, out.abortReason = code, reason
		}
		if code != "" && !slices.Contains(out.codes, code) {
			out.codes = append(out.codes, code)
		}
	} else {
		// Derive the readback window from the shared write context (never
		// WithoutCancel): external cancellation must stop post-write reads.
		readCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		before, beforeErr := k.provider.Meta(readCtx, docID)
		rb = k.readBack(readCtx, docID, before.Revision, base, out.patched, units)
		after, afterErr := k.provider.Meta(readCtx, docID)
		afterRevision = after.Revision
		if beforeErr != nil || afterErr != nil || checkRevision(before, docID, out.revision) != nil ||
			checkRevision(after, docID, out.revision) != nil {
			rb.codes = append(rb.codes, "DOC_READBACK_FAILED")
		}
		for _, step := range steps {
			if step.AckRevision != "" && !matchesProposal(rb.committed[step.SectionID], step.ExpectedContent) {
				rb.codes = append(rb.codes, "DOC_READBACK_MISMATCH")
				break
			}
		}
	}
	out.readback = rb
	op.Observed, op.ObservedOutline, op.ObservedRevision = rb.observed, rb.outline, afterRevision
	out.codes = append(out.codes, rb.codes...)
	state := "verified"
	if len(out.codes) > 0 {
		state = "uncertain"
		out.codes = append([]string{CodeWriteUncertain}, out.codes...)
	}
	op.Codes = out.codes
	if err := op.save(state); err != nil {
		if !slices.Contains(out.codes, CodeWriteUncertain) {
			out.codes = append(out.codes, CodeWriteUncertain)
		}
		out.codes = append(out.codes, CodeJournalFailed)
	}
	return out
}

func matchesProposal(observed, proposed string) bool {
	return observed == proposed || observed == proposed+"\n"
}

// patchFailureCode extracts the stable machine code from a provider error or
// PatchResult, falling back to DOC_PATCH_FAILED when the failure has no code.
func patchFailureCode(err error, result PatchResult) string {
	if code, _, ok := classifyAbort(err); ok {
		return code
	}
	if result.ErrorCode != "" {
		code := strings.TrimSpace(result.ErrorCode)
		if head, _, _ := strings.Cut(code, ":"); head != "" {
			head = strings.TrimSpace(head)
			if isKnownDocCode(head) {
				return head
			}
		}
		// Unknown provider-controlled codes fall through to the stable
		// DOC_PATCH_FAILED envelope instead of reaching L1 verbatim.
	}
	if err != nil {
		head := err.Error()
		if h, _, ok := strings.Cut(head, ":"); ok {
			head = h
		}
		if h, _, ok := strings.Cut(head, "("); ok {
			head = h
		}
		head = strings.TrimSpace(head)
		if head != "" && isKnownDocCode(head) {
			return head
		}
	}
	return "DOC_PATCH_FAILED"
}

func isKnownDocCode(code string) bool {
	if knownL1Codes[code] {
		return true
	}
	switch code {
	case "REVISION_CONFLICT", "REVISION_MISMATCH":
		return true
	}
	return false
}
