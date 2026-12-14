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

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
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
	id       string
	revision string
	patched  map[string]bool
	readback readbackResult
	codes    []string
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
	if snap.Revision != revision || !snap.CanPatch || !snap.Complete || snap.Truncated ||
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

func (k *Kernel) executeWrites(ctx context.Context, taskID, docID string, base docBaseline, steps []writeStep, units []string, contract *packet.Compiled) writeOutcome {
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
	case base.checked:
		op.WriteMode = "revision_checked"
		if nextRevision(base.revision) == "" {
			return op.saveDraft("DOC_REVISION_INVALID")
		}
		for _, step := range steps {
			if !base.pinned[step.SectionID].CanPatch {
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
		result, err := k.provider.Patch(ctx, step.PatchRequest)
		if base.checked && index == 0 && err == nil && result.DraftOnly && !result.Applied && !result.Uncertain &&
			result.DocID == docID && result.SectionID == step.SectionID && result.OperationID == step.OperationID {
			switch result.ErrorCode {
			case "DOC_BASE_CHANGED", "DOC_BLOCK_UNSUPPORTED", "DOC_BLOCK_IDENTITY_INVALID", "DOC_SNAPSHOT_INCOMPLETE":
				return op.saveDraft(result.ErrorCode)
			default:
				return op.saveDraft("")
			}
		}
		if err != nil || !result.Applied || result.Uncertain || result.DraftOnly ||
			base.checked && (result.OperationID != step.OperationID || result.Revision != nextRevision(out.revision)) ||
			result.DocID != docID || result.SectionID != step.SectionID ||
			strings.TrimSpace(result.Revision) == "" || result.Revision == out.revision {
			out.codes = []string{"DOC_PATCH_FAILED"}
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
			current, err := k.provider.Meta(ctx, docID)
			if err != nil || base.conditional && !current.ConditionalWrite || base.checked && !current.RevisionCheckedWrite ||
				checkRevision(current, docID, out.revision) != nil {
				out.codes = []string{errBaseChanged.Error()}
				break
			}
			interim := k.readBack(ctx, docID, out.revision, base, out.patched, units, &packet.Compiled{})
			if len(interim.codes) != 0 || !matchesProposal(interim.committed[step.SectionID], step.ExpectedContent) {
				out.codes = []string{"DOC_READBACK_FAILED"}
				break
			}
		}
	}

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	before, beforeErr := k.provider.Meta(readCtx, docID)
	rb := k.readBack(readCtx, docID, before.Revision, base, out.patched, units, contract)
	after, afterErr := k.provider.Meta(readCtx, docID)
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
	out.readback = rb
	op.Observed, op.ObservedOutline, op.ObservedRevision = rb.observed, rb.outline, after.Revision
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
