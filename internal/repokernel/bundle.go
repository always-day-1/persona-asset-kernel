package repokernel

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

var bundleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// bundleState is the ledger of one cross-packet change set. The baseline is
// captured when the first packet of the bundle starts.
type bundleState struct {
	root     string
	baseline *wtSnapshot
	packets  map[string]packetLedger // task_id -> final packet state
	closed   bool
}

// packetLedger is the last receipt status and artifact binding of a packet.
type packetLedger struct {
	status  string
	binding string
}

func (k *Kernel) openBundle(ctx context.Context, bundleID, root string) error {
	k.mu.Lock()
	b, ok := k.bundles[bundleID]
	k.mu.Unlock()
	if ok {
		if b.root != root {
			return errors.New("bundle bound to another worktree")
		}
		return nil
	}
	snap, err := takeSnapshot(ctx, root)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if existing, ok := k.bundles[bundleID]; ok {
		if existing.root != root {
			return errors.New("bundle bound to another worktree")
		}
		return nil
	}
	k.bundles[bundleID] = &bundleState{root: root, baseline: snap, packets: map[string]packetLedger{}}
	return nil
}

func (k *Kernel) recordBundlePacket(bundleID, root, taskID, status, binding string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if b, ok := k.bundles[bundleID]; ok && b.root == root {
		b.packets[taskID] = packetLedger{status: status, binding: binding}
	}
}

// BundleCloseRequest closes a bundle with cross-packet joint gates.
type BundleCloseRequest struct {
	Worktree string `json:"worktree"`
	packet.JointContract
}

// CloseBundle verifies every required packet of a bundle passed, then runs the
// joint gates and joint invariants against the bundle baseline.
func (k *Kernel) CloseBundle(ctx context.Context, req BundleCloseRequest) receipt.ControlPlaneReceipt {
	start := time.Now()
	taskID := "bundle-" + req.BundleID
	// Bundle audit counts packets by their own final state, so a failed
	// bundle still shows which packets completed and carry bound digests.
	audit := &receipt.AuditStatus{Level: receipt.AuditLevelBundle, ArtifactBinding: receipt.BindingNone}
	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersion
		r.TaskID = taskID
		r.Domain = "repo"
		r.Metrics.DurationMs = time.Since(start).Milliseconds()
		r.Audit = audit
		clean, _ := receipt.RedactWithPolicy(r, k.receiptPolicy())
		return clean
	}
	joint, err := req.JointContract.Validate()
	if err != nil || strings.TrimSpace(req.Worktree) == "" {
		taskID = "bundle-invalid"
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "CONTRACT_INVALID",
			ErrorCodes:     []string{packet.CodeContractInvalid},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	root := ""
	if abs, err := filepath.Abs(req.Worktree); err == nil {
		root = gitTopLevel(ctx, abs)
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil && root != "" {
		root = resolved
	}

	k.mu.Lock()
	b, ok := k.bundles[req.BundleID]
	var missing, failed, disabled int
	if ok && b.root == root {
		for _, id := range req.RequiredPackets {
			led, seen := b.packets[strings.TrimSpace(id)]
			switch {
			case !seen:
				missing++
			case led.status != receipt.StatusOK:
				failed++
			default:
				audit.PacketsOK++
			}
			if seen && led.status == receipt.StatusOK {
				switch led.binding {
				case receipt.BindingBound:
					audit.PacketsBound++
				case receipt.BindingDisabled:
					disabled++
				}
			}
		}
	}
	k.mu.Unlock()
	audit.PacketsMissing = missing
	audit.PacketsNotOK = failed
	switch {
	case audit.PacketsOK == 0:
	case audit.PacketsBound == audit.PacketsOK:
		audit.ArtifactBinding = receipt.BindingBound
	case disabled == audit.PacketsOK:
		audit.ArtifactBinding = receipt.BindingDisabled
	default:
		// OK packets disagree on binding (e.g. trace toggled mid-bundle).
		audit.ArtifactBinding = receipt.BindingFailed
	}
	if !ok || root == "" || b.root != root {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusPolicyDenied,
			GateSummary:    "BUNDLE_UNKNOWN",
			ErrorCodes:     []string{"BUNDLE_UNKNOWN"},
			NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	if audit.ArtifactBinding == receipt.BindingFailed {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "BUNDLE_AUDIT_INCOMPLETE",
			ErrorCodes:     []string{"BUNDLE_ARTIFACT_BINDING_INCONSISTENT"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}
	if missing > 0 || failed > 0 {
		var codes []string
		if missing > 0 {
			codes = append(codes, "BUNDLE_PACKET_MISSING")
		}
		if failed > 0 {
			codes = append(codes, "BUNDLE_PACKET_NOT_OK")
		}
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusGateFailed,
			GateSummary:    fmt.Sprintf("BUNDLE_INCOMPLETE(missing=%d,failed=%d)", missing, failed),
			ErrorCodes:     codes,
			NextActionType: receipt.NextActionFixGate,
		})
	}

	unlock := k.lockWorktree(root)
	defer unlock()

	passed := 0
	var codes []string
	for _, g := range joint.ExecutableGates {
		// Joint gates must not edit the tree: only byproducts are tolerated.
		res, _, _ := k.runGate(ctx, gateRun{
			worktree:       root,
			gate:           g.Command,
			timeoutSeconds: g.TimeoutSeconds,
			byproducts:     g.ByproductGlobs,
			enforceScope:   true,
		})
		if res.Passed && res.ExitCode == 0 {
			passed++
			continue
		}
		codes = append(codes, "JOINT_GATE_FAILED:"+packet.CodeID(g.ID))
		codes = append(codes, res.RuleCodes...)
	}
	delta, err := deltaSince(ctx, b.baseline)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusError,
			GateSummary:    "GIT_DIFF_CHECK_FAILED",
			ErrorCodes:     []string{"GIT_DIFF_FAILED"},
			NextActionType: receipt.NextActionEscalateInnerBrain,
		})
	}
	vs := joint.CheckInvariants(newRepoSnapshotView(ctx, b.baseline, delta))
	codes = append(codes, violationCodes(vs)...)

	if passed == len(joint.ExecutableGates) && len(vs) == 0 {
		k.mu.Lock()
		b.closed = true
		k.mu.Unlock()
		return finalize(receipt.ControlPlaneReceipt{
			Status:         receipt.StatusOK,
			GateSummary:    fmt.Sprintf("BUNDLE_PASS(packets=%d,joint_gates=%d/%d)", len(req.RequiredPackets), passed, len(joint.ExecutableGates)),
			ErrorCodes:     []string{},
			Metrics:        receipt.Metrics{DiffFilesCount: len(delta)},
			NextActionType: receipt.NextActionReviewDraftPR,
		})
	}
	return finalize(receipt.ControlPlaneReceipt{
		Status:         receipt.StatusGateFailed,
		GateSummary:    fmt.Sprintf("BUNDLE_FAIL(joint_gates=%d/%d,invariants_broken=%d)", passed, len(joint.ExecutableGates), len(vs)),
		ErrorCodes:     codes,
		Metrics:        receipt.Metrics{DiffFilesCount: len(delta)},
		NextActionType: receipt.NextActionFixGate,
	})
}
