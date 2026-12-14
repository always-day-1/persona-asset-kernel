package repokernel

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

var bundleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// maxOpenBundles bounds the full-tree baselines a daemon keeps in memory.
const maxOpenBundles = 16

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
	allowed    []string
	checkpoint string
	status     string
	binding    string
}

func (k *Kernel) openBundle(bundleID string, snap *wtSnapshot) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if existing, ok := k.bundles[bundleID]; ok {
		if existing.closed || existing.root != snap.root {
			return errors.New("bundle bound to another worktree")
		}
		return nil
	}
	open := 0
	for _, b := range k.bundles {
		if !b.closed {
			open++
		}
	}
	if open >= maxOpenBundles {
		return errors.New("too many open bundles")
	}
	k.bundles[bundleID] = &bundleState{root: snap.root, baseline: snap, packets: map[string]packetLedger{}}
	return nil
}

func (k *Kernel) recordBundlePacket(bundleID, root, taskID string, result receipt.ControlPlaneReceipt, allowed []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if b, ok := k.bundles[bundleID]; ok && !b.closed && b.root == root {
		b.packets[taskID] = packetLedger{allowed: allowed, status: result.Status, binding: result.Audit.ArtifactBinding, checkpoint: result.CheckpointSHA256}
	}
}

// BundleCloseRequest closes a bundle with cross-packet joint gates.
type BundleCloseRequest struct {
	Checkpoints map[string]string `json:"checkpoints,omitempty"`
	Worktree    string            `json:"worktree"`
	packet.JointContract
	PlanBinding
}

// CloseBundle verifies every required packet of a bundle passed, then runs the
// joint gates and joint invariants against the bundle baseline.
func (k *Kernel) CloseBundle(ctx context.Context, req BundleCloseRequest) receipt.ControlPlaneReceipt {
	start := time.Now()
	taskID := "bundle-" + req.BundleID
	// Bundle audit counts packets by their own final state, so a failed
	// bundle still shows which packets completed and carry bound digests.
	audit := &receipt.AuditStatus{Level: receipt.AuditLevelBundle, ArtifactBinding: receipt.BindingNone}
	var bound *assertion.Binding
	finalize := func(r receipt.ControlPlaneReceipt) receipt.ControlPlaneReceipt {
		r.SchemaVersion = receipt.SchemaVersion
		r.TaskID = taskID
		r.Domain = "repo"
		r.Metrics.DurationMs = time.Since(start).Milliseconds()
		r.Audit = audit
		if bound != nil {
			r.PlanID, r.AssertionsSHA256 = bound.PlanID, bound.Fingerprint
		}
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
	if k.validateRecipes(joint.ExecutableGates) != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "GATE_POLICY_DENIED",
			ErrorCodes: []string{"GATE_COMMAND_DENIED"}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	root, err := k.authorizedRepo(ctx, req.Worktree)
	if err != nil {
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "WORKTREE_DENIED",
			ErrorCodes: []string{"WORKTREE_DENIED"}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	unlock := k.lockWorktree(root)
	defer unlock()
	if k.uncertain(root) {
		return finalize(repoFailure(errUncertain.Error()))
	}
	var allowed []string

	k.mu.Lock()
	b, ok := k.bundles[req.BundleID]
	if ok && b.closed {
		k.mu.Unlock()
		return finalize(receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "BUNDLE_CLOSED",
			ErrorCodes: []string{"BUNDLE_CLOSED"}, NextActionType: receipt.NextActionConfirmPolicy,
		})
	}
	var baseline *wtSnapshot
	var missing, failed, disabled int
	if ok && b.root == root {
		baseline = b.baseline
		if req.Checkpoints != nil {
			valid := len(req.Checkpoints) == len(req.RequiredPackets)
			for _, id := range req.RequiredPackets {
				value := req.Checkpoints[id]
				valid = valid && value != "" && b.packets[id].checkpoint == value
			}
			if !valid {
				k.mu.Unlock()
				return finalize(repoFailure("CHECKPOINT_MISMATCH"))
			}
		}
		for _, id := range req.RequiredPackets {
			led, seen := b.packets[strings.TrimSpace(id)]
			switch {
			case !seen:
				missing++
			case led.status != receipt.StatusOK:
				failed++
			default:
				audit.PacketsOK++
				allowed = append(allowed, led.allowed...)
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

	var denied *receipt.ControlPlaneReceipt
	if bound, denied = k.bindPlan(req.PlanBinding, root, allowed, joint.Invariants); denied != nil {
		return finalize(*denied)
	}
	current, err := k.takeSnapshot(ctx, root)
	if err != nil {
		return finalize(repoFailure("GIT_DIFF_FAILED"))
	}

	passed := 0
	var codes []string
	var diagnostic *receipt.GateDiagnostic
	cache := gateCache{}
	batch := &gateBatch{}
	defer batch.close()
	for _, g := range joint.ExecutableGates {
		// Joint gates must not edit the tree: only byproducts are tolerated.
		res, runErr := k.contractGate(ctx, batch, cache, current, g)
		if runErr != nil {
			return finalize(repoFailure(res.RuleCodes[0]))
		}
		if res.Passed && res.ExitCode == 0 {
			passed++
			continue
		}
		if diagnostic == nil {
			diagnostic = res.Diagnostic
		}
		codes = append(codes, "JOINT_GATE_FAILED:"+packet.CodeID(g.ID))
		codes = append(codes, res.RuleCodes...)
	}
	if !current.matches(ctx) {
		return finalize(repoFailure(errBaseChanged.Error()))
	}
	view := repoSnapshotView{before: baseline, after: current}
	delta := view.changes()
	content := scopedContent{view, allowed}
	vs := joint.CheckInvariants(content)
	codes = append(codes, violationCodes(vs)...)
	// A plan registered for the whole change set is judged on the bundle
	// delta against the bundle baseline.
	var matrix []receipt.AssertionRow
	var blocking []string
	summary := ""
	if bound != nil {
		var evalErr error
		if matrix, evalErr = k.evaluatePlan(ctx, taskID, batch, bound, content, delta, cache); evalErr != nil {
			return finalize(planFailure(evalErr))
		}
		blocking = bound.Blocking(matrix)
		if diagnostic == nil {
			diagnostic = cache.requiredDiagnostic(bound)
		}
		codes = append(codes, blocking...)
		summary = "," + assertion.Summary(matrix)
	}

	if passed == len(joint.ExecutableGates) && len(vs) == 0 && len(blocking) == 0 {
		// A closed bundle accepts no packets, so its full-tree baseline is
		// released at once instead of pinning memory for the daemon's life.
		k.mu.Lock()
		b.closed, b.baseline = true, nil
		k.mu.Unlock()
		return finalize(receipt.ControlPlaneReceipt{
			Status:          receipt.StatusOK,
			GateSummary:     fmt.Sprintf("BUNDLE_PASS(packets=%d,joint_gates=%d/%d%s)", len(req.RequiredPackets), passed, len(joint.ExecutableGates), summary),
			ErrorCodes:      []string{},
			AssertionMatrix: matrix,
			Metrics:         receipt.Metrics{DiffFilesCount: len(delta)},
			NextActionType:  receipt.NextActionReviewDraftPR,
		})
	}
	return finalize(receipt.ControlPlaneReceipt{
		Status:          receipt.StatusGateFailed,
		GateSummary:     fmt.Sprintf("BUNDLE_FAIL(joint_gates=%d/%d,invariants_broken=%d%s)", passed, len(joint.ExecutableGates), len(vs), summary),
		Diagnostic:      diagnostic,
		AssertionMatrix: matrix,
		ErrorCodes:      codes,
		Metrics:         receipt.Metrics{DiffFilesCount: len(delta)},
		NextActionType:  receipt.NextActionFixGate,
	})
}
