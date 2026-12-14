package repokernel

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

// PlanBinding is the pre-registered assertion part of a repository request.
type PlanBinding = assertion.Request

// bindPlan resolves the plan for root. Every gate_pass assertion must name an
// enabled server preset; a set that fails is never registered.
func (k *Kernel) bindPlan(p PlanBinding, root string, allowed []string, invariants []packet.Invariant) (*assertion.Binding, *receipt.ControlPlaneReceipt) {
	for _, inv := range invariants {
		if !selectorsAllowed(inv.Paths, allowed) {
			denied := assertionDenied(assertion.ErrInvalid)
			return nil, &denied
		}
	}
	bound, err := assertion.Bind(p.PlanID, p.PreRegisteredAssertions, p.AssertionsSHA256, assertion.DomainRepo, root, p.Registrant, func(compiled *assertion.Compiled) error {
		for _, check := range compiled.Assertions {
			if check.ReadsContent() && !selectorsAllowed(check.Units, allowed) {
				return assertion.ErrInvalid
			}
		}
		return k.checkPresets(compiled)
	})
	if errors.Is(err, errPresetDenied) {
		return nil, &receipt.ControlPlaneReceipt{
			Status: receipt.StatusPolicyDenied, GateSummary: "GATE_POLICY_DENIED",
			ErrorCodes:     []string{"GATE_COMMAND_DENIED", assertion.ErrInvalid.Error()},
			NextActionType: receipt.NextActionConfirmPolicy,
		}
	}
	if err != nil {
		denied := assertionDenied(err)
		return nil, &denied
	}
	return bound, nil
}

func selectorsAllowed(selectors, allowed []string) bool {
	for _, selector := range selectors {
		if pathAllowed(selector, allowed) {
			continue
		}
		matched := false
		if strings.ContainsAny(selector, "*?[") {
			for _, target := range allowed {
				if packet.MatchGlob(selector, target) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type scopedContent struct {
	repoSnapshotView
	allowed []string
}

func (view scopedContent) Units() []string {
	var units []string
	for _, unit := range view.repoSnapshotView.Units() {
		if pathAllowed(unit, view.allowed) {
			units = append(units, unit)
		}
	}
	return units
}

func (view scopedContent) Before(unit string) string {
	if !pathAllowed(unit, view.allowed) {
		return ""
	}
	return view.repoSnapshotView.Before(unit)
}

func (view scopedContent) After(unit string) string {
	if !pathAllowed(unit, view.allowed) {
		return ""
	}
	return view.repoSnapshotView.After(unit)
}

var errPresetDenied = errors.New("GATE_COMMAND_DENIED")

func (k *Kernel) checkPresets(c *assertion.Compiled) error {
	for _, gate := range c.Gates() {
		if _, err := k.recipe(gate, 0); err != nil {
			return errPresetDenied
		}
	}
	return nil
}

func assertionDenied(err error) receipt.ControlPlaneReceipt {
	code := assertion.Code(err)
	return receipt.ControlPlaneReceipt{
		Status: receipt.StatusPolicyDenied, GateSummary: code,
		ErrorCodes: []string{code}, NextActionType: receipt.NextActionConfirmPolicy,
	}
}

// RegisterPlan registers pre-registered assertions for a repository plan
// without executing anything.
func (k *Kernel) RegisterPlan(ctx context.Context, worktree string, p PlanBinding) (assertion.Record, bool, error) {
	root, err := k.authorizedRepo(ctx, worktree)
	if err != nil {
		return assertion.Record{}, false, errors.New("WORKTREE_DENIED")
	}
	compiled, err := assertion.Compile(assertion.DomainRepo, p.PreRegisteredAssertions)
	if err != nil {
		return assertion.Record{}, false, fmt.Errorf("%w: %v", assertion.ErrInvalid, err)
	}
	if err := k.checkPresets(compiled); err != nil {
		return assertion.Record{}, false, err
	}
	return assertion.Register(p.PlanID, assertion.DomainRepo, root, p.Registrant, compiled)
}

// gateCache keeps preset results for one candidate tree so a preset named by
// both the contract and an assertion runs once.
type gateCache map[string]VerifyGateResult

func (cache gateCache) requiredDiagnostic(bound *assertion.Binding) *receipt.GateDiagnostic {
	for _, check := range bound.Assertions {
		if check.Kind == assertion.KindGatePass && !check.Optional {
			if result := cache[check.Gate]; !result.Passed && result.Diagnostic != nil {
				return result.Diagnostic
			}
		}
	}
	return nil
}

// keep records a contract gate result only when it ran with server defaults;
// caller byproduct globs or timeouts must not relax an assertion gate.
func (c gateCache) keep(g packet.ExecutableGate, res VerifyGateResult) {
	if len(g.ByproductGlobs) == 0 && g.TimeoutSeconds == 0 {
		c[g.Command] = res
	}
}

// evaluatePlan judges every registered assertion on the candidate tree. Gate
// assertions run server presets on the same isolated copy as contract gates.
func (k *Kernel) evaluatePlan(ctx context.Context, taskID string, batch *gateBatch, bound *assertion.Binding, view scopedContent, changes []packet.Change, cache gateCache) ([]receipt.AssertionRow, error) {
	var runErr error
	tree := view.after.fingerprint()
	rows, witnessErr := bound.Evaluate(assertion.Input{
		TaskID:   taskID,
		Snapshot: view,
		Changes:  changes,
		Custom: func(a assertion.Assertion) assertion.Outcome {
			switch a.Kind {
			case assertion.KindGatePass:
				res, err := k.contractGate(ctx, batch, cache, view.after, packet.ExecutableGate{Command: a.Gate})
				if err != nil {
					runErr = err
					return assertion.Outcome{Diagnostic: "GATE_UNAVAILABLE"}
				}
				passed := res.Passed && res.ExitCode == 0
				return assertion.Outcome{Passed: passed, Diagnostic: fmt.Sprintf("GATE_EXIT(%d)", res.ExitCode), Evidence: []any{a.Gate, res.ExitCode, res.RuleCodes, tree}}
			case assertion.KindSymbolChanged:
				return symbolChanged(view.repoSnapshotView, a.Units[0], a.Symbol)
			}
			return assertion.Outcome{Diagnostic: "NOT_EVALUATED"}
		},
	})
	if runErr != nil {
		return rows, runErr
	}
	if witnessErr != nil {
		return rows, errAssertionWitness
	}
	return rows, nil
}

var errAssertionWitness = errors.New("AUDIT_WITNESS_FAILED")

// planFailure maps an evaluation error to a receipt.
func planFailure(err error) receipt.ControlPlaneReceipt {
	if errors.Is(err, errAssertionWitness) {
		return repoFailure(errAssertionWitness.Error())
	}
	return repoFailure("GATE_SANDBOX_FAILED")
}

// symbolChanged compares the complete definitions of symbol in rel before
// and after the change.
func symbolChanged(view repoSnapshotView, rel, symbol string) assertion.Outcome {
	_, locator := languageOf(rel)
	if locator == nil {
		return assertion.Outcome{Diagnostic: "SYMBOL_LANGUAGE_UNSUPPORTED"}
	}
	spans := func(text string) (string, []defSpan) {
		lines := strings.Split(text, "\n")
		defs := locator.definitions([]byte(text), lines, symbol, false)
		var body []string
		for _, d := range defs {
			if d.Start >= 1 && d.End <= len(lines) && d.Start <= d.End {
				body = append(body, lines[d.Start-1:d.End]...)
			}
		}
		return strings.Join(body, "\n"), defs
	}
	before, _ := spans(view.Before(rel))
	after, defs := spans(view.After(rel))
	evidence := []any{rel, symbol, len(defs), sha(before), sha(after)}
	switch {
	case len(defs) == 0:
		return assertion.Outcome{Diagnostic: "SYMBOL_NOT_FOUND", Evidence: evidence}
	case before == after:
		return assertion.Outcome{Diagnostic: "SYMBOL_UNCHANGED", Evidence: evidence}
	}
	return assertion.Outcome{Passed: true, Evidence: evidence}
}

func sha(s string) string { return llm.SHA256Hex([]byte(s)) }
