package dockernel

import (
	"context"
	"fmt"
	"strconv"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

const CodeReadbackAssertionFailed = "DOC_READBACK_ASSERTION_FAILED"

// RegisterPlan registers pre-registered assertions for a document plan
// without reading or writing the document body.
func (k *Kernel) RegisterPlan(ctx context.Context, docID string, p assertion.Request) (assertion.Record, bool, error) {
	compiled, err := assertion.Compile(assertion.DomainDoc, p.PreRegisteredAssertions)
	if err != nil {
		return assertion.Record{}, false, fmt.Errorf("%w: %v", assertion.ErrInvalid, err)
	}
	if k.provider == nil {
		return assertion.Record{}, false, fmt.Errorf("DOC_PROVIDER_UNCONFIGURED")
	}
	outline, err := k.provider.Outline(ctx, docID)
	if err != nil {
		return assertion.Record{}, false, fmt.Errorf("DOC_OUTLINE_FAILED")
	}
	if !unitsInOutline(outline, compiled.Units()) {
		return assertion.Record{}, false, fmt.Errorf("%w: unknown section", assertion.ErrInvalid)
	}
	return assertion.Register(p.PlanID, assertion.DomainDoc, docID, p.Registrant, compiled)
}

func unitsInOutline(outline []OutlineNode, units []string) bool {
	for _, u := range units {
		if validateTargets(outline, map[string]bool{u: true}) != nil {
			return false
		}
	}
	return true
}

// planView judges document assertions over the allowed sections plus every
// section an assertion names.
type planView struct {
	units         []string
	before, after map[string]string
}

func (v planView) Units() []string           { return v.units }
func (v planView) Before(unit string) string { return v.before[unit] }
func (v planView) After(unit string) string {
	if a, ok := v.after[unit]; ok {
		return a
	}
	return v.before[unit]
}

func (v planView) changes() []packet.Change {
	var out []packet.Change
	for _, u := range v.units {
		if after := v.After(u); after != v.before[u] {
			out = append(out, packet.Change{Path: u, Before: v.before[u], After: after, BeforeExists: true, AfterExists: true})
		}
	}
	return out
}

// evaluateDocPlan judges assertions on v. revisionAfter is empty before the
// write, which defers revision_advanced.
func evaluateDocPlan(taskID string, bound *assertion.Binding, v planView, revisionBefore, revisionAfter string) ([]receipt.AssertionRow, error) {
	return bound.Evaluate(assertion.Input{
		TaskID:   taskID,
		Snapshot: v,
		Changes:  v.changes(),
		Exact:    true,
		Custom: func(a assertion.Assertion) assertion.Outcome {
			if a.Kind != assertion.KindRevisionAdvanced {
				return assertion.Outcome{Diagnostic: "NOT_EVALUATED"}
			}
			if revisionAfter == "" {
				return assertion.Outcome{Deferred: true}
			}
			evidence := []any{revisionBefore, revisionAfter}
			if revisionAdvanced(revisionBefore, revisionAfter) {
				return assertion.Outcome{Passed: true, Evidence: evidence}
			}
			return assertion.Outcome{Diagnostic: "REVISION_NOT_ADVANCED", Evidence: evidence}
		},
	})
}

// revisionAdvanced requires a different revision and, for numeric revisions,
// a larger one.
func revisionAdvanced(before, after string) bool {
	if after == "" || after == before {
		return false
	}
	b, errB := strconv.ParseUint(before, 10, 64)
	a, errA := strconv.ParseUint(after, 10, 64)
	return errA != nil || errB != nil || a > b
}
