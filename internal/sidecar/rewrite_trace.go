package sidecar

import (
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// Closed gate_deny_tier values of redaction rewrite trace lines, by the
// location of the violations a rewrite repairs. Precedence when a request
// mixes locations: root > cross_field > summary > leaf.
const (
	denyTierNone       = "none"
	denyTierLeaf       = "leaf"
	denyTierSummary    = "summary"
	denyTierCrossField = "cross_field"
	denyTierRoot       = "root"
)

// Closed rewrite_mode values of redaction_rewrite_mode audit events: which
// repair scope one model rewrite of a blocked draft used.
const (
	rewriteModeFullDraft           = "full_draft"
	rewriteModeFullDraftCrossField = "full_draft_cross_field"
	rewriteModePatchBoundary       = "patch_boundary"
	rewriteModePatchFullLeaf       = "patch_full_leaf"
	rewriteModePatchSeam           = "patch_seam"
)

// rewriteTrace carries the closed telemetry of one rewrite completion. It is
// written only to the inner LLM trace (never to an L1 response): a tier enum
// and whether the model echoed every repaired field unchanged.
type rewriteTrace struct {
	tier      string
	originals map[string]string
}

// denyTierOfPath classifies one violation field path.
func denyTierOfPath(path string, boundary bool) string {
	path = strings.TrimPrefix(strings.TrimSpace(path), "$.")
	switch {
	case path == "" || path == "$":
		return denyTierRoot
	case boundary || path == "findings":
		return denyTierCrossField
	case strings.HasPrefix(path, "findings["):
		if _, leaf := findingIndexOf(path); !leaf {
			return denyTierCrossField
		}
	case path == "summary" || strings.HasPrefix(path, "summary.") || strings.HasPrefix(path, "summary["):
		return denyTierSummary
	}
	return denyTierLeaf
}

func denyTierRank(tier string) int {
	switch tier {
	case denyTierRoot:
		return 4
	case denyTierCrossField:
		return 3
	case denyTierSummary:
		return 2
	case denyTierLeaf:
		return 1
	}
	return 0
}

// gateDenyTier returns the highest-precedence tier of a verdict, or none when
// it passed.
func gateDenyTier(verdict redaction.Verdict) string {
	tier := denyTierNone
	if verdict.Passed {
		return tier
	}
	for _, v := range verdict.Violations {
		if t := denyTierOfPath(v.FieldPath, len(v.BoundaryFields) > 0); denyTierRank(t) > denyTierRank(tier) {
			tier = t
		}
	}
	return tier
}

// feedbackDenyTier is gateDenyTier over rewrite feedback items.
func feedbackDenyTier(feedback []redaction.RewriteFeedbackItem) string {
	tier := denyTierNone
	for _, f := range feedback {
		if t := denyTierOfPath(f.FieldPath, false); denyTierRank(t) > denyTierRank(tier) {
			tier = t
		}
	}
	return tier
}

// newRewriteTrace builds the trace of a rewrite repairing originals (field
// path -> current value) for feedback.
func newRewriteTrace(feedback []redaction.RewriteFeedbackItem, originals map[string]string) rewriteTrace {
	return rewriteTrace{tier: feedbackDenyTier(feedback), originals: originals}
}

// draftOriginals resolves the string value of every feedback path in draft.
func draftOriginals(draft map[string]any, feedback []redaction.RewriteFeedbackItem) map[string]string {
	out := map[string]string{}
	for _, f := range feedback {
		path := strings.TrimPrefix(strings.TrimSpace(f.FieldPath), "$.")
		if v, ok := getJSONFieldString(draft, path); ok {
			out[path] = v
		} else if leaves, ok := expandContainerLeaves(draft, path); ok {
			for leaf, value := range leaves {
				if !pathLeafLocked(leaf) {
					out[leaf] = value
				}
			}
		}
		for _, rawPath := range f.BoundaryFields {
			leaf := normalizePatchPath(rawPath)
			if value, ok := getJSONFieldString(draft, leaf); ok && !pathLeafLocked(leaf) {
				out[leaf] = value
			}
		}
	}
	return out
}

func pathLeafLocked(path string) bool {
	path = strings.TrimSpace(path)
	if dot := strings.LastIndexByte(path, '.'); dot >= 0 {
		path = path[dot+1:]
	}
	if bracket := strings.IndexByte(path, '['); bracket >= 0 {
		path = path[:bracket]
	}
	return crossFieldLockedKeys[path]
}

// unchanged reports whether a rewrite response returned every repaired field
// byte-identical to its original: a field patch map, a sole whole-field value,
// or a full draft. A response that omits a field or cannot be parsed is not
// unchanged.
func (t rewriteTrace) unchanged(content string) bool {
	if len(t.originals) == 0 {
		return false
	}
	parsed, err := extractJSONObject(content)
	if err != nil {
		return false
	}
	patches, isPatch := parsed["patches"].(map[string]any)
	value, isValue := parsed["value"].(string)
	for path, original := range t.originals {
		var got string
		var ok bool
		switch {
		case isPatch:
			got, ok = patches[path].(string)
		case isValue && len(t.originals) == 1:
			got, ok = value, true
		default:
			got, ok = getJSONFieldString(parsed, path)
		}
		if !ok || got != original {
			return false
		}
	}
	return true
}
