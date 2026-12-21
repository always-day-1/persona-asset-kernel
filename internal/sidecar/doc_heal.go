package sidecar

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// maxDocHealSections bounds the sections one write-boundary self-heal may
// rewrite; a wider block fails closed without a model call.
const maxDocHealSections = 8

// Closed outcomes of the single doc_updates self-heal (audit only).
const (
	docHealHealed          = "healed"
	docHealSkipCredential  = "skipped_credential"
	docHealSkipFormat      = "skipped_format"
	docHealSkipUnavailable = "skipped_unavailable"
	docHealSkipBudget      = "skipped_budget"
	docHealSkipScope       = "skipped_scope"
	docHealRewriteFailed   = "rewrite_failed"
	docHealUnchanged       = "unchanged_rewrite"
	docHealRecheckFailed   = "recheck_failed"
)

// docHealSystemNote scopes the shared redaction rewriter to section bodies.
const docHealSystemNote = "DOC SECTION BODY MODE: doc_updates maps section ids to complete Markdown section bodies that the host writes to the document. " +
	"Rewrite only the listed bodies and return each as a complete section: keep every heading, table, list, status label and card, and remove or anonymize only the matched material."

// docHealResult is the outcome of healDocUpdates. updates is the merged map
// (all original sections, healed targets replaced) when healed is true.
type docHealResult struct {
	updates  map[string]string
	checked  map[string]string
	verdict  redaction.Verdict
	attempts int
	healed   bool
	outcome  string
}

// docSectionPath returns the section id a doc_updates violation path names.
func docSectionPath(path string) (string, bool) {
	path = strings.TrimPrefix(strings.TrimSpace(path), "$.")
	id, ok := strings.CutPrefix(path, "doc_updates.")
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

// blockedDocSections returns the sorted editable section ids a verdict blocks:
// ids attributed by a doc_updates.<id> path that exist both in updates and as
// non-protected snapshot sections. When any violation is unattributable,
// every updated editable section is blocked. Ids outside the outline are
// never returned.
func blockedDocSections(verdict redaction.Verdict, updates map[string]string, sections []dockernel.WorkspaceSection) []string {
	editable := map[string]bool{}
	for _, sec := range sections {
		if !sec.Protected {
			editable[sec.SectionID] = true
		}
	}
	set := map[string]bool{}
	all := false
	for _, v := range verdict.Violations {
		id, ok := docSectionPath(v.FieldPath)
		if _, updated := updates[id]; !ok || !updated || !editable[id] {
			all = true
			continue
		}
		set[id] = true
	}
	if all {
		for id := range updates {
			if editable[id] {
				set[id] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// healDocUpdates runs at most one targeted rewrite of the blocked section
// bodies, merges the result into a copy and re-inspects the whole map with
// the same frozen write gate. Credential hits, format/unavailable rules, a
// missing model, a short budget or a block wider than maxDocHealSections
// skip the model call; an unchanged or still-blocked rewrite fails closed.
func (w *Worker) healDocUpdates(ctx context.Context, req mcp.SidecarWorkerRequest, sections []dockernel.WorkspaceSection,
	writeGate *redaction.Gate, updates map[string]string, verdict redaction.Verdict) docHealResult {
	res := docHealResult{verdict: verdict, checked: updates}
	for _, v := range verdict.Violations {
		switch {
		case v.Category == "credential":
			res.outcome = docHealSkipCredential
			return res
		case v.RuleID == "INVALID_PAYLOAD_JSON" || v.RuleID == "OUTBOUND_GATE_UNAVAILABLE":
			res.outcome = docHealSkipFormat
			return res
		}
	}
	if w.llm == nil || writeGate == nil {
		res.outcome = docHealSkipUnavailable
		return res
	}
	if deadline, ok := ctx.Deadline(); ok && !fallbackBudgetAllowed(time.Now(), deadline, minDraftRepairBudget) {
		res.outcome = docHealSkipBudget
		return res
	}
	targets := blockedDocSections(verdict, updates, sections)
	if len(targets) == 0 || len(targets) > maxDocHealSections {
		res.outcome = docHealSkipScope
		return res
	}
	draftBodies := make(map[string]any, len(targets))
	for _, id := range targets {
		draftBodies[id] = updates[id]
	}
	var feedback []redaction.RewriteFeedbackItem
	for _, f := range verdict.RewriteFeedback() {
		if id, ok := docSectionPath(f.FieldPath); ok {
			if _, target := draftBodies[id]; target {
				feedback = append(feedback, f)
			}
		}
	}
	maxTokens := redaction.DefaultRewriteMaxToken
	if w.cfg != nil && w.cfg.Sidecar.RewriteMaxTokens > 0 {
		maxTokens = w.cfg.Sidecar.RewriteMaxTokens
	}
	res.attempts = 1
	rewritten, err := w.rewriteBlockedPayload(ctx, req.Pool, redaction.RewriteRequest{
		Round:      1,
		MaxTokens:  maxTokens,
		Draft:      map[string]any{"doc_updates": draftBodies},
		Feedback:   feedback,
		SystemNote: docHealSystemNote,
		Gate:       writeGate,
	})
	if err != nil {
		res.outcome = docHealRewriteFailed
		return res
	}
	bodies, _ := rewritten["doc_updates"].(map[string]any)
	merged := make(map[string]string, len(updates))
	for id, body := range updates {
		merged[id] = body
	}
	changed := false
	for _, id := range targets {
		body, ok := bodies[id].(string)
		if !ok || strings.TrimSpace(body) == "" {
			res.outcome = docHealRewriteFailed
			return res
		}
		if body != updates[id] {
			changed = true
		}
		merged[id] = body
	}
	if !changed {
		res.outcome = docHealUnchanged
		return res
	}
	recheck := inspectDocUpdates(writeGate, merged)
	res.verdict, res.checked = recheck, merged
	if !recheck.Passed {
		res.outcome = docHealRecheckFailed
		return res
	}
	res.updates = merged
	res.healed = true
	res.outcome = docHealHealed
	return res
}

// L1GateDiagnostic exposes the content-free write-boundary diagnostic: the
// closed scope, outline section ids, rule/category pairs (no field path) and
// counts. mcp.SanitizeGateDiagnostic rebuilds it from its closed schema and
// collapses any credential hit to the fixed QUARANTINE_NOT_ALLOWED envelope.
func (e *docUpdatesBlockedError) L1GateDiagnostic() map[string]any {
	violations := make([]any, 0, len(e.verdict.Violations))
	restricted := false
	for _, v := range e.verdict.Violations {
		if v.Category == "credential" {
			restricted = true
		}
		violations = append(violations, map[string]any{"rule": v.RuleID, "category": v.Category})
	}
	ids := e.sectionIDs
	if ids == nil {
		ids = []string{}
	}
	return map[string]any{
		"blocked_scope":       mcp.GateDiagScopeDocUpdates,
		"blocked_section_ids": ids,
		"violation_count":     len(e.verdict.Violations),
		"self_heal_attempts":  e.healAttempts,
		"restricted":          restricted,
		"violations":          violations,
	}
}
