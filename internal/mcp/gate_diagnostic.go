package mcp

import (
	"errors"
	"regexp"
	"sort"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// GateDiagnosticSchema versions the content-free fail-closed envelope that an
// outbound-gate block attaches to its terminal error frame.
const GateDiagnosticSchema = "gate_diag.v1"

// maxGateDiagnosticViolations bounds the attributed violations in one envelope.
const maxGateDiagnosticViolations = 8

// Closed reasons for a worker fail-closed verdict.
const (
	GateDiagReasonRewriteExhausted = "rewrite_exhausted"
	GateDiagReasonQuarantineDenied = "quarantine_denied"
	GateDiagReasonRecheckFailed    = "quarantine_recheck_failed"
)

// GateDiagReasonDocUpdatesBlocked is the reason of a write-boundary block on
// doc_updates (section bodies), reported with GateDiagScopeDocUpdates.
const (
	GateDiagReasonDocUpdatesBlocked = "doc_updates_blocked"
	GateDiagScopeDocUpdates         = "doc_updates"
)

// maxGateDiagnosticSections bounds blocked_section_ids in one envelope.
const maxGateDiagnosticSections = 16

// gateDiagSectionID accepts only plain outline section identifiers; anything
// else is dropped, never echoed.
var gateDiagSectionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)

// Closed quarantine admission outcomes. "none" means quarantine was not the
// deciding step (for example it was never reached).
const (
	GateDiagDenyNone           = "none"
	GateDiagDenyCredential     = "credential"
	GateDiagDenyCrossField     = "cross_field"
	GateDiagDenyRootOrSummary  = "root_or_summary"
	GateDiagDenyOutsideFinding = "outside_findings"
	GateDiagDenyRatio          = "ratio_exceeded"
	GateDiagDenyNoRemaining    = "no_remaining"
	GateDiagDenyMode           = "mode_not_eligible"
	GateDiagDenyNoFindings     = "no_findings"
)

// GateDiagNotAllowed is the single L1-facing quarantine outcome for every red
// line: a credential hit anywhere, a cross-field/container (m0-style)
// recombination and a root/summary violation. All of them yield one
// byte-identical, attribution-free envelope, so a denial can neither confirm
// that a credential exists nor locate it.
const GateDiagNotAllowed = "QUARANTINE_NOT_ALLOWED"

// gateDiagRedLines are the admission outcomes collapsed into GateDiagNotAllowed.
var gateDiagRedLines = map[string]bool{
	GateDiagDenyCredential: true, GateDiagDenyCrossField: true, GateDiagDenyRootOrSummary: true,
}

var gateDiagReasons = map[string]bool{
	GateDiagReasonRewriteExhausted: true,
	GateDiagReasonQuarantineDenied: true,
	GateDiagReasonRecheckFailed:    true,
}

var gateDiagDenies = map[string]bool{
	GateDiagDenyNone: true, GateDiagDenyCredential: true, GateDiagDenyCrossField: true,
	GateDiagDenyRootOrSummary: true, GateDiagDenyOutsideFinding: true, GateDiagDenyRatio: true,
	GateDiagDenyNoRemaining: true, GateDiagDenyMode: true, GateDiagDenyNoFindings: true,
}

// gateDiagCategories is the closed gate category vocabulary. Anything else
// (including future categories) is reported as "other".
var gateDiagCategories = map[string]bool{
	"plan_a_boundary": true, "raw_source": true, "raw_trace": true, "doc_body": true,
	"business_identifier": true, "custom_pattern": true, "network_identifier": true,
	"pii_or_identity": true, "credential": true, "raw_identifier": true, "format": true,
}

// gateDiagRules is the closed rule-code vocabulary. Host-registered custom
// pattern IDs may name internal systems, so they never pass verbatim: every
// unknown code is reported as "OTHER".
var gateDiagRules = map[string]bool{
	"BUSINESS_ENTITY_ID_DENIED": true, "CANONICALIZATION_BUDGET_EXCEEDED": true,
	"CODE_ANCHOR_SEQUENCE_DENIED": true, "DIFF_HUNK_DENIED": true,
	"DOC_BODY_TOKEN_SMUGGLE": true, "EMAIL_ADDRESS_DENIED": true,
	"FENCED_CODE_BLOCK_DENIED": true, "FORBIDDEN_RAW_FIELD": true,
	"FORBIDDEN_RAW_IDENTIFIER_MATCH": true, "HOST_ABS_PATH_DENIED": true,
	"INLINE_CODE_EXCERPT_DENIED": true, "INTERNAL_DOMAIN_DENIED": true,
	"INVALID_PAYLOAD_JSON": true, "IPV4_ADDRESS_DENIED": true,
	"LONG_NUMERIC_ID_DENIED": true, "LONG_NUMERIC_STRUCTURE_DENIED": true,
	"MIXED_SCRIPT_IDENTIFIER_DENIED": true, "PATH_TRAVERSAL_DENIED": true, "PLAN_A_ABS_PATH_DENIED": true,
	"RAW_DATA_RECORD_MATCH": true, "RAW_DATA_TOKEN_SMUGGLE": true,
	"RAW_DOC_BODY_SUBSTRING_MATCH": true, "RAW_LONG_IDENTIFIER_DENIED": true,
	"RAW_SOURCE_PROSE_SMUGGLE": true, "RAW_SOURCE_SUBSTRING_MATCH": true,
	"RAW_SOURCE_TOKEN_SMUGGLE": true, "SCP_GIT_REMOTE_DENIED": true,
	"SECRET_LIKE_TOKEN_DENIED": true, "STRUCTURED_IDENTIFIER_DENIED": true,
	"URL_SCHEME_DENIED": true, "VERSIONED_RESOURCE_KEY_DENIED": true,
	"UNSAFE_METADATA_DENIED": true, "OUTBOUND_GATE_UNAVAILABLE": true,
}

// GateDiagnosticCarrier is implemented by worker errors that can describe a
// fail-closed outbound verdict without any payload content.
type GateDiagnosticCarrier interface {
	L1GateDiagnostic() map[string]any
}

// errorGateDiagnostic returns the sanitized envelope carried by err, or nil.
func errorGateDiagnostic(err error) map[string]any {
	var carrier GateDiagnosticCarrier
	if err == nil || !errors.As(err, &carrier) {
		return nil
	}
	return SanitizeGateDiagnostic(carrier.L1GateDiagnostic())
}

// SanitizeGateDiagnostic rebuilds a diagnostic envelope from a closed schema:
// fixed enums, bounded integers, allowlisted rule codes and field paths reduced
// by redaction.SanitizeFieldPath. A credential-category violation (whatever
// the reason) and every red-line quarantine denial return the same fixed
// QUARANTINE_NOT_ALLOWED envelope: no counts, rules, categories, paths or
// recoverability hint, so it is byte-identical wherever the hit sits and
// whichever red line fired.
func SanitizeGateDiagnostic(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	reason, _ := in["reason"].(string)
	if !gateDiagReasons[reason] {
		reason = GateDiagReasonRewriteExhausted
	}
	deny, _ := in["quarantine"].(string)
	if !gateDiagDenies[deny] {
		deny = GateDiagDenyNone
	}
	restricted, _ := in["restricted"].(bool)
	var raw []map[string]any
	switch v := in["violations"].(type) {
	case []map[string]any:
		raw = v
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				raw = append(raw, m)
			}
		}
	}
	for _, item := range raw {
		if cat, _ := item["category"].(string); cat == "credential" {
			restricted = true
		}
	}
	if restricted || gateDiagRedLines[deny] {
		return map[string]any{
			"schema": GateDiagnosticSchema, "outcome": "fail_closed",
			"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagNotAllowed,
		}
	}

	if scope, _ := in["blocked_scope"].(string); scope == GateDiagScopeDocUpdates {
		return sanitizeDocUpdatesDiagnostic(in, raw)
	}

	out := map[string]any{"schema": GateDiagnosticSchema, "outcome": "fail_closed", "reason": reason, "quarantine": deny}
	for _, key := range []string{"violation_count", "findings_total", "findings_blocked"} {
		if n, ok := boundedDiagInt(in[key]); ok {
			out[key] = n
		}
	}
	// Only non-red-line, credential-free outcomes reach here: narrowing the
	// brief around the attributed fields can recover them.
	out["recoverable"] = true

	type diagItem struct{ rule, category, path string }
	seen := map[diagItem]bool{}
	items := make([]diagItem, 0, len(raw))
	for _, item := range raw {
		rule, _ := item["rule"].(string)
		if !gateDiagRules[rule] {
			rule = "OTHER"
		}
		cat, _ := item["category"].(string)
		if !gateDiagCategories[cat] {
			cat = "other"
		}
		path, _ := item["field_path"].(string)
		d := diagItem{rule: rule, category: cat, path: redaction.SanitizeFieldPath(path)}
		if seen[d] {
			continue
		}
		seen[d] = true
		items = append(items, d)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].path != items[j].path {
			return items[i].path < items[j].path
		}
		return items[i].rule < items[j].rule
	})
	truncated := false
	if len(items) > maxGateDiagnosticViolations {
		items = items[:maxGateDiagnosticViolations]
		truncated = true
	}
	list := make([]map[string]any, 0, len(items))
	for _, d := range items {
		list = append(list, map[string]any{"rule": d.rule, "category": d.category, "field_path": d.path})
	}
	out["violations"] = list
	if truncated {
		out["violations_truncated"] = true
	}
	return out
}

func boundedDiagInt(v any) (int, bool) {
	var n int
	switch x := v.(type) {
	case int:
		n = x
	case int64:
		n = int(x)
	case float64:
		if x != float64(int(x)) {
			return 0, false
		}
		n = int(x)
	default:
		return 0, false
	}
	if n < 0 || n > 100000 {
		return 0, false
	}
	return n, true
}

// sanitizeDocUpdatesDiagnostic rebuilds a credential-free doc_updates write
// block: the closed scope, outline section ids that pass gateDiagSectionID,
// allowlisted rule codes (unknown -> OTHER) and bounded counts. It carries no
// field path, hint, span or body text.
func sanitizeDocUpdatesDiagnostic(in map[string]any, raw []map[string]any) map[string]any {
	out := map[string]any{
		"schema": GateDiagnosticSchema, "outcome": "fail_closed",
		"reason": GateDiagReasonDocUpdatesBlocked, "blocked_scope": GateDiagScopeDocUpdates,
	}
	ids := []string{}
	seenID := map[string]bool{}
	switch v := in["blocked_section_ids"].(type) {
	case []string:
		for _, id := range v {
			if gateDiagSectionID.MatchString(id) && !seenID[id] {
				seenID[id] = true
				ids = append(ids, id)
			}
		}
	case []any:
		for _, item := range v {
			if id, ok := item.(string); ok && gateDiagSectionID.MatchString(id) && !seenID[id] {
				seenID[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	if len(ids) > maxGateDiagnosticSections {
		ids = ids[:maxGateDiagnosticSections]
		out["blocked_section_ids_truncated"] = true
	}
	out["blocked_section_ids"] = ids
	rules := []string{}
	seenRule := map[string]bool{}
	for _, item := range raw {
		rule, _ := item["rule"].(string)
		if !gateDiagRules[rule] {
			rule = "OTHER"
		}
		if !seenRule[rule] {
			seenRule[rule] = true
			rules = append(rules, rule)
		}
	}
	sort.Strings(rules)
	if len(rules) > maxGateDiagnosticViolations {
		rules = rules[:maxGateDiagnosticViolations]
	}
	out["rule_ids"] = rules
	for _, key := range []string{"violation_count", "self_heal_attempts"} {
		if n, ok := boundedDiagInt(in[key]); ok {
			out[key] = n
		}
	}
	return out
}
