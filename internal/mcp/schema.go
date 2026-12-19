package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

type schema = map[string]any

type argumentProblem struct {
	// Code is the primary machine error code, also mirrored as error_code for
	// older consumers. content[0].text always carries this exact value so the
	// historical first-segment contract stays stable.
	Code      string   `json:"code"`
	ErrorCode string   `json:"error_code,omitempty"`
	Field     string   `json:"field"`
	Reason    string   `json:"reason"`
	Allowed   []string `json:"allowed,omitempty"`
	Repeat    int      `json:"repeat,omitempty"`
	Hint      string   `json:"hint,omitempty"`
	// Recoverable marks a problem L1 fixes by rewriting the named field.
	Recoverable bool `json:"recoverable,omitempty"`
	// NextAction is a fixed-vocabulary recovery instruction (see envelope.go).
	NextAction string `json:"next_action,omitempty"`
	// WorkerBudget is the live session budget snapshot when known.
	WorkerBudget *budgetSnapshot `json:"worker_budget,omitempty"`
}

// Error implements error so handlers can return a fully structured problem and
// the server renders it through the single shared response path.
func (problem *argumentProblem) Error() string {
	if problem == nil || problem.Code == "" {
		return "INVALID_ARGUMENTS"
	}
	return problem.Code
}

// fieldName is what an argument key must look like before UNKNOWN_FIELD
// repeats it back: a plain JSON identifier and nothing that could carry a
// path, a URL or prose.
var fieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

func recordProblem(ctx context.Context, key string) int {
	state, ok := ctx.Value(sessionKey{}).(*session)
	if !ok {
		return 1
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if key == "" || key != state.lastProblem {
		state.lastProblem, state.repeats = key, 0
	}
	state.repeats++
	return state.repeats
}

func (problem *argumentProblem) response(ctx context.Context, id json.RawMessage, tool string) *rpcResponse {
	if problem.ErrorCode == "" {
		problem.ErrorCode = problem.Code
	}
	content := []schema{{"type": "text", "text": problem.Code}}
	field := strings.NewReplacer("[", "_", "]", "", ".", "_").Replace(strings.ToUpper(problem.Field))
	if code := "CHECK_" + field; errorCode.MatchString(code) {
		content = append(content, schema{"type": "text", "text": code}, schema{"type": "text", "text": problem.Reason})
	}
	if count := recordProblem(ctx, tool+"."+problem.Field+"."+problem.Reason); count > 1 {
		problem.Repeat = count
		problem.Hint = "Stop repeating. Rebuild this field using only the allowed values and required fields from tools/list."
		content = append(content, schema{"type": "text", "text": "REBUILD_FROM_TOOL_SCHEMA"})
	}
	kept := codesOnly(content)
	// Append the compact recovery JSON AFTER codesOnly filtering: it is not a
	// bare machine code, but it is the actionable payload for old clients
	// that do not read structuredContent. It contains safe vocabulary only.
	if recovery := compactRecoveryJSON(problem); recovery != "" {
		kept = append(kept, schema{"type": "text", "text": recovery})
	}
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: schema{"isError": true, "content": kept, "structuredContent": problem}}
}

// codesOnly keeps the error body a closed machine vocabulary: every text item
// must be a single uppercase code.
func codesOnly(content []schema) []schema {
	kept := content[:0]
	for _, item := range content {
		if text, ok := item["text"].(string); ok && errorCode.MatchString(text) {
			kept = append(kept, item)
		}
	}
	if len(kept) == 0 {
		return []schema{{"type": "text", "text": "INVALID_ARGUMENTS"}}
	}
	return kept
}

func propertyNames(spec schema) []string {
	return slices.Sorted(maps.Keys(spec["properties"].(schema)))
}

func invalid(field, reason string, allowed ...string) *argumentProblem {
	return &argumentProblem{Code: "INVALID_ARGUMENTS", Field: field, Reason: reason, Allowed: allowed, Recoverable: true}
}

func validateValue(field string, value any, spec schema) *argumentProblem {
	expected := spec["type"].(string)
	switch typed := value.(type) {
	case string:
		if expected != "string" {
			break
		}
		if names, ok := spec["enum"].([]string); ok && !slices.Contains(names, typed) {
			return invalid(field, "NOT_IN_ENUM", names...)
		}
		if spec["not"] != nil {
			return invalid(field, "NOT_CONFIGURED", []string{}...)
		}
		return nil
	case bool:
		if expected == "boolean" {
			return nil
		}
	case float64:
		if expected != "integer" || math.Trunc(typed) != typed {
			break
		}
		if low, ok := spec["minimum"].(int); ok && (typed < float64(low) || typed > float64(spec["maximum"].(int))) {
			return invalid(field, "OUT_OF_RANGE", fmt.Sprint(low), fmt.Sprint(spec["maximum"]))
		}
		return nil
	case []any:
		if expected != "array" {
			break
		}
		for index, item := range typed {
			if problem := validateValue(fmt.Sprintf("%s[%d]", field, index), item, spec["items"].(schema)); problem != nil {
				return problem
			}
		}
		return nil
	case schema:
		if expected != "object" {
			break
		}
		if spec["properties"] == nil {
			return nil
		}
		props := spec["properties"].(schema)
		prefix := ""
		if field != "arguments" {
			prefix = field + "."
		}
		for _, name := range slices.Sorted(maps.Keys(typed)) {
			if props[name] == nil {
				culprit := field
				if fieldName.MatchString(name) {
					culprit = prefix + name
				}
				return invalid(culprit, "UNKNOWN_FIELD", propertyNames(spec)...)
			}
		}
		for _, name := range spec["required"].([]string) {
			if typed[name] == nil {
				return invalid(prefix+name, "REQUIRED", spec["required"].([]string)...)
			}
		}
		for _, name := range propertyNames(spec) {
			if child, ok := typed[name]; ok {
				if problem := validateValue(prefix+name, child, props[name].(schema)); problem != nil {
					return problem
				}
			}
		}
		return nil
	}
	return invalid(field, "WRONG_TYPE", expected)
}

func claimsRawAsset(raw json.RawMessage) bool {
	var args schema
	_ = json.Unmarshal(raw, &args)
	for key := range args {
		if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") ||
			strings.EqualFold(key, "target_path") || strings.EqualFold(key, "repo_path") {
			return true
		}
	}
	return false
}

func (s *Server) checkArguments(tool toolDef, raw json.RawMessage) *argumentProblem {
	var args schema
	if json.Unmarshal(raw, &args) != nil {
		return invalid("arguments", "WRONG_TYPE", "object")
	}
	if tool.name == "l2_worker_run" {
		if refVal, ok := args["asset_ref"]; ok {
			ref, isStr := refVal.(string)
			registered := s.registeredAssetRefs()
			if !isStr || strings.ContainsRune(ref, '/') || !slices.Contains(registered, strings.TrimSpace(ref)) {
				s.securityDecision(auditlog.DecisionRefUnknown, map[string]any{
					"tool": "l2_worker_run", "asset_ref": ref, "stage": "arguments",
				})
				return recoveryProblem(errRefUnknown.Error(), "asset_ref", "UNREGISTERED_REF").
					withAllowed(registered...).
					withAction(actionUseListAssets).
					withHint("Use only a registered asset_ref handle from list_assets verbatim; never pass a guessed repo, directory, worktree, or document name.")
			}
		}
	}
	spec := tool.spec["inputSchema"].(schema)
	if problem := validateValue("arguments", args, spec); problem != nil {
		return problem
	}
	if tool.name == "l2_worker_run" {
		if field := leadingSlashField(args); field != "" {
			return leadingSlashProblem(field)
		}
	}
	return nil
}

// leadingSlashPathHint tells L1 how to rewrite a refused argument without
// echoing the refused value.
const leadingSlashPathHint = "Rewrite every leading-slash path in this argument as a repository-relative path without the leading slash " +
	"(for example internal/mcp/sidecar.go) or refer to the asset only through asset_ref; write route names without a leading slash " +
	"and separate slash-joined words with commas or '、'. Retry with the same asset_ref."

func leadingSlashProblem(field string) *argumentProblem {
	return recoveryProblem("PLAN_A_ABS_PATH_DENIED", field, "LEADING_SLASH_PATH").
		withAllowed().
		withAction(actionRewriteField).
		withHint(leadingSlashPathHint)
}

// leadingSlashField returns the first argument field, in key order, whose
// string value holds a leading-slash Unix path, or "" when none does.
func leadingSlashField(args schema) string {
	var walk func(value any, field string) string
	walk = func(value any, field string) string {
		switch typed := value.(type) {
		case string:
			if redaction.HasLeadingSlashPath(typed) {
				return field
			}
		case []any:
			for index, item := range typed {
				if found := walk(item, fmt.Sprintf("%s[%d]", field, index)); found != "" {
					return found
				}
			}
		case schema:
			for _, key := range slices.Sorted(maps.Keys(typed)) {
				name := key
				if !fieldName.MatchString(name) {
					name = "arguments"
				} else if field != "" {
					name = field + "." + key
				}
				if found := walk(typed[key], name); found != "" {
					return found
				}
			}
		}
		return ""
	}
	return walk(args, "")
}

// firstViolatingStringField walks parsed JSON arguments and returns the first
// field path (e.g. task_brief or focus_questions[1]) whose string value
// fails the supplied predicate. It returns "arguments" for malformed JSON and
// "" when every string value passes. Field paths only ever contain plain
// identifiers and array indices, so they are safe to echo in error envelopes.
func firstViolatingStringField(args json.RawMessage, denied func(string) bool) string {
	var decoded any
	if err := json.Unmarshal(args, &decoded); err != nil {
		return "arguments"
	}
	found := ""
	var walk func(value any, field string)
	walk = func(value any, field string) {
		if found != "" {
			return
		}
		switch typed := value.(type) {
		case string:
			if denied(typed) {
				if field == "" {
					found = "arguments"
				} else {
					found = field
				}
			}
		case map[string]any:
			for _, key := range slices.Sorted(maps.Keys(typed)) {
				// A violating JSON key is still refused (the legacy token scan
				// inspected keys too); attribute it to the parent field without
				// echoing the unsafe key text.
				if denied(key) {
					found = field
					if found == "" {
						found = "arguments"
					}
					return
				}
				name := key
				if !fieldName.MatchString(name) {
					name = "arguments"
				} else if field != "" {
					name = field + "." + key
				}
				walk(typed[key], name)
				if found != "" {
					return
				}
			}
		case []any:
			for index, item := range typed {
				walk(item, fmt.Sprintf("%s[%d]", field, index))
				if found != "" {
					return
				}
			}
		}
	}
	walk(decoded, "")
	return found
}

// claimsRawAssetKey reports the first raw-asset key (worktree/doc_id/...)
// present at the top level, or "". The key is a fixed identifier, never a
// user value, so it is safe as an error field attribution.
func claimsRawAssetKey(raw json.RawMessage) string {
	var args schema
	if json.Unmarshal(raw, &args) != nil {
		return ""
	}
	for key := range args {
		if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") ||
			strings.EqualFold(key, "target_path") || strings.EqualFold(key, "repo_path") {
			return key
		}
	}
	return ""
}
