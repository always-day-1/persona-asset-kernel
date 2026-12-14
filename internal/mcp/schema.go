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

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

type schema = map[string]any

func objectList(required []string, properties schema) schema {
	return schema{"type": "array", "maxItems": packet.MaxContractItems, "items": obj(required, properties)}
}

func (s *Server) gateSchema() schema {
	names := []string{}
	for name := range s.cfg.Gates.Presets {
		raw, _ := json.Marshal(name)
		if _, err := s.cfg.Gates.Recipe(name); err == nil && !s.leaksToL1(raw) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	result := schema{"type": "string", "description": "gate_presets: " + strings.Join(names, ", ")}
	if len(names) > 0 {
		result["enum"] = names
	} else {
		result["not"] = schema{}
	}
	return result
}

// gateExample is a minimal valid executable_gates value built from the first
// configured preset. Gate argument errors and the schema carry it because
// callers most often misname the entry fields.
func (s *Server) gateExample() string {
	names, _ := s.gateSchema()["enum"].([]string)
	if len(names) == 0 {
		return ""
	}
	example, _ := json.Marshal([]map[string]string{{"id": "unit", "command": names[0]}})
	return string(example)
}

func (s *Server) refSchema(field string) schema {
	refs := s.cfg.Domains.RepoRefs
	if field == "doc_ref" {
		refs = s.cfg.Domains.DocRefs
	}
	names := slices.Sorted(maps.Keys(refs))
	var capabilities []string
	for _, name := range names {
		mode := "read_only"
		if s.cfg.Domains.Writable(name) {
			mode = "writable"
		}
		capabilities = append(capabilities, name+" "+mode)
	}
	desc := field + "s: " + strings.Join(capabilities, ", ")
	if field == "repo_ref" {
		desc += ". Pass a registered handle verbatim (optional /<relative_subpath>); never invent or pass a repo, directory, worktree, or package name as repo_ref."
	} else {
		desc += ". Pass a registered handle verbatim."
	}
	result := schema{"type": "string", "description": desc}
	if len(refs) == 0 {
		result["not"] = schema{}
	}
	if field == "repo_ref" && len(names) > 0 {
		escaped := make([]string, len(names))
		for i, name := range names {
			escaped[i] = regexp.QuoteMeta(name)
		}
		result["pattern"] = "^(?:" + strings.Join(escaped, "|") + ")(?:/[^/].*)?$"
	}
	if field == "doc_ref" && len(names) > 0 {
		result["enum"] = names
	}
	return result
}

func assertionSchema(domain string, gate schema) schema {
	fields := schema{
		"id":       schema{"type": "string", "pattern": `^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`},
		"units":    schema{"type": "array", "minItems": 1, "maxItems": assertion.MaxUnits, "items": strT, "description": "Relative paths or globs for repo, exact unprotected section IDs for doc"},
		"pattern":  schema{"type": "string", "maxLength": assertion.MaxPatternLen},
		"literals": schema{"type": "array", "minItems": 1, "maxItems": assertion.MaxLiterals, "items": schema{"type": "string", "maxLength": assertion.MaxLiteralLen}},
		"percent":  schema{"type": "integer", "minimum": 1, "maximum": 100},
		"gate":     gate, "symbol": strT,
	}
	kinds := assertion.RequiredFields(domain)
	names := slices.Sorted(maps.Keys(kinds))
	var variants []schema
	var usage []string
	for _, kind := range names {
		required := kinds[kind]
		props := schema{"optional": schema{"type": "boolean"}}
		for _, name := range required {
			props[name] = fields[name]
		}
		props["kind"] = schema{"type": "string", "enum": []string{kind}}
		if kind == assertion.KindSymbolChanged {
			props["units"] = schema{"type": "array", "items": strT, "minItems": 1, "maxItems": 1, "description": "One exact path"}
		}
		variants = append(variants, obj(required, props))
		usage = append(usage, kind+"("+strings.Join(required[2:], ",")+")")
	}
	fields["kind"] = schema{"type": "string", "enum": names}
	fields["optional"] = schema{"type": "boolean"}
	items := obj([]string{"id", "kind"}, fields)
	items["oneOf"] = variants
	return schema{"type": "array", "minItems": 1, "maxItems": assertion.MaxAssertions, "items": items,
		"description": "Each requires id and kind, optional boolean optional. Additional required fields by kind: " + strings.Join(usage, ", ")}
}

type argumentProblem struct {
	Code    string   `json:"error_code"`
	Field   string   `json:"field"`
	Reason  string   `json:"reason"`
	Allowed []string `json:"allowed"`
	Repeat  int      `json:"repeat,omitempty"`
	Hint    string   `json:"hint,omitempty"`
	Example string   `json:"example,omitempty"`
}

var l1TaskID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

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
	if problem.Example != "" {
		content = append(content, schema{"type": "text", "text": "SEE_TOOL_SCHEMA_EXAMPLE"})
	}
	if strings.HasSuffix(problem.Field, ".kind") && (problem.Reason == "DOMAIN_KIND" || problem.Reason == "NOT_IN_ENUM") {
		kinds := assertion.RequiredFields("")
		content = append(content, schema{"type": "text", "text": "USE_LOWERCASE_KIND_AND_LISTED_FIELDS_ONLY"})
		for _, kind := range problem.Allowed {
			required, ok := kinds[kind]
			if !ok {
				continue
			}
			code := "KIND_" + strings.ToUpper(kind)
			if len(required) > 2 {
				code += "_REQUIRES_" + strings.ToUpper(strings.Join(required[2:], "_AND_"))
			}
			content = append(content, schema{"type": "text", "text": code})
		}
	}
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: schema{"isError": true, "content": codesOnly(content), "structuredContent": problem}}
}

// codesOnly keeps the error body a closed machine vocabulary: every text item
// must be a single uppercase code. Anything else is dropped here rather than
// at the call sites, so a later free-text addition cannot reach an L1 peer.
// The readable detail stays in structuredContent and the worked example stays
// in the tool description that tools/list publishes.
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
	return &argumentProblem{Code: "INVALID_ARGUMENTS", Field: field, Reason: reason, Allowed: allowed}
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
		if high, ok := spec["maxLength"].(int); ok && (len(typed) == 0 || len(typed) > high) {
			return invalid(field, "BYTE_LENGTH", "1", fmt.Sprint(high))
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
		low, _ := spec["minItems"].(int)
		if high, ok := spec["maxItems"].(int); ok && (len(typed) < low || len(typed) > high) {
			return invalid(field, "ARRAY_SIZE", fmt.Sprint(low), fmt.Sprint(high))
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
		if variants, ok := spec["oneOf"].([]schema); ok {
			for _, variant := range variants {
				if variant["properties"].(schema)["kind"].(schema)["enum"].([]string)[0] == typed["kind"] {
					spec = variant
					break
				}
			}
		}
		props := spec["properties"].(schema)
		prefix := ""
		if field != "arguments" {
			prefix = field + "."
		}
		// Name the rejected key the way REQUIRED already names a missing one,
		// so the caller drops that one field instead of guessing which of its
		// arguments the schema refused. Map order would make the choice differ
		// between identical calls, so the first name is taken in sorted order.
		// A key that is not a plain identifier is never echoed: the whole
		// argument object is blamed instead, keeping free text out of the
		// problem report.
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
		if strings.EqualFold(key, "worktree") || strings.EqualFold(key, "doc_id") {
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
	for _, field := range []string{"repo_ref", "doc_ref"} {
		ref, ok := args[field].(string)
		if !ok {
			continue
		}
		refs := s.cfg.Domains.RepoRefs
		_, found := s.cfg.Domains.RepoPath(ref)
		if field == "doc_ref" {
			refs = s.cfg.Domains.DocRefs
			_, found = s.cfg.Domains.DocID(ref)
		}
		if !found {
			hint := "Use only a registered " + field + " handle from allowed; never invent or pass a repo, directory, worktree, or package name."
			if field == "repo_ref" {
				hint += " Put subdirectories and files in subpath or paths."
			}
			return &argumentProblem{Code: errRefUnknown.Error(), Field: field, Reason: "UNREGISTERED_REF", Allowed: slices.Sorted(maps.Keys(refs)), Hint: hint}
		}
		if (tool.name == "repo_exec_packet" || tool.name == "repo_bundle_close" || tool.name == "doc_exec_packet") && !s.cfg.Domains.Writable(ref) {
			return invalid(field, "READ_ONLY", "writable")
		}
	}
	// task_id names witness and journal records, so it is checked before any
	// handler writes; a rejected receipt must not follow a disk write.
	if id, ok := args["task_id"].(string); ok {
		quoted, _ := json.Marshal(id)
		if !l1TaskID.MatchString(id) || strings.Contains(id, "..") || s.leaksToL1(quoted) {
			return invalid("task_id", "INVALID_TASK_ID", "1-64 letters, digits, dot, underscore or dash")
		}
	}
	spec := tool.spec["inputSchema"].(schema)
	if problem := validateValue("arguments", args, spec); problem != nil {
		if tool.name == "assertion_register" && strings.HasSuffix(problem.Field, ".kind") && problem.Reason == "NOT_IN_ENUM" {
			if domain, ok := args["domain"].(string); ok && (domain == "repo" || domain == "doc") {
				problem.Allowed = slices.Sorted(maps.Keys(assertion.RequiredFields(domain)))
			}
		}
		if strings.HasSuffix(problem.Field, ".gate") && problem.Reason != "WRONG_TYPE" {
			problem.Code = "GATE_COMMAND_DENIED"
			var request assertion.Request
			if json.Unmarshal(raw, &request) == nil {
				if _, err := assertion.Compile(assertion.DomainRepo, request.PreRegisteredAssertions); err != nil {
					problem.Code = "ASSERTION_INVALID"
				}
			}
		}
		if strings.HasPrefix(problem.Field, "executable_gates") || strings.HasPrefix(problem.Field, "joint_gates") {
			problem.Example = s.gateExample()
		}
		return problem
	}
	for _, field := range []string{"paths", "allowed_sections", "allowed_paths", "required_packets"} {
		if values, ok := args[field].([]any); ok && len(values) == 0 {
			return invalid(field, "EMPTY_ARRAY", "one or more entries")
		}
	}
	for _, field := range []string{"invariants", "must_not"} {
		items, _ := args[field].([]any)
		for index, item := range items {
			entry := item.(schema)
			other := "literal"
			if field == "must_not" {
				other = "path_glob"
			}
			pattern, _ := entry["pattern"].(string)
			value, _ := entry[other].(string)
			where := fmt.Sprintf("%s[%d]", field, index)
			if value == "" && pattern == "" {
				return invalid(where, "MISSING_ALTERNATIVE", other, "pattern")
			}
			if field == "invariants" {
				if value != "" && pattern != "" {
					return invalid(where, "REQUIRE_EXACTLY_ONE", other, "pattern")
				}
				if len(entry["paths"].([]any)) == 0 {
					return invalid(where+".paths", "EMPTY_ARRAY", "one or more entries")
				}
			}
		}
	}
	domain := strings.SplitN(tool.name, "_", 2)[0]
	if tool.name == "assertion_register" {
		domain = args["domain"].(string)
		if args[domain+"_ref"] == nil || args["doc_ref"] != nil && args["repo_ref"] != nil {
			return invalid(domain+"_ref", "REQUIRE_ONE_TARGET", domain+"_ref")
		}
	}
	if args["pre_registered_assertions"] != nil || args["assertions_sha256"] != nil || args["plan_id"] != nil {
		plan, _ := args["plan_id"].(string)
		if !assertion.ValidPlanID(plan) {
			return invalid("plan_id", "REQUIRED_VALID_ID", "1..64 alphanumeric, dash, underscore or dot")
		}
	}
	if args["pre_registered_assertions"] != nil {
		var request assertion.Request
		if json.Unmarshal(raw, &request) != nil {
			return invalid("pre_registered_assertions", "WRONG_TYPE", "array")
		}
		kinds := assertion.RequiredFields(domain)
		for index, check := range request.PreRegisteredAssertions {
			field := fmt.Sprintf("pre_registered_assertions[%d]", index)
			if kinds[check.Kind] == nil {
				return invalid(field+".kind", "DOMAIN_KIND", slices.Sorted(maps.Keys(kinds))...)
			}
			if _, err := assertion.Compile(domain, []assertion.Assertion{check}); err != nil {
				return invalid(field, "INVALID_ASSERTION", kinds[check.Kind]...)
			}
		}
		if _, err := assertion.Compile(domain, request.PreRegisteredAssertions); err != nil {
			return invalid("pre_registered_assertions.id", "DUPLICATE", "unique id")
		}
	}
	return nil
}
