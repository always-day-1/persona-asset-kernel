package sidecar

import (
	"sort"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

const (
	// maxRewriteCallsPerRound bounds the completions one rewrite round may
	// spend on batched field patches, including truncation splits/retries.
	maxRewriteCallsPerRound = 6
	// maxParallelRewriteCalls bounds concurrent batch completions.
	maxParallelRewriteCalls = 3
	// maxFallbackRepairRounds bounds cross-pool targeted repair rounds. Each
	// round is followed by a full gate inspection of the whole candidate.
	maxFallbackRepairRounds = 2
	// maxExpandedPatchLeaves / maxExpandedPatchBytes bound how many string
	// leaves an unattributed container violation may expand into before the
	// repair falls back to full-draft mode.
	maxExpandedPatchLeaves = 48
	maxExpandedPatchBytes  = 96 << 10
)

// gatePathRef addresses one map entry or array element by the exact field
// path string the gate reports.
type gatePathRef struct {
	parentMap map[string]any
	parentArr []any
	key       string
	index     int
}

func (r gatePathRef) value() any {
	if r.parentMap != nil {
		return r.parentMap[r.key]
	}
	return r.parentArr[r.index]
}

func (r gatePathRef) set(v any) {
	if r.parentMap != nil {
		r.parentMap[r.key] = v
		return
	}
	r.parentArr[r.index] = v
}

// resolveGatePath walks root and matches the gate's own path spelling
// (map child "prefix.key", array element "prefix[i]") instead of re-parsing
// the path, so keys that contain '.', '[' or '/' (for example file-path keys)
// still resolve. An ambiguous spelling resolves to nothing.
func resolveGatePath(root map[string]any, path string) (gatePathRef, bool) {
	path = normalizePatchPath(path)
	if root == nil || path == "" || path == "$" {
		return gatePathRef{}, false
	}
	var found []gatePathRef
	var walk func(node any, prefix string)
	walk = func(node any, prefix string) {
		if len(found) > 1 {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			for k, child := range v {
				cp := k
				if prefix != "" {
					cp = prefix + "." + k
				}
				if cp == path {
					found = append(found, gatePathRef{parentMap: v, key: k})
					continue
				}
				if strings.HasPrefix(path, cp+".") || strings.HasPrefix(path, cp+"[") {
					walk(child, cp)
				}
			}
		case []any:
			for i, child := range v {
				cp := prefix + "[" + strconv.Itoa(i) + "]"
				if cp == path {
					found = append(found, gatePathRef{parentArr: v, index: i})
					continue
				}
				if strings.HasPrefix(path, cp+".") || strings.HasPrefix(path, cp+"[") {
					walk(child, cp)
				}
			}
		}
	}
	walk(root, "")
	if len(found) != 1 {
		return gatePathRef{}, false
	}
	return found[0], true
}

// collectStringLeaves lists the string leaves under node in gate path
// spelling. The worker status and kernel-owned verification subtree are never
// writable by a repair and are skipped. ok is false once a bound is exceeded.
func collectStringLeaves(node any, prefix string, out map[string]string, bytes *int) bool {
	switch v := node.(type) {
	case string:
		if prefix == "" || prefix == patchStatusPath {
			return true
		}
		if len(out) >= maxExpandedPatchLeaves || *bytes+len(v) > maxExpandedPatchBytes {
			return false
		}
		out[prefix] = v
		*bytes += len(v)
	case map[string]any:
		for k, child := range v {
			if prefix == "" && (k == patchStatusPath || k == "verification" || k == "mode" || k == "asset_ref") {
				continue
			}
			cp := k
			if prefix != "" {
				cp = prefix + "." + k
			}
			if !collectStringLeaves(child, cp, out, bytes) {
				return false
			}
		}
	case []any:
		for i, child := range v {
			if !collectStringLeaves(child, prefix+"["+strconv.Itoa(i)+"]", out, bytes) {
				return false
			}
		}
	}
	return true
}

// expandContainerLeaves turns an unattributed non-root container violation
// into the bounded set of string leaves below it, so the repair can stay in
// field-patch mode instead of regenerating the whole draft. A root ("$")
// violation without attribution keeps full-draft mode.
func expandContainerLeaves(draft map[string]any, path string) (map[string]string, bool) {
	path = normalizePatchPath(path)
	if path == "" || path == "$" {
		return nil, false
	}
	ref, ok := resolveJSONFieldRef(draft, path)
	if !ok {
		return nil, false
	}
	node := ref.value()
	prefix := path
	switch node.(type) {
	case map[string]any, []any:
	default:
		return nil, false
	}
	out := map[string]string{}
	bytes := 0
	if !collectStringLeaves(node, prefix, out, &bytes) || len(out) == 0 {
		return nil, false
	}
	return out, true
}

// applyHostPathRelativization losslessly collapses host/sandbox absolute
// paths to their registered repository-relative tail, then applies the
// bounded runtime temp/cache placeholder policy, in values and in map keys,
// for fields whose feedback is exclusively HOST_ABS_PATH_DENIED. Unknown
// unrelated host paths stay untouched for model repair; nothing is masked
// wholesale, and the caller re-inspects the whole candidate.
func applyHostPathRelativization(g *redaction.Gate, draft map[string]any, feedback []redaction.RewriteFeedbackItem, policies ...*runtimePathPolicy) (map[string]any, bool) {
	if g == nil || draft == nil || len(feedback) == 0 {
		return nil, false
	}
	policy := newRuntimePathPolicy("", nil, "", true)
	if len(policies) > 0 && policies[0] != nil {
		policy = policies[0]
	}
	groups, blocked, blockAll := deterministicFeedbackGroups(draft, feedback)
	if blockAll {
		return nil, false
	}
	paths := make([]string, 0, len(groups))
	for path, items := range groups {
		if blocked[path] {
			continue
		}
		allHost := true
		for _, item := range items {
			if item.RuleID != "HOST_ABS_PATH_DENIED" {
				allHost = false
				break
			}
		}
		if allHost {
			paths = append(paths, path)
		}
	}
	if len(paths) == 0 {
		return nil, false
	}
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		return nil, false
	}
	// Longest path first so a key rename never invalidates a deeper pending path.
	sort.Slice(paths, func(i, j int) bool {
		if len(paths[i]) != len(paths[j]) {
			return len(paths[i]) > len(paths[j])
		}
		return paths[i] < paths[j]
	})
	changed := false
	for _, path := range paths {
		ref, ok := resolveJSONFieldRef(cloned, path)
		if !ok {
			continue
		}
		if next, valueChanged := normalizeHostPathValue(g, ref.value(), ref.key, policy); valueChanged {
			ref.set(next)
			changed = true
		}
		if ref.parentMap != nil {
			if nextKey := normalizeRuntimeHostPath(g, ref.key, "", policy, nil); nextKey != ref.key && nextKey != "" {
				if _, clash := ref.parentMap[nextKey]; !clash {
					ref.parentMap[nextKey] = ref.parentMap[ref.key]
					delete(ref.parentMap, ref.key)
					changed = true
				}
			}
		}
	}
	return cloned, changed
}

func normalizeHostPathValue(g *redaction.Gate, value any, fieldKey string, policy *runtimePathPolicy) (any, bool) {
	switch typed := value.(type) {
	case string:
		next := normalizeRuntimeHostPath(g, typed, fieldKey, policy, nil)
		return next, next != typed
	case []any:
		changed := false
		for i, child := range typed {
			next, childChanged := normalizeHostPathValue(g, child, fieldKey, policy)
			if childChanged {
				typed[i] = next
				changed = true
			}
		}
		return typed, changed
	case map[string]any:
		changed := false
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child, childChanged := normalizeHostPathValue(g, typed[key], key, policy)
			nextKey := normalizeRuntimeHostPath(g, key, "", policy, nil)
			if nextKey != key && nextKey != "" {
				if _, exists := typed[nextKey]; !exists {
					delete(typed, key)
					typed[nextKey] = child
					changed = true
					continue
				}
			}
			if childChanged {
				typed[key] = child
				changed = true
			}
		}
		return typed, changed
	default:
		return value, false
	}
}

// resolveJSONFieldRef resolves path with the legacy dotted parser first and
// then by the gate's exact path spelling.
func resolveJSONFieldRef(root map[string]any, path string) (gatePathRef, bool) {
	if segs, ok := parseJSONFieldPath(normalizePatchPath(path)); ok {
		var cur any = root
		var ref gatePathRef
		found := true
		for _, seg := range segs {
			if seg.isIndex {
				arr, isArr := cur.([]any)
				if !isArr || seg.index >= len(arr) {
					found = false
					break
				}
				ref = gatePathRef{parentArr: arr, index: seg.index}
				cur = arr[seg.index]
				continue
			}
			obj, isObj := cur.(map[string]any)
			if !isObj {
				found = false
				break
			}
			val, exists := obj[seg.key]
			if !exists {
				found = false
				break
			}
			ref = gatePathRef{parentMap: obj, key: seg.key}
			cur = val
		}
		if found {
			return ref, true
		}
	}
	return resolveGatePath(root, path)
}

// rewriteWrapperKeys are wrapper objects a model may put around its repaired
// draft or patch map despite instructions.
var rewriteWrapperKeys = []string{
	"patched_draft", "repaired_draft", "rewritten_draft", "previous_draft_json",
	"draft", "result", "output", "response", "data",
}

// hasDraftContent is hasDraftShape excluding the worker status and the
// kernel-owned verification block, so a bare {"status":"OK"} never counts as
// a repaired draft.
func hasDraftContent(parsed map[string]any) bool {
	for _, key := range draftShapeKeys {
		if key == patchStatusPath || key == "verification" {
			continue
		}
		if v, ok := parsed[key]; ok && !isEmptyReceiptValue(v) {
			return true
		}
	}
	return false
}

// patchListToMap accepts [{"field_path":p,"value":s}] style patch lists.
func patchListToMap(list []any) (map[string]any, bool) {
	out := map[string]any{}
	for _, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		var path string
		for _, k := range []string{"field_path", "path", "field", "key"} {
			if p, ok := obj[k].(string); ok && strings.TrimSpace(p) != "" {
				path = p
				break
			}
		}
		if path == "" {
			return nil, false
		}
		var val any
		for _, k := range []string{"value", "text", "rewritten", "new_value", "replacement", "patch"} {
			if v, ok := obj[k]; ok {
				val = v
				break
			}
		}
		if val == nil {
			return nil, false
		}
		out[path] = val
	}
	return out, len(out) > 0
}

// unwrapPatchValue accepts a single-string object such as {"text":"..."}.
func unwrapPatchValue(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case map[string]any:
		if len(t) != 1 {
			return "", false
		}
		for _, inner := range t {
			s, ok := inner.(string)
			return s, ok
		}
	}
	return "", false
}

// normalizeRewriteEnvelope strips common wrappers from a rewrite response
// before schema validation: an array-form patch list, a wrapper object around
// the draft or patch map, or an echoed violating_fields map in patch mode.
// Echoed request-shell keys are dropped, never scanned; whatever remains is a
// plain candidate that the caller still validates and fully re-gates.
func normalizeRewriteEnvelope(parsed map[string]any, requested map[string]string) map[string]any {
	return normalizeRewriteEnvelopeDepth(parsed, requested, 0)
}

func normalizeRewriteEnvelopeDepth(parsed map[string]any, requested map[string]string, depth int) map[string]any {
	if parsed == nil {
		return nil
	}
	patchMode := requested != nil
	if list, ok := parsed["patches"].([]any); ok {
		if m, ok := patchListToMap(list); ok {
			return map[string]any{"patches": m}
		}
	}
	if m, ok := parsed["patches"].(map[string]any); ok {
		return map[string]any{"patches": normalizeArrayContainerPatches(m, requested)}
	}
	if patchMode {
		if direct, ok := directFieldPatches(parsed, requested); ok {
			return map[string]any{"patches": direct}
		}
	}
	if hasDraftContent(parsed) {
		out := make(map[string]any, len(parsed))
		for k, v := range parsed {
			out[k] = v
		}
		for _, key := range shellEchoKeys {
			delete(out, key)
		}
		delete(out, "violating_fields")
		return out
	}
	if patchMode {
		if vf, ok := parsed["violating_fields"].(map[string]any); ok && len(vf) > 0 {
			return map[string]any{"patches": vf}
		}
	}
	if depth == 0 {
		for _, key := range rewriteWrapperKeys {
			inner, ok := parsed[key].(map[string]any)
			if !ok || len(inner) == 0 {
				continue
			}
			norm := normalizeRewriteEnvelopeDepth(inner, requested, depth+1)
			if _, hasPatches := norm["patches"]; hasPatches || hasDraftContent(norm) {
				return norm
			}
		}
	}
	return parsed
}

func normalizeArrayContainerPatches(raw map[string]any, requested map[string]string) map[string]any {
	if requested == nil || len(raw) == 0 {
		return raw
	}
	out := make(map[string]any, len(raw))
	for key, value := range raw {
		out[key] = value
	}
	for rawPath, value := range raw {
		array, ok := value.([]any)
		if !ok {
			continue
		}
		parent := normalizePatchPath(rawPath)
		paths := make([]string, len(array))
		for i := range array {
			paths[i] = parent + "[" + strconv.Itoa(i) + "]"
			if _, exists := requested[paths[i]]; !exists {
				paths = nil
				break
			}
			if _, isString := array[i].(string); !isString {
				paths = nil
				break
			}
		}
		if len(paths) == 0 {
			continue
		}
		allRequested := len(paths) == len(requested)
		if !allRequested {
			continue
		}
		delete(out, rawPath)
		for i, path := range paths {
			out[path] = array[i]
		}
	}
	return out
}

// localizePathSeamFindings returns only finding indexes implicated by a
// pure-path container violation. It runs the frozen gate on bounded in-memory
// windows and exposes indexes only; no candidate content leaves this package.
func localizePathSeamFindings(g *redaction.Gate, draft map[string]any, feedback []redaction.RewriteFeedbackItem) []int {
	if g == nil || draft == nil || len(feedback) == 0 || !pathOnlyCrossFieldFeedback(feedback) {
		return nil
	}
	findings, ok := draft["findings"].([]any)
	if !ok || len(findings) == 0 {
		return nil
	}
	indexes := map[int]bool{}
	for _, item := range feedback {
		path := normalizePatchPath(item.FieldPath)
		if index, ok := findingIndexFromContainerPath(path); ok {
			indexes[index] = true
		}
		for _, boundary := range item.BoundaryFields {
			if index, ok := findingIndexFromContainerPath(normalizePatchPath(boundary)); ok {
				indexes[index] = true
			}
		}
	}
	if len(indexes) > 0 {
		return sortedFindingIndexes(indexes)
	}
	if !hasFindingsContainerFeedback(feedback) {
		return nil
	}
	for i := range findings {
		single := map[string]any{"findings": []any{findings[i]}}
		if pathGateViolation(g, single) {
			indexes[i] = true
		}
	}
	for i := 0; i+1 < len(findings); i++ {
		window := map[string]any{"findings": []any{findings[i], findings[i+1]}}
		if pathGateViolation(g, window) {
			indexes[i] = true
			indexes[i+1] = true
		}
	}
	if len(indexes) == 0 {
		for start := 0; start < len(findings); start++ {
			end := start + 8
			if end > len(findings) {
				end = len(findings)
			}
			window := map[string]any{"findings": append([]any(nil), findings[start:end]...)}
			if pathGateViolation(g, window) {
				for i := start; i < end; i++ {
					indexes[i] = true
				}
				break
			}
		}
	}
	return sortedFindingIndexes(indexes)
}

func pathOnlyCrossFieldFeedback(feedback []redaction.RewriteFeedbackItem) bool {
	if len(feedback) == 0 {
		return false
	}
	cross := false
	for _, item := range feedback {
		rule := strings.ToUpper(strings.TrimSpace(item.RuleID))
		if rule != "HOST_ABS_PATH_DENIED" && rule != "PLAN_A_ABS_PATH_DENIED" {
			return false
		}
		if len(item.BoundaryFields) > 0 || denyTierOfPath(item.FieldPath, false) == denyTierCrossField {
			cross = true
		}
	}
	return cross
}

func hasFindingsContainerFeedback(feedback []redaction.RewriteFeedbackItem) bool {
	for _, item := range feedback {
		path := normalizePatchPath(item.FieldPath)
		if path == "findings" || (strings.HasPrefix(path, "findings[") && !strings.Contains(path, ".")) {
			return true
		}
	}
	return false
}

func pathGateViolation(g *redaction.Gate, candidate map[string]any) bool {
	verdict := g.InspectJSON(candidate)
	if verdict.Passed {
		return false
	}
	for _, violation := range verdict.Violations {
		if violation.RuleID == "HOST_ABS_PATH_DENIED" || violation.RuleID == "PLAN_A_ABS_PATH_DENIED" {
			return true
		}
	}
	return false
}

func sortedFindingIndexes(indexes map[int]bool) []int {
	out := make([]int, 0, len(indexes))
	for index := range indexes {
		out = append(out, index)
	}
	sort.Ints(out)
	return out
}

// canonicalPatchPath maps a model-chosen patch path onto a requested field
// path, accepting "$."-prefixed, dotted-index ("a.0.b") and JSON-pointer
// ("/a/0/b") spellings of the same path.
func canonicalPatchPath(raw string, allowed map[string]string) (string, bool) {
	path := normalizePatchPath(raw)
	if _, ok := allowed[path]; ok {
		return path, true
	}
	candidates := []string{}
	if strings.HasPrefix(path, "/") {
		segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
		candidates = append(candidates, joinPathSegments(segs))
	}
	candidates = append(candidates, joinPathSegments(strings.Split(path, ".")))
	for _, cand := range candidates {
		if _, ok := allowed[cand]; ok {
			return cand, true
		}
	}
	return "", false
}

func joinPathSegments(segs []string) string {
	var b strings.Builder
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if _, err := strconv.Atoi(seg); err == nil && b.Len() > 0 {
			b.WriteString("[" + seg + "]")
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(seg)
	}
	return b.String()
}

// estimateRewriteTokens is a conservative output-token estimate for a
// rewritten value: ~3 ASCII bytes or one non-ASCII rune per token, plus JSON
// key/escape overhead.
func estimateRewriteTokens(s string) int {
	ascii, other := 0, 0
	for _, r := range s {
		if r < 0x80 {
			ascii++
		} else {
			other++
		}
	}
	return ascii/3 + other + 16
}

type patchBatch struct {
	paths     []string
	maxTokens int
	escalated bool
}

// planPatchBatches packs requested fields into batches whose estimated output
// fits about half of maxTokens. An oversized single field gets an escalated
// budget (the LLM client still caps it at the pool's max_tokens).
func planPatchBatches(fields map[string]string, maxTokens int) []patchBatch {
	paths := make([]string, 0, len(fields))
	for p := range fields {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	capacity := maxTokens / 2
	if capacity < 256 {
		capacity = 256
	}
	var batches []patchBatch
	var cur []string
	used := 0
	flush := func() {
		if len(cur) > 0 {
			batches = append(batches, patchBatch{paths: cur, maxTokens: maxTokens})
			cur, used = nil, 0
		}
	}
	for _, p := range paths {
		est := estimateRewriteTokens(fields[p]) + len(p)/3
		if est > capacity {
			flush()
			batches = append(batches, patchBatch{paths: []string{p}, maxTokens: maxTokens * 2, escalated: true})
			continue
		}
		if used+est > capacity {
			flush()
		}
		cur = append(cur, p)
		used += est
	}
	flush()
	return batches
}

// exclusivelyPathFeedback reports whether every rule attributed to path is a
// host/sandbox absolute-path rule. It is used to limit the extra unchanged-
// rewrite salvage to path-only fields; unresolved raw-record/source fields
// keep the historical one-call unchanged behavior.
func exclusivelyPathFeedback(feedback []redaction.RewriteFeedbackItem, path string, fields map[string]string) bool {
	items := feedbackForPaths(feedback, []string{path}, fields)
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		if item.RuleID != "HOST_ABS_PATH_DENIED" && item.RuleID != "PLAN_A_ABS_PATH_DENIED" {
			return false
		}
	}
	return true
}

// feedbackForPaths keeps the feedback items attributed to any of paths, by
// their own field path or boundary attribution.
func feedbackForPaths(feedback []redaction.RewriteFeedbackItem, paths []string, fields map[string]string) []redaction.RewriteFeedbackItem {
	in := make(map[string]bool, len(paths))
	for _, p := range paths {
		in[p] = true
	}
	out := make([]redaction.RewriteFeedbackItem, 0, len(feedback))
	for _, item := range feedback {
		keep := in[normalizePatchPath(item.FieldPath)]
		for _, bf := range item.BoundaryFields {
			if in[normalizePatchPath(bf)] {
				keep = true
			}
		}
		if !keep {
			// Container items expanded into leaves: keep the item for every
			// batch that owns one of its descendants.
			container := normalizePatchPath(item.FieldPath)
			for _, p := range paths {
				if container == "" || container == "$" || jsonPathWithin(container, p) {
					if _, isLeaf := fields[container]; !isLeaf {
						keep = true
						break
					}
				}
			}
		}
		if keep {
			out = append(out, item)
		}
	}
	return out
}

func subsetFields(fields map[string]string, paths []string) map[string]string {
	out := make(map[string]string, len(paths))
	for _, p := range paths {
		out[p] = fields[p]
	}
	return out
}
