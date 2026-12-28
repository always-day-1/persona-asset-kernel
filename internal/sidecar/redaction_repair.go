package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	// maxSeamLocalizeChecks caps in-memory frozen-gate probes for cross-field
	// seam localization to strictly bounded O(N) cost.
	maxSeamLocalizeChecks = 64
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
	out, ok, _ := patchListToMapForDraft(list, nil)
	return out, ok
}

// patchListToMapForDraft accepts [{"field_path":p,"value":s}] style patch
// lists and, when draft is provided, checks every locked finding anchor entry
// before inserting into the merged map so a duplicate path that mutates and
// then echoes the original value cannot pass via last-write-wins.
func patchListToMapForDraft(list []any, draft map[string]any) (map[string]any, bool, bool) {
	out := map[string]any{}
	for _, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, false, false
		}
		var path string
		for _, k := range []string{"field_path", "path", "field", "key"} {
			if p, ok := obj[k].(string); ok && strings.TrimSpace(p) != "" {
				path = p
				break
			}
		}
		if path == "" {
			return nil, false, false
		}
		var val any
		hasVal := false
		for _, k := range []string{"value", "text", "rewritten", "new_value", "replacement", "patch"} {
			if v, ok := obj[k]; ok {
				val = v
				hasVal = true
				break
			}
		}
		if !hasVal {
			return nil, false, false
		}
		if draft != nil && isLockedFindingAnchorPath(path) {
			if !isUnchangedLockedAnchorPatch(draft, path, val) {
				return nil, false, true
			}
		}
		if val == nil {
			return nil, false, false
		}
		out[path] = val
	}
	return out, len(out) > 0, false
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
	norm, _ := normalizeRewriteEnvelopeDepth(parsed, requested, nil, 0)
	return norm
}

// normalizeRewriteEnvelopeForDraft normalizes a rewrite response like
// normalizeRewriteEnvelope while validating every array-form patch list item
// targeting a locked finding anchor against draft before map deduplication.
func normalizeRewriteEnvelopeForDraft(parsed map[string]any, requested map[string]string, draft map[string]any) (map[string]any, error) {
	return normalizeRewriteEnvelopeDepth(parsed, requested, draft, 0)
}

func normalizeRewriteEnvelopeDepth(parsed map[string]any, requested map[string]string, draft map[string]any, depth int) (map[string]any, error) {
	if parsed == nil {
		return nil, nil
	}
	patchMode := requested != nil
	if list, ok := parsed["patches"].([]any); ok {
		m, ok, anchorMutated := patchListToMapForDraft(list, draft)
		if anchorMutated {
			return nil, &redaction.RewriteFormatError{Reason: "anchor_mutated"}
		}
		if ok {
			return map[string]any{"patches": m}, nil
		}
	}
	if m, ok := parsed["patches"].(map[string]any); ok {
		return map[string]any{"patches": normalizeArrayContainerPatches(m, requested)}, nil
	}
	if patchMode {
		if direct, ok := directFieldPatches(parsed, requested); ok {
			return map[string]any{"patches": direct}, nil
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
		return out, nil
	}
	if patchMode {
		if vf, ok := parsed["violating_fields"].(map[string]any); ok && len(vf) > 0 {
			return map[string]any{"patches": vf}, nil
		}
	}
	if depth == 0 {
		for _, key := range rewriteWrapperKeys {
			inner, ok := parsed[key].(map[string]any)
			if !ok || len(inner) == 0 {
				continue
			}
			norm, err := normalizeRewriteEnvelopeDepth(inner, requested, draft, depth+1)
			if err != nil {
				return nil, err
			}
			if _, hasPatches := norm["patches"]; hasPatches || hasDraftContent(norm) {
				return norm, nil
			}
		}
	}
	return parsed, nil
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
	checks := 0
	for i := range findings {
		if checks >= maxSeamLocalizeChecks {
			break
		}
		checks++
		single := map[string]any{"findings": []any{findings[i]}}
		if pathGateViolation(g, single) {
			indexes[i] = true
		}
	}
	for i := 0; i+1 < len(findings) && checks < maxSeamLocalizeChecks; i++ {
		checks++
		window := map[string]any{"findings": []any{findings[i], findings[i+1]}}
		if pathGateViolation(g, window) {
			indexes[i] = true
			indexes[i+1] = true
		}
	}
	if len(indexes) == 0 {
		for start := 0; start < len(findings) && checks < maxSeamLocalizeChecks; start++ {
			checks++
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

// isRedlineFeedbackCategory reports categories that must NEVER enter seam
// localization or span-marked rewrites, preserving identical fail-closed
// behavior and zero timing/oracle side-channels on credentials/PII/custom rules.
func isRedlineFeedbackCategory(cat string) bool {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "credential", "pii_or_identity", "pii", "custom_pattern",
		"business_identifier", "raw_identifier", "secret", "sensitive_identifier":
		return true
	}
	return false
}

func isRedlineFeedbackItem(item redaction.RewriteFeedbackItem) bool {
	if isRedlineFeedbackCategory(item.Category) {
		return true
	}
	rule := strings.ToUpper(strings.TrimSpace(item.RuleID))
	for _, tok := range []string{
		"CREDENTIAL", "SECRET", "API_KEY", "BEARER", "PRIVATE_KEY",
		"PII", "EMAIL", "CUSTOM_PATTERN", "BUSINESS_ID", "RAW_IDENTIFIER",
	} {
		if strings.Contains(rule, tok) {
			return true
		}
	}
	return false
}

func hasRedlineFeedback(feedback []redaction.RewriteFeedbackItem) bool {
	for _, item := range feedback {
		if isRedlineFeedbackItem(item) {
			return true
		}
	}
	return false
}

// isNetworkOrPathSeamFeedback reports whether feedback contains an internal
// domain, IPv4, or host-path seam violation (the primary cause of cross-field
// container deadlocks such as INTERNAL_DOMAIN_DENIED).
func isNetworkOrPathSeamFeedback(feedback []redaction.RewriteFeedbackItem) bool {
	for _, item := range feedback {
		if isNetworkOrPathRule(item.RuleID) {
			return true
		}
	}
	return false
}

func isNetworkOrPathRule(ruleID string) bool {
	switch strings.ToUpper(strings.TrimSpace(ruleID)) {
	case "INTERNAL_DOMAIN_DENIED", "IPV4_ADDRESS_DENIED", "HOST_ABS_PATH_DENIED", "PLAN_A_ABS_PATH_DENIED":
		return true
	}
	return false
}

// pathNetworkOnlyFeedback reports a non-empty, redline-free block in which
// every rule is a host-path or network rule.
func pathNetworkOnlyFeedback(feedback []redaction.RewriteFeedbackItem) bool {
	if len(feedback) == 0 || hasRedlineFeedback(feedback) {
		return false
	}
	for _, item := range feedback {
		if !isNetworkOrPathRule(item.RuleID) {
			return false
		}
	}
	return true
}

// generateRewriteNonce produces a fresh 64-bit cryptographically random hex
// nonce per L2 rewrite request so untrusted repository content cannot forge
// span-marker closing tags.
func generateRewriteNonce() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// Fall back only if OS entropy fails; still bounded hex.
		return "0000000000000000"
	}
	return hex.EncodeToString(buf[:])
}

func hasRewriteNonceMarker(s, nonce string) bool {
	if s == "" {
		return false
	}
	if nonce != "" && strings.Contains(s, nonce) {
		return true
	}
	return strings.Contains(s, "<<<HIT_") || strings.Contains(s, "<<<END_")
}

// parsedHasRewriteNonceMarker serializes the entire parsed rewrite JSON without
// HTML escaping so transient nonce tokens or <<<HIT_/<<<END_ prefixes moved into
// unrequested fields (or stripped of _<n>) are always rejected.
func parsedHasRewriteNonceMarker(parsed map[string]any, nonce string) bool {
	if parsed == nil {
		return false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(parsed); err != nil {
		return true
	}
	return hasRewriteNonceMarker(buf.String(), nonce)
}

type markedSpanInterval struct {
	start  int
	end    int
	ruleID string
}

// markViolatingFieldsWithNonce builds a transient L2-internal view of sub
// wrapping exact gate-reported FeedbackSpans with per-request 64-bit random
// nonce markers (`<<<HIT_<nonce>_<k>:<RULE>>>>...<<<END_<nonce>_<k>>>>`).
// Redline items are never marked; sub is never mutated.
func markViolatingFieldsWithNonce(sub map[string]string, feedback []redaction.RewriteFeedbackItem, nonce string) (map[string]string, bool) {
	marked, _, ok := markViolatingFieldsWithNonceSpans(sub, feedback, nonce)
	return marked, ok
}

// fieldHasUncoveredViolation reports whether any feedback item affecting path
// (directly, via an ancestor/root container, or via boundary attribution) lacks
// valid exact spans on path itself. When true, local FeedbackSpans do not cover
// every required edit (for example CODE_ANCHOR_SEQUENCE_DENIED or a cross-field
// findings container hit alongside RAW_SOURCE_TOKEN_SMUGGLE), so enforcing
// outsideSpansPreserved on path would deadlock valid de-collision rewrites.
func fieldHasUncoveredViolation(path, raw string, feedback []redaction.RewriteFeedbackItem) bool {
	for _, item := range feedback {
		normFP := normalizePatchPath(item.FieldPath)
		affects := normFP == path || normFP == "" || normFP == "$" || jsonPathWithin(normFP, path)
		if !affects {
			for _, rawBP := range item.BoundaryFields {
				bp := normalizePatchPath(rawBP)
				if bp == path || (bp != "" && bp != "$" && jsonPathWithin(bp, path)) {
					affects = true
					break
				}
			}
		}
		if !affects {
			continue
		}
		if normFP != path || !validFeedbackSpans(raw, item.Spans) {
			return true
		}
	}
	return false
}

// markViolatingFieldsWithNonceSpans wraps exact gate-reported FeedbackSpans
// with per-request random nonce markers and also returns the merged rune
// intervals per marked field path for deterministic host preservation checks.
// Fields concurrently affected by uncovered no-span violations (such as
// cross-field container collisions or CODE_ANCHOR_SEQUENCE_DENIED) are skipped
// so outsideSpansPreserved never locks out legitimate de-collision rewrites.
func markViolatingFieldsWithNonceSpans(sub map[string]string, feedback []redaction.RewriteFeedbackItem, nonce string) (map[string]string, map[string][]markedSpanInterval, bool) {
	if len(sub) == 0 || len(feedback) == 0 || nonce == "" || hasRedlineFeedback(feedback) {
		return sub, nil, false
	}
	spansByPath := map[string][]markedSpanInterval{}
	for _, item := range feedback {
		if isRedlineFeedbackItem(item) || len(item.Spans) == 0 {
			continue
		}
		path := normalizePatchPath(item.FieldPath)
		raw, ok := sub[path]
		if !ok || !validFeedbackSpans(raw, item.Spans) {
			continue
		}
		if fieldHasUncoveredViolation(path, raw, feedback) {
			continue
		}
		rule := strings.TrimSpace(item.RuleID)
		if rule == "" {
			rule = "REDACTED_SPAN"
		}
		for _, sp := range item.Spans {
			spansByPath[path] = append(spansByPath[path], markedSpanInterval{
				start: sp.StartRune, end: sp.EndRune, ruleID: rule,
			})
		}
	}
	if len(spansByPath) == 0 {
		return sub, nil, false
	}
	marked := make(map[string]string, len(sub))
	for k, v := range sub {
		marked[k] = v
	}
	mergedByPath := make(map[string][]markedSpanInterval, len(spansByPath))
	anyMarked := false
	paths := make([]string, 0, len(spansByPath))
	for p := range spansByPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		raw := sub[p]
		runes := []rune(raw)
		ivs := spansByPath[p]
		sort.Slice(ivs, func(i, j int) bool {
			if ivs[i].start != ivs[j].start {
				return ivs[i].start < ivs[j].start
			}
			return ivs[i].end < ivs[j].end
		})
		merged := make([]markedSpanInterval, 0, len(ivs))
		for _, iv := range ivs {
			if iv.start < 0 || iv.end <= iv.start || iv.end > len(runes) {
				continue
			}
			if n := len(merged); n > 0 && iv.start <= merged[n-1].end {
				if iv.end > merged[n-1].end {
					merged[n-1].end = iv.end
				}
			} else {
				merged = append(merged, iv)
			}
		}
		if len(merged) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		for idx, iv := range merged {
			if iv.start > last {
				b.WriteString(string(runes[last:iv.start]))
			}
			b.WriteString(fmt.Sprintf("<<<HIT_%s_%d:%s>>>", nonce, idx+1, iv.ruleID))
			b.WriteString(string(runes[iv.start:iv.end]))
			b.WriteString(fmt.Sprintf("<<<END_%s_%d>>>", nonce, idx+1))
			last = iv.end
		}
		if last < len(runes) {
			b.WriteString(string(runes[last:]))
		}
		marked[p] = b.String()
		mergedByPath[p] = merged
		anyMarked = true
	}
	if !anyMarked {
		return sub, nil, false
	}
	return marked, mergedByPath, true
}

func isSpanEdgeTrimRune(r rune) bool {
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case ':', '：', ',', '，', '-', '—':
		return true
	}
	return false
}

// outsideSpansPreserved deterministically verifies that a span-marked rewrite
// preserves every non-empty text segment outside spans in exact order (head
// prefix, ordered middle segments, tail suffix), allowing only narrow
// whitespace or connector punctuation adjustments directly at a span edge.
func outsideSpansPreserved(original, rewritten string, spans []markedSpanInterval) bool {
	if len(spans) == 0 {
		return true
	}
	origRunes := []rune(original)
	sorted := make([]markedSpanInterval, 0, len(spans))
	for _, sp := range spans {
		if sp.start < 0 || sp.end <= sp.start || sp.end > len(origRunes) {
			continue
		}
		sorted = append(sorted, sp)
	}
	if len(sorted) == 0 {
		return true
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start < sorted[j].start
		}
		return sorted[i].end < sorted[j].end
	})
	merged := make([]markedSpanInterval, 0, len(sorted))
	for _, iv := range sorted {
		if n := len(merged); n > 0 && iv.start <= merged[n-1].end {
			if iv.end > merged[n-1].end {
				merged[n-1].end = iv.end
			}
		} else {
			merged = append(merged, iv)
		}
	}
	type outsideAnchor struct {
		text         string
		anchoredHead bool
		anchoredTail bool
	}
	anchors := make([]outsideAnchor, 0, len(merged)+1)
	addSeg := func(seg []rune, touchesLeft, touchesRight, isHead, isTail bool) {
		if len(seg) == 0 {
			return
		}
		s := string(seg)
		if touchesLeft {
			s = strings.TrimLeftFunc(s, isSpanEdgeTrimRune)
		}
		if touchesRight {
			s = strings.TrimRightFunc(s, isSpanEdgeTrimRune)
		}
		if isHead {
			s = strings.TrimLeftFunc(s, unicode.IsSpace)
		}
		if isTail {
			s = strings.TrimRightFunc(s, unicode.IsSpace)
		}
		if s == "" {
			return
		}
		anchors = append(anchors, outsideAnchor{
			text:         s,
			anchoredHead: isHead,
			anchoredTail: isTail,
		})
	}
	addSeg(origRunes[:merged[0].start], false, true, true, false)
	for i := 0; i+1 < len(merged); i++ {
		addSeg(origRunes[merged[i].end:merged[i+1].start], true, true, false, false)
	}
	addSeg(origRunes[merged[len(merged)-1].end:], true, false, false, true)
	if len(anchors) == 0 {
		return true
	}
	rew := strings.TrimSpace(rewritten)
	if rew == "" {
		return false
	}
	pos := 0
	for i, a := range anchors {
		switch {
		case a.anchoredHead && a.anchoredTail:
			if rew != a.text {
				return false
			}
			pos = len(rew)
		case a.anchoredHead:
			if !strings.HasPrefix(rew, a.text) {
				return false
			}
			pos = len(a.text)
		case a.anchoredTail:
			if i != len(anchors)-1 {
				return false
			}
			if !strings.HasSuffix(rew, a.text) || len(rew)-len(a.text) < pos {
				return false
			}
			pos = len(rew)
		default:
			idx := strings.Index(rew[pos:], a.text)
			if idx < 0 {
				return false
			}
			pos += idx + len(a.text)
		}
	}
	return true
}

var findingAnchorKeys = map[string]bool{
	"path":       true,
	"lines":      true,
	"symbol":     true,
	"block_id":   true,
	"section_id": true,
	"source_ref": true,
}

// canonicalLockedAnchorPath normalizes path and reports whether it targets an
// immutable anchor field under findings[i] (path, lines, symbol, block_id,
// section_id, source_ref), regardless of JSON-pointer or dotted-index spelling.
func canonicalLockedAnchorPath(path string) (string, bool) {
	norm := normalizePatchPath(path)
	if norm == "" || norm == "$" {
		return "", false
	}
	if strings.HasPrefix(norm, "/") {
		norm = joinPathSegments(strings.Split(strings.TrimPrefix(norm, "/"), "/"))
	} else if !strings.Contains(norm, "[") && strings.Contains(norm, ".") {
		norm = joinPathSegments(strings.Split(norm, "."))
	}
	segs, ok := parseJSONFieldPath(norm)
	if !ok || len(segs) < 3 {
		return "", false
	}
	if segs[0].isIndex || segs[0].key != "findings" {
		return "", false
	}
	if !segs[1].isIndex {
		return "", false
	}
	if segs[2].isIndex || !findingAnchorKeys[segs[2].key] {
		return "", false
	}
	return norm, true
}

// isLockedFindingAnchorPath reports whether path targets an immutable anchor
// field under findings[i] (path, lines, symbol, block_id, section_id,
// source_ref), regardless of JSON-pointer or dotted-index spelling.
func isLockedFindingAnchorPath(path string) bool {
	_, ok := canonicalLockedAnchorPath(path)
	return ok
}

// isUnchangedLockedAnchorPatch reports whether a patch entry targeting a
// locked finding anchor echoes the exact original value from draft without
// modifying, clearing, or fabricating it.
func isUnchangedLockedAnchorPatch(draft map[string]any, rawPath string, val any) bool {
	if draft == nil {
		return false
	}
	normPath, ok := canonicalLockedAnchorPath(rawPath)
	if !ok {
		return false
	}
	normDraft, err := cloneJSONMap(draft)
	if err != nil {
		return false
	}
	ref, exists := resolveJSONFieldRef(normDraft, normPath)
	if !exists {
		return false
	}
	origVal := ref.value()
	if str, ok := unwrapPatchValue(val); ok {
		origStr, origIsStr := origVal.(string)
		return origIsStr && str == origStr
	}
	candBytes, err := json.Marshal(val)
	if err != nil {
		return false
	}
	var normCand any
	if err := json.Unmarshal(candBytes, &normCand); err != nil {
		return false
	}
	return reflect.DeepEqual(origVal, normCand)
}

// verifyRewritePreservesAnchors enforces that candidateDraft preserves the
// exact findings count, order, and immutable anchor fields (path, lines,
// symbol, block_id, section_id, source_ref) from originalDraft, and never
// fabricates anchor fields when the original carried none.
func verifyRewritePreservesAnchors(originalDraft, candidateDraft map[string]any) bool {
	if originalDraft == nil {
		return true
	}
	if candidateDraft == nil {
		return false
	}
	origNorm, err := cloneJSONMap(originalDraft)
	if err != nil {
		return false
	}
	candNorm, err := cloneJSONMap(candidateDraft)
	if err != nil {
		return false
	}
	origRaw, origHas := origNorm["findings"]
	if !origHas || origRaw == nil {
		candRaw, candHas := candNorm["findings"]
		if !candHas || candRaw == nil {
			return true
		}
		candFindings, ok := candRaw.([]any)
		return ok && len(candFindings) == 0
	}
	origFindings, ok := origRaw.([]any)
	if !ok {
		return reflect.DeepEqual(origRaw, candNorm["findings"])
	}
	if len(origFindings) == 0 {
		candRaw, candHas := candNorm["findings"]
		if !candHas || candRaw == nil {
			return true
		}
		candFindings, ok := candRaw.([]any)
		return ok && len(candFindings) == 0
	}
	origHasAnyAnchor := false
	for _, item := range origFindings {
		obj, isObj := item.(map[string]any)
		if !isObj {
			continue
		}
		for key := range findingAnchorKeys {
			if _, exists := obj[key]; exists {
				origHasAnyAnchor = true
				break
			}
		}
		if origHasAnyAnchor {
			break
		}
	}
	candFindings, ok := candNorm["findings"].([]any)
	if !origHasAnyAnchor {
		// Original carried zero anchors: ensure candidate does not fabricate any.
		for _, item := range candFindings {
			obj, isObj := item.(map[string]any)
			if !isObj {
				continue
			}
			for key := range findingAnchorKeys {
				if _, exists := obj[key]; exists {
					return false
				}
			}
		}
		return true
	}
	if !ok || len(candFindings) != len(origFindings) {
		return false
	}
	for i, origItem := range origFindings {
		origObj, isObj := origItem.(map[string]any)
		if !isObj {
			continue
		}
		candObj, ok := candFindings[i].(map[string]any)
		if !ok {
			return false
		}
		for key := range findingAnchorKeys {
			ov, oExists := origObj[key]
			cv, cExists := candObj[key]
			if oExists != cExists || !reflect.DeepEqual(ov, cv) {
				return false
			}
		}
	}
	return true
}

// localizeCrossFieldSeamFindings pinpoints 1–2 finding indexes responsible for
// a non-redline container/cross-field violation (such as INTERNAL_DOMAIN_DENIED
// or HOST_ABS_PATH_DENIED on findings) using bounded O(N) in-memory probes
// capped strictly at maxSeamLocalizeChecks (64). Redline categories skip
// immediately with 0 probes. A residual check verifies that removing the
// localized findings clears the target rules, so multi-finding (>2) seams
// transparently fall back to full-scope cross-field repair.
func localizeCrossFieldSeamFindings(ctx context.Context, g *redaction.Gate, draft map[string]any, feedback []redaction.RewriteFeedbackItem) ([]int, int) {
	return localizeSeamFindings(ctx, g, draft, feedback, false)
}

// localizeSeamFindings is localizeCrossFieldSeamFindings; withLeaves also
// counts the findings a pure path/network block names through plain leaf hits,
// so a leaf hit next to a container hit no longer fails the residual check.
// Only the stalled redirect sets it: first-round localization is unchanged.
func localizeSeamFindings(ctx context.Context, g *redaction.Gate, draft map[string]any, feedback []redaction.RewriteFeedbackItem, withLeaves bool) ([]int, int) {
	if g == nil || draft == nil || len(feedback) == 0 || hasRedlineFeedback(feedback) {
		return nil, 0
	}
	// A pure path/network block may name its contributors through boundary
	// attribution alone; those indexes are used directly, without requiring a
	// bare findings container next to them.
	boundary, boundaryOK := attributedFindingIndexes(feedback, withLeaves)
	if !boundaryOK || (len(boundary) == 0 && !hasFindingsContainerFeedback(feedback)) {
		return nil, 0
	}
	targetRules := map[string]bool{}
	for _, item := range feedback {
		path := normalizePatchPath(item.FieldPath)
		if path == "doc_updates" || jsonPathWithin("doc_updates", path) {
			return nil, 0
		}
		if summaryScopePath(path) {
			return nil, 0
		}
		for _, raw := range item.BoundaryFields {
			if summaryScopePath(normalizePatchPath(raw)) {
				return nil, 0
			}
		}
		if item.RuleID != "" {
			targetRules[item.RuleID] = true
		}
	}
	if len(targetRules) == 0 {
		return nil, 0
	}
	findings, ok := draft["findings"].([]any)
	if !ok || len(findings) == 0 {
		return nil, 0
	}

	checks := 0
	probeViolates := func(subset []any) bool {
		if len(subset) == 0 || checks >= maxSeamLocalizeChecks {
			return false
		}
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		checks++
		verdict := g.InspectJSON(map[string]any{"findings": subset})
		if verdict.Passed {
			return false
		}
		for _, v := range verdict.Violations {
			if isRedlineFeedbackItem(redaction.RewriteFeedbackItem{Category: v.Category, RuleID: v.RuleID}) {
				return false
			}
			if targetRules[v.RuleID] {
				return true
			}
		}
		return false
	}

	found := map[int]bool{}
	// First inspect explicit container finding indices if reported by the gate.
	for _, item := range feedback {
		path := normalizePatchPath(item.FieldPath)
		if idx, ok := findingIndexFromContainerPath(path); ok && idx >= 0 && idx < len(findings) {
			found[idx] = true
		}
	}
	for idx := range boundary {
		if idx >= len(findings) {
			return nil, 0
		}
		found[idx] = true
	}

	if len(found) == 0 {
		n := len(findings)
		if n <= 24 {
			for i := 0; i < n && checks < maxSeamLocalizeChecks; i++ {
				if probeViolates([]any{findings[i]}) {
					found[i] = true
					if len(found) > 2 {
						return nil, checks
					}
				}
			}
			if len(found) == 0 {
				for i := 0; i+1 < n && checks < maxSeamLocalizeChecks; i++ {
					if probeViolates([]any{findings[i], findings[i+1]}) {
						found[i] = true
						found[i+1] = true
						if len(found) > 2 {
							return nil, checks
						}
					}
				}
			}
		} else {
			// Bounded overlapping chunks (size 8, stride 7) cover every single
			// item and every adjacent pair in ~N/7 probes (14 probes for N=100).
			type span struct{ start, end int }
			var badChunks []span
			for start := 0; start < n && checks < maxSeamLocalizeChecks; start += 7 {
				end := start + 8
				if end > n {
					end = n
				}
				if probeViolates(findings[start:end]) {
					badChunks = append(badChunks, span{start, end})
					if len(badChunks) > 2 {
						return nil, checks
					}
				}
				if end == n {
					break
				}
			}
			seenSingle := map[int]bool{}
			for _, ch := range badChunks {
				for i := ch.start; i < ch.end && checks < maxSeamLocalizeChecks; i++ {
					if seenSingle[i] {
						continue
					}
					seenSingle[i] = true
					if probeViolates([]any{findings[i]}) {
						found[i] = true
						if len(found) > 2 {
							return nil, checks
						}
					}
				}
			}
			if len(found) == 0 {
				seenPair := map[int]bool{}
				for _, ch := range badChunks {
					for i := ch.start; i+1 < ch.end && checks < maxSeamLocalizeChecks; i++ {
						if seenPair[i] {
							continue
						}
						seenPair[i] = true
						if probeViolates([]any{findings[i], findings[i+1]}) {
							found[i] = true
							found[i+1] = true
							if len(found) > 2 {
								return nil, checks
							}
						}
					}
				}
			}
		}
	}

	if len(found) == 0 || len(found) > 2 {
		return nil, checks
	}

	// Verify completeness: removing the localized 1–2 findings must clear all
	// target rules from the remaining findings; otherwise the seam involves >2
	// findings (or another contributor) and must use full cross-field repair.
	if len(found) < len(findings) {
		rest := make([]any, 0, len(findings)-len(found))
		for i, item := range findings {
			if !found[i] {
				rest = append(rest, item)
			}
		}
		if checks >= maxSeamLocalizeChecks || probeViolates(rest) {
			return nil, checks
		}
	}
	if ctx != nil && ctx.Err() != nil {
		// A cancelled probe reads as clean; never localize on it.
		return nil, checks
	}

	return sortedFindingIndexes(found), checks
}

// attributedFindingIndexes returns the finding indexes a pure path/network
// block names through boundary attribution, plus plain leaf hits when
// withLeaves is set. ok is false when an attribution also
// points outside findings, where the residual probe could not verify it. Any
// other rule mix yields no indexes and keeps the container-only localization.
func attributedFindingIndexes(feedback []redaction.RewriteFeedbackItem, withLeaves bool) (map[int]bool, bool) {
	if !pathNetworkOnlyFeedback(feedback) {
		return nil, true
	}
	out := map[int]bool{}
	for _, item := range feedback {
		if len(item.BoundaryFields) == 0 && !withLeaves {
			continue
		}
		for _, raw := range append([]string{item.FieldPath}, item.BoundaryFields...) {
			path := normalizePatchPath(raw)
			if path == "" || path == "$" || path == "findings" {
				continue
			}
			idx, ok := findingIndexOf(path)
			if !ok {
				idx, ok = findingIndexFromContainerPath(path)
			}
			if !ok || idx < 0 {
				return nil, false
			}
			out[idx] = true
		}
	}
	return out, true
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
	splice    *spanSplice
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
			bp := normalizePatchPath(bf)
			if in[bp] {
				keep = true
				break
			}
			if bp != "" && bp != "$" {
				for _, p := range paths {
					if jsonPathWithin(bp, p) {
						keep = true
						break
					}
				}
				if keep {
					break
				}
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

// maxSeamPatchLeaves and maxSeamPatchFindings bound how many narrative leaves,
// over how many distinct findings, one localized or compact seam patch may
// rewrite.
const (
	maxSeamPatchLeaves   = 6
	maxSeamPatchFindings = 2
)

const (
	seamStrategyWholeDraft = "whole_draft"
	seamStrategyTargeted   = "targeted"

	spliceShapeList = "list"
	spliceShapeMap  = "map"
)

// rewriteSteering remembers, for one worker run, what the previous repair round
// failed on, so the next already budgeted round asks for something different.
// It lives only in the run's context and is never logged: the signature holds
// field paths. Rounds are sequential, and concurrent batches never touch it.
// All methods accept a nil receiver, which keeps the historical behavior.
type rewriteSteering struct {
	drifted     bool   // the running round changed text outside marked spans
	spanKey     string // draft and feedback the drift belongs to
	spliceTries int
	seam        *seamSignature
	spentWhole  []*seamSignature // blocks a whole-draft reply already answered
}

// seamSignature is one block as a repair round saw it. attrs holds every
// rule's own field path and, separately, its boundary attribution.
type seamSignature struct {
	pool     string
	strategy string
	rules    map[string]bool
	attrs    map[string]bool
	count    int
}

type rewriteSteeringKey struct{}

func withRewriteSteering(ctx context.Context, s *rewriteSteering) context.Context {
	return context.WithValue(ctx, rewriteSteeringKey{}, s)
}

func rewriteSteeringFromContext(ctx context.Context) *rewriteSteering {
	s, _ := ctx.Value(rewriteSteeringKey{}).(*rewriteSteering)
	return s
}

// draftKey identifies one unchanged draft together with its exact feedback,
// spans included. The verification receipt is left out: the host owns it and
// refreshes its timing between the primary pool and the fallback.
func (s *rewriteSteering) draftKey(rw redaction.RewriteRequest) string {
	if s == nil {
		return ""
	}
	draft := make(map[string]any, len(rw.Draft))
	for key, val := range rw.Draft {
		if key != "verification" {
			draft[key] = val
		}
	}
	raw, err := json.Marshal([]any{draft, rw.Feedback})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *rewriteSteering) noteSpanDrift(err error) {
	if s != nil && redaction.RewriteFormatReason(err) == "outside_span_mutated" {
		s.drifted = true
	}
}

// nextSpliceShape returns the fragment shape for a draft whose last repair
// drifted outside its spans: a numbered list, then once a numbered map, then
// nothing, which leaves the historical path to refuse.
func (s *rewriteSteering) nextSpliceShape(key string) string {
	if s == nil || key == "" || s.spanKey != key {
		return ""
	}
	switch s.spliceTries {
	case 0:
		return spliceShapeList
	case 1:
		return spliceShapeMap
	}
	return ""
}

// settleSpanDrift closes a round. A new candidate forgets the drift; a failure
// binds it to the still unchanged draft.
func (s *rewriteSteering) settleSpanDrift(key, usedShape string, err error) {
	if s == nil {
		return
	}
	switch {
	case err == nil:
		s.spanKey, s.spliceTries = "", 0
	case s.spanKey != "" && s.spanKey == key:
		if usedShape != "" {
			s.spliceTries++
		}
	case s.drifted:
		s.spanKey, s.spliceTries = key, 0
	default:
		s.spanKey, s.spliceTries = "", 0
	}
	s.drifted = false
}

func newSeamSignature(pool string, feedback []redaction.RewriteFeedbackItem) *seamSignature {
	sig := &seamSignature{pool: pool, rules: map[string]bool{}, attrs: map[string]bool{}, count: len(feedback)}
	for _, item := range feedback {
		sig.rules[item.RuleID] = true
		sig.attrs[item.RuleID+"\x00path\x00"+normalizePatchPath(item.FieldPath)] = true
		for _, raw := range item.BoundaryFields {
			sig.attrs[item.RuleID+"\x00boundary\x00"+normalizePatchPath(raw)] = true
		}
	}
	return sig
}

// stalledFrom reports the same attribution without fewer violations. A block
// that moved to other fields is a different block, not a stalled one.
func (c *seamSignature) stalledFrom(prev *seamSignature) bool {
	return c.count >= prev.count && maps.Equal(c.attrs, prev.attrs)
}

func (c *seamSignature) sharesRule(prev *seamSignature) bool {
	for rule := range c.rules {
		if prev.rules[rule] {
			return true
		}
	}
	return false
}

// shrunkFrom reports real progress: fewer violations, or the same number on a
// strict subset of the previous attribution. A changed draft digest is not
// progress.
func (c *seamSignature) shrunkFrom(prev *seamSignature) bool {
	if c.count != prev.count {
		return c.count < prev.count
	}
	if len(c.attrs) >= len(prev.attrs) {
		return false
	}
	for attr := range c.attrs {
		if !prev.attrs[attr] {
			return false
		}
	}
	return true
}

// advanceSeam records this round's signature and reports whether a structural
// path/network block should leave the whole-draft rewrite: a whole draft left
// the same attribution in this pool, or the block outlived a pool switch.
// After a targeted patch it stays targeted only while that makes progress.
func (s *rewriteSteering) advanceSeam(pool string, feedback []redaction.RewriteFeedbackItem, structural bool) bool {
	if s == nil {
		return false
	}
	prev, cur := s.seam, newSeamSignature(pool, feedback)
	s.seam = cur
	if prev == nil || !structural || !pathNetworkOnlyFeedback(feedback) || !cur.sharesRule(prev) {
		return false
	}
	switch prev.strategy {
	case seamStrategyWholeDraft:
		return cur.pool != prev.pool || cur.stalledFrom(prev) || s.wholeDraftSpent()
	case seamStrategyTargeted:
		return cur.shrunkFrom(prev)
	}
	return false
}

func (s *rewriteSteering) markSeam(strategy string) {
	if s != nil && s.seam != nil {
		s.seam.strategy = strategy
	}
}

// settleSeam closes a round. Only a whole draft that came back as a candidate
// proves anything about the block; a truncated or malformed reply does not.
func (s *rewriteSteering) settleSeam(err error) {
	if s != nil && s.seam != nil && err == nil && s.seam.strategy == seamStrategyWholeDraft {
		s.spentWhole = append(s.spentWhole, s.seam)
	}
}

// wholeDraftSpent reports that this pool already answered the current block
// with a whole draft and the block is back unshrunk.
func (s *rewriteSteering) wholeDraftSpent() bool {
	if s == nil || s.seam == nil {
		return false
	}
	return slices.ContainsFunc(s.spentWhole, func(prev *seamSignature) bool {
		return prev.pool == s.seam.pool && s.seam.stalledFrom(prev)
	})
}

// stalledSeamFields picks the narrative leaves for one targeted patch of a
// stalled path/network block: the localized 1-2 findings when rewriting their
// narrative can clear the block, otherwise the leaves the gate names directly
// within the original scope. Nil keeps the scoped whole-draft repair. A hit on
// a locked field is never redirected, because no writable leaf resolves it.
func stalledSeamFields(ctx context.Context, g *redaction.Gate, draft map[string]any, feedback []redaction.RewriteFeedbackItem, scope crossFieldRewriteScope) map[string]string {
	if g == nil || draft == nil || ctx.Err() != nil || !pathNetworkOnlyFeedback(feedback) {
		return nil
	}
	for _, item := range feedback {
		if path := normalizePatchPath(item.FieldPath); pathLeafLocked(path) || isImmutableMetadataPath(path) {
			return nil
		}
	}
	bounded := func(fields map[string]string) map[string]string {
		if len(fields) == 0 || len(fields) > maxSeamPatchLeaves {
			return nil
		}
		findings := map[int]bool{}
		for path := range fields {
			if idx, ok := findingIndexOf(path); ok {
				findings[idx] = true
			}
		}
		if len(findings) > maxSeamPatchFindings {
			return nil
		}
		return fields
	}
	if indexes, checks := localizeSeamFindings(ctx, g, draft, feedback, true); len(indexes) > 0 {
		if fields := bounded(seamNarrativeFields(draft, indexes)); fields != nil {
			if checks >= maxSeamLocalizeChecks || !seamLeavesCanClear(g, draft, fields, feedback) {
				return nil
			}
			return fields
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	fields := map[string]string{}
	for leaf, val := range scope.leaves(draft, feedback) {
		if !isNarrativeLeafPath(leaf) {
			continue
		}
		for _, item := range feedback {
			for _, raw := range append([]string{item.FieldPath}, item.BoundaryFields...) {
				path := normalizePatchPath(raw)
				if path == leaf || (path != "" && path != "$" && path != "findings" && jsonPathWithin(path, leaf)) {
					fields[leaf] = val
				}
			}
		}
	}
	return bounded(fields)
}

// seamLeavesCanClear spends one probe on whether neutral text in fields would
// clear the blocked rules from findings. If not, a locked or unlisted field
// contributes and a patch of these leaves would only burn the round.
func seamLeavesCanClear(g *redaction.Gate, draft map[string]any, fields map[string]string, feedback []redaction.RewriteFeedbackItem) bool {
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		return false
	}
	for path := range fields {
		if !setJSONFieldString(cloned, path, "已核对。") {
			return false
		}
	}
	rules := newSeamSignature("", feedback).rules
	for _, v := range g.InspectJSON(map[string]any{"findings": cloned["findings"]}).Violations {
		if rules[v.RuleID] {
			return false
		}
	}
	return true
}

// isNarrativeLeafPath reports whether path is free text a targeted repair may
// rewrite: a top-level narrative section, or a leaf reached only through
// narrative keys. Anchors, grading, status, metadata and doc_updates are not.
func isNarrativeLeafPath(path string) bool {
	segs, ok := parseJSONFieldPath(normalizePatchPath(path))
	if !ok || len(segs) == 0 || segs[0].isIndex {
		return false
	}
	narrative := false
	switch segs[0].key {
	case "summary", "gaps", "claims", "recommendations", "decisions":
		narrative = true
	case "findings":
	default:
		return false
	}
	for _, seg := range segs[1:] {
		if seg.isIndex {
			continue
		}
		if crossFieldLockedKeys[seg.key] || !crossFieldNarrativeKeys[seg.key] {
			return false
		}
		narrative = true
	}
	return narrative
}

// ownershipKeys name who or what an entry belongs to, wherever they appear.
var ownershipKeys = map[string]bool{
	"owner": true, "owners": true, "assignee": true, "assignees": true, "team": true, "author": true, "authors": true,
	"reviewer": true, "reviewers": true, "approver": true, "approvers": true, "maintainer": true, "maintainers": true,
	"id": true, "meta": true, "metadata": true, "tag": true, "tags": true, "label": true, "labels": true,
}

// isImmutableMetadataPath reports whether path is business metadata no rewrite
// may change, even when the gate names it directly: under findings every key
// outside the narrative allow-list, elsewhere the ownership keys. doc_updates
// is keyed by block and holds section bodies only, and the host restores
// verification itself. A metadata value that cannot pass the gate as it stands
// is refused, never reworded.
func isImmutableMetadataPath(path string) bool {
	segs, ok := parseJSONFieldPath(normalizePatchPath(path))
	if !ok || len(segs) == 0 || segs[0].isIndex || segs[0].key == "doc_updates" || segs[0].key == "verification" {
		return false
	}
	inFindings := segs[0].key == "findings"
	for i, seg := range segs {
		if seg.isIndex || (inFindings && i == 0) {
			continue
		}
		if ownershipKeys[strings.ToLower(seg.key)] || (inFindings && !crossFieldNarrativeKeys[seg.key]) {
			return true
		}
	}
	return false
}

// immutableMetadataOnly reports that every violation sits on immutable
// metadata, so no rewrite of any writable field can clear the block. A key the
// gate forbids outright is repaired by removing it and does not count.
func immutableMetadataOnly(feedback []redaction.RewriteFeedbackItem) bool {
	for _, item := range feedback {
		if item.RuleID == "FORBIDDEN_RAW_FIELD" {
			return false
		}
		for _, raw := range append([]string{item.FieldPath}, item.BoundaryFields...) {
			if path := normalizePatchPath(raw); !isImmutableMetadataPath(path) || isLockedFindingAnchorPath(path) {
				return false
			}
		}
	}
	return len(feedback) > 0
}

// verifyRewritePreservesMetadata requires every immutable metadata value to
// come back unchanged, with none added or lost. Only a key the gate forbids
// outright (FORBIDDEN_RAW_FIELD) may disappear.
func verifyRewritePreservesMetadata(original, candidate map[string]any, feedback []redaction.RewriteFeedbackItem) bool {
	var forbidden []string
	for _, item := range feedback {
		if item.RuleID == "FORBIDDEN_RAW_FIELD" {
			forbidden = append(forbidden, normalizePatchPath(item.FieldPath))
		}
	}
	collect := func(draft map[string]any) (map[string]any, bool) {
		normalized, err := cloneJSONMap(draft)
		if err != nil {
			return nil, false
		}
		out := map[string]any{}
		var walk func(node any, path string)
		walk = func(node any, path string) {
			if slices.Contains(forbidden, path) {
				return
			}
			switch v := node.(type) {
			case map[string]any:
				for key, child := range v {
					walk(child, strings.TrimPrefix(path+"."+key, "."))
				}
			case []any:
				for i, child := range v {
					walk(child, path+"["+strconv.Itoa(i)+"]")
				}
			default:
				if isImmutableMetadataPath(path) {
					out[path] = node
				}
			}
		}
		walk(normalized, "")
		return out, true
	}
	before, ok1 := collect(original)
	after, ok2 := collect(candidate)
	return ok1 && ok2 && reflect.DeepEqual(before, after)
}

// spanSplice switches a patch batch to numbered span fragments.
type spanSplice struct {
	system string
}

// spanSpliceTarget is one merged rune interval of one field; its host number
// is its position in the path- and offset-ordered target list plus one. left
// and right bound the kept text up to the neighbouring spans.
type spanSpliceTarget struct {
	path        string
	mark        int
	span        markedSpanInterval
	left, right int
}

func (t spanSpliceTarget) original(sub map[string]string) string {
	return string([]rune(sub[t.path])[t.span.start:t.span.end])
}

// spanSpliceTargets numbers the marked spans of narrative leaves. Fields
// without marks (red lines, uncovered conflicts, invalid spans) never appear.
func spanSpliceTargets(sub map[string]string, spans map[string][]markedSpanInterval) []spanSpliceTarget {
	paths := make([]string, 0, len(spans))
	for path := range spans {
		if _, ok := sub[path]; ok && isNarrativeLeafPath(path) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	var out []spanSpliceTarget
	for _, path := range paths {
		left := 0
		for i, span := range spans[path] {
			right := len([]rune(sub[path]))
			if i+1 < len(spans[path]) {
				right = spans[path][i+1].start
			}
			out = append(out, spanSpliceTarget{path: path, mark: i + 1, span: span, left: left, right: right})
			left = span.end
		}
	}
	return out
}

// spliceableFields reports the targets of a whole round before it is batched,
// judged against the complete feedback.
func spliceableFields(fields map[string]string, feedback []redaction.RewriteFeedbackItem) []spanSpliceTarget {
	_, spans, _ := markViolatingFieldsWithNonceSpans(fields, feedback, "probe")
	return spanSpliceTargets(fields, spans)
}

// applySpanReplacements validates the numbered fragments as one unit and
// splices them into the host's own copy of each field. replacements is a list
// of {"id","text"} objects or an id-keyed map; every id must appear exactly
// once with an acceptable fragment, or nothing is applied.
func applySpanReplacements(sub map[string]string, targets []spanSpliceTarget, replacements any) (map[string]string, bool) {
	texts := make(map[int]string, len(targets))
	put := func(rawID, rawText any) bool {
		id, ok := spliceID(rawID)
		text, isText := rawText.(string)
		if !ok || !isText || id < 1 || id > len(targets) {
			return false
		}
		if _, repeated := texts[id]; repeated || !acceptableFragment(sub, targets[id-1], text) {
			return false
		}
		texts[id] = strings.TrimSpace(text)
		return true
	}
	switch v := replacements.(type) {
	case []any:
		for _, item := range v {
			obj, ok := item.(map[string]any)
			if !ok || len(obj) != 2 || !put(obj["id"], obj["text"]) {
				return nil, false
			}
		}
	case map[string]any:
		for id, text := range v {
			if !put(id, text) {
				return nil, false
			}
		}
	default:
		return nil, false
	}
	if len(texts) != len(targets) || len(targets) == 0 {
		return nil, false
	}
	out := map[string]string{}
	for start := 0; start < len(targets); {
		path := targets[start].path
		runes := []rune(sub[path])
		var b strings.Builder
		last := 0
		for ; start < len(targets) && targets[start].path == path; start++ {
			t := targets[start]
			b.WriteString(string(runes[last:t.span.start]))
			// Whitespace at a span edge separates words of the kept text.
			orig := t.original(sub)
			body := strings.TrimLeftFunc(orig, unicode.IsSpace)
			// Two fragments with nothing but blanks between them are neighbours.
			if gap := string(runes[last:t.span.start]); last > 0 && strings.TrimSpace(gap) == "" && echoesAcross(texts[start], texts[start+1]) {
				return nil, false
			}
			b.WriteString(orig[:len(orig)-len(body)])
			b.WriteString(texts[start+1])
			b.WriteString(body[len(strings.TrimRightFunc(body, unicode.IsSpace)):])
			last = t.span.end
		}
		b.WriteString(string(runes[last:]))
		out[path] = b.String()
	}
	return out, true
}

func spliceID(raw any) (int, bool) {
	switch v := raw.(type) {
	case float64:
		id := int(v)
		return id, float64(id) == v
	case string:
		id, err := strconv.Atoi(v)
		return id, err == nil && strconv.Itoa(id) == v
	}
	return 0, false
}

const (
	deletedWordsEN = `(?:(?:content|text|span|value|code|source|fragment|data)[\s_-]*)?(?:removed|redacted|deleted|omitted|masked|hidden|stripped|censored|elided|placeholder)(?:[\s_-]*(?:content|text|span|value|code|source|fragment|data))?`
	deletedWordsZH = `(?:此处|内容|该内容|原文|原内容|片段|该片段)?(?:已|被|已被)?(?:删除|移除|去除|脱敏|省略|隐藏|屏蔽|隐去|打码|遮盖|略)|占位符?`
)

var (
	placeholderFragmentRX = regexp.MustCompile(`(?i)^(?:` + deletedWordsEN + `|` + deletedWordsZH + `|n/?a|none|null|nil|tbd)$`)
	placeholderBracketRX  = regexp.MustCompile(`(?i)[\[【［<{]\s*(?:` + deletedWordsEN + `|` + deletedWordsZH + `)\s*[\]】］>}]`)
)

// minNeighborEchoRunes is the shortest kept segment whose reappearance inside a
// fragment counts as restating the field.
const minNeighborEchoRunes = 6

// acceptableFragment refuses a fragment that deletes, repeats or placeholders
// the span, or that restates the text the host already keeps next to it, whole
// or just across the edge.
func acceptableFragment(sub map[string]string, t spanSpliceTarget, text string) bool {
	isWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
	if !strings.ContainsFunc(text, isWord) || hasRewriteNonceMarker(text, "") {
		return false
	}
	core := strings.TrimFunc(text, func(r rune) bool { return !isWord(r) })
	if placeholderFragmentRX.MatchString(core) || placeholderBracketRX.MatchString(text) {
		return false
	}
	squash := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	fragment := squash(text)
	if orig := squash(t.original(sub)); orig != "" && strings.Contains(fragment, orig) {
		return false
	}
	runes := []rune(sub[t.path])
	for _, kept := range []string{string(runes[t.left:t.span.start]), string(runes[t.span.end:t.right])} {
		kept = squash(strings.TrimFunc(kept, func(r rune) bool { return !isWord(r) }))
		if len([]rune(kept)) >= minNeighborEchoRunes && containsWords(fragment, kept) {
			return false
		}
	}
	return !echoesAcross(string(runes[t.left:t.span.start]), text) && !echoesAcross(text, string(runes[t.span.end:t.right]))
}

// containsWords reports whether s holds words without cutting a spaced word at
// either end: "Updated" does not restate "Update".
func containsWords(s, words string) bool {
	h, w := []rune(s), []rune(words)
	for i, end := 0, len(w); end <= len(h); i, end = i+1, end+1 {
		if slices.Equal(h[i:end], w) && (i == 0 || !sameSpacedWord(h[i-1], w[0])) && (end == len(h) || !sameSpacedWord(w[len(w)-1], h[end])) {
			return true
		}
	}
	return false
}

// negationRunes are single characters that flip or forbid what follows; one of
// them doubled at a splice edge is already a changed statement.
const negationRunes = "不未无非勿莫没禁"

// echoesAcross reports whether joining left and right repeats the same words on
// both sides of the edge ("不得" + "不得提交"): two or more characters, or one
// negation. Whitespace and invisible characters never hide a repeat, at the
// edge or inside it (an invisible one may stand for a blank or for nothing); behind
// other punctuation only a repeated negation counts, because "共 10 项：10 项动作"
// is a legitimate sentence.
func echoesAcross(left, right string) bool {
	return echoesFolded(foldBlanks(left, ""), foldBlanks(right, "")) || echoesFolded(foldBlanks(left, " "), foldBlanks(right, " "))
}

var invisibleRX = regexp.MustCompile(`\p{Cf}`)

// foldBlanks reads every invisible character as the given text and leaves one
// space between words.
func foldBlanks(s, invisible string) string {
	return strings.Join(strings.Fields(invisibleRX.ReplaceAllString(s, invisible)), " ")
}

func echoesFolded(left, right string) bool {
	isWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
	overlap := func(skip func(rune) bool, accept func([]rune) bool) bool {
		l := []rune(strings.ToLower(strings.TrimRightFunc(left, skip)))
		r := []rune(strings.ToLower(strings.TrimLeftFunc(right, skip)))
		for n := min(len(l), len(r)); n > 0; n-- {
			shared := r[:n]
			if !slices.Equal(l[len(l)-n:], shared) || !accept(shared) {
				continue
			}
			// Scripts written with spaces repeat words, not letters: "for" next
			// to "order" shares no word.
			if (n == len(l) || !sameSpacedWord(l[len(l)-n-1], shared[0])) && (n == len(r) || !sameSpacedWord(shared[n-1], r[n])) {
				return true
			}
		}
		return false
	}
	negated := func(s []rune) bool { return strings.ContainsAny(string(s), negationRunes) }
	return overlap(unicode.IsSpace, func(s []rune) bool { return negated(s) || (len(s) >= 2 && slices.ContainsFunc(s, isWord)) }) ||
		overlap(func(r rune) bool { return !isWord(r) }, func(s []rune) bool { return len(s) >= 2 && negated(s) })
}

// sameSpacedWord reports whether a and b continue one word or number of a
// script that separates words with spaces.
func sameSpacedWord(a, b rune) bool {
	spaced := func(r rune) bool {
		return (unicode.IsLetter(r) || unicode.IsNumber(r)) && !unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana)
	}
	return spaced(a) && spaced(b)
}

// uniqueJSONKeys reports whether content holds exactly one JSON object and no
// object in it repeats a key; the standard decoder would silently keep the
// last value.
func uniqueJSONKeys(content string) bool {
	start := strings.IndexByte(content, '{')
	if start < 0 {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(content[start:]))
	var walk func() bool
	walk = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		delim, nested := tok.(json.Delim)
		if !nested {
			return true
		}
		seen := map[string]bool{}
		for dec.More() {
			if delim == '{' {
				key, err := dec.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !walk() {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	return walk() && !strings.Contains(content[start+int(dec.InputOffset()):], "{")
}
