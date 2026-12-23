package sidecar

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

const credentialKeyRule = "CREDENTIAL_KEY_CONTEXT_DENIED"

// applyCredentialPlaceholders replaces statements refused because of their
// credential field name ("authorization": "导出只需要读权限") with the placeholder
// the gate accepts. No rewrite can do better: the rule reads the field name,
// which a patch may not change. It returns the masked draft and the feedback
// on other fields.
//
// A value that could be the credential itself is not touched, and neither is
// one that also stands elsewhere: such a draft is refused as before unless the
// model repairs it. The caller re-inspects the whole candidate.
func applyCredentialPlaceholders(draft map[string]any, feedback []redaction.RewriteFeedbackItem) (map[string]any, []redaction.RewriteFeedbackItem, bool) {
	masked := map[string]bool{}
	for _, item := range feedback {
		if path := normalizePatchPath(item.FieldPath); item.RuleID == credentialKeyRule && path != "" && path != "$" && path != patchStatusPath {
			masked[path] = true
		}
	}
	if draft == nil || len(masked) == 0 {
		return nil, nil, false
	}
	cloned, err := cloneJSONMap(draft)
	if err != nil {
		return nil, nil, false
	}
	var removed []string
	for path := range masked {
		ref, ok := resolveJSONFieldRef(cloned, path)
		if !ok {
			return nil, nil, false
		}
		ref.set(maskScalars(ref.value(), &removed))
	}
	if len(removed) == 0 || slices.ContainsFunc(removed, func(v string) bool { return !isStatement(v) }) || repeatsValue(cloned, removed) {
		return nil, nil, false
	}
	rest := make([]redaction.RewriteFeedbackItem, 0, len(feedback))
	for _, item := range feedback {
		path := normalizePatchPath(item.FieldPath)
		covered := masked[path]
		for m := range masked {
			covered = covered || jsonPathWithin(m, path)
		}
		if !covered {
			rest = append(rest, item)
		}
	}
	return cloned, rest, true
}

// maskScalars returns v with every string and number replaced, and collects
// what it replaced.
func maskScalars(v any, removed *[]string) any {
	switch t := v.(type) {
	case string:
		if t == redaction.CredentialPlaceholder {
			return t
		}
		*removed = append(*removed, t)
	case json.Number:
		*removed = append(*removed, t.String())
	case float64:
		*removed = append(*removed, strconv.FormatFloat(t, 'f', -1, 64))
	case map[string]any:
		for k, child := range t {
			t[k] = maskScalars(child, removed)
		}
		return t
	case []any:
		for i, child := range t {
			t[i] = maskScalars(child, removed)
		}
		return t
	default:
		return v
	}
	return redaction.CredentialPlaceholder
}

const (
	statementMinHan   = 6
	statementMinWords = 4
	opaqueMinLen      = 8
)

// isStatement reports whether s is running text without an opaque token.
func isStatement(s string) bool {
	han := 0
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			han++
		}
	}
	words := valueTokens(s)
	for _, w := range words {
		if len(w) >= opaqueMinLen && !plainWordRX.MatchString(w) {
			return false
		}
	}
	return han >= statementMinHan || len(words) >= statementMinWords
}

// valueTokens splits s at spaces, Han characters and punctuation.
func valueTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.Is(unicode.Han, r) || strings.ContainsRune(",;:，。；：、（）()\"'`", r)
	})
}

// credentialEchoMin is the shortest value whose repetition is meaningful.
const credentialEchoMin = 4

// plainWordRX matches the ordinary words of a sentence, which may recur.
var plainWordRX = regexp.MustCompile(`^(?:[A-Z]?[a-z]{1,15}(?:-[a-z]{1,15})*|[A-Z]{1,6})\.?$`)

// repeatsValue reports whether a removed value, or a token of it that is not
// an ordinary word, still occurs in a key or value of draft.
func repeatsValue(draft map[string]any, removed []string) bool {
	raw, err := json.Marshal(collectText(draft, nil))
	if err != nil {
		return true
	}
	text := strings.ToLower(string(raw))
	occurs := func(s string) bool {
		quoted, err := json.Marshal(strings.ToLower(s))
		return err != nil || strings.Contains(text, string(quoted[1:len(quoted)-1]))
	}
	for _, value := range removed {
		value = strings.TrimSpace(value)
		if len(value) >= credentialEchoMin && occurs(value) {
			return true
		}
		for _, token := range valueTokens(value) {
			if len(token) >= credentialEchoMin && !plainWordRX.MatchString(token) && occurs(token) {
				return true
			}
		}
	}
	return false
}

// collectText lists the keys and scalar values below v.
func collectText(v any, out []string) []string {
	switch t := v.(type) {
	case string:
		return append(out, t)
	case json.Number:
		return append(out, t.String())
	case float64:
		return append(out, strconv.FormatFloat(t, 'f', -1, 64))
	case map[string]any:
		for k, child := range t {
			out = collectText(child, append(out, k))
		}
	case []any:
		for _, child := range t {
			out = collectText(child, out)
		}
	}
	return out
}
