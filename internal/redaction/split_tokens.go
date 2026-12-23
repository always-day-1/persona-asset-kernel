package redaction

import (
	"regexp"
	"strings"
)

// split_tokens.go rejoins a prefixed credential whose pieces sit in fields of
// different objects, in any order. The chains of recon_window.go only follow
// one container; joining unrelated fields for every rule would refuse ordinary
// receipts, so this pass starts from the one thing that is rare: a field that
// ends in an incomplete token of a known credential family.

const (
	// splitTokenMaxShards bounds the pieces joined in document order.
	splitTokenMaxShards = 16
	// splitTokenMaxTries bounds the joins of one payload; exceeding it fails
	// closed. Only a payload full of token heads gets anywhere near it.
	splitTokenMaxTries = 1 << 16
)

var (
	// splitTokenHeadRX matches an unfinished token at the end of a field.
	splitTokenHeadRX = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:AKIA|ASIA|gh[pousr]_|github_pat_|xox[abeoprs]-|xapp-\d-|AIza|ya29\.|GOCSPX-|glpat-|[sr]k_(?:live|test)_|npm_|hf_|LTAI|AKLT)[A-Za-z0-9_-]{4,}|sk-(?:proj-)?[A-Za-z_-]*[A-Z0-9][A-Za-z0-9_-]{3,})$`)
	// splitTokenShardRX matches a field that is nothing but token characters.
	splitTokenShardRX = regexp.MustCompile(`^[A-Za-z0-9_-]{2,}$`)

	splitTokenHeads = []string{"AKIA", "ASIA", "gh", "xox", "xapp-", "AIza", "ya29.", "GOCSPX-", "glpat-", "k_live_", "k_test_", "npm_", "hf_", "LTAI", "AKLT", "sk-"}
)

// scanSplitTokens reports each credential completed by joining a token head
// with other fields: with any single one, or with the following or preceding
// ones in turn. The hit is reported at the field holding the head.
func scanSplitTokens(leaves []fieldLeaf, budget *canonBudget, emit func(path string, h chainHit)) {
	texts := make([]string, len(leaves))
	for i, leaf := range leaves {
		texts[i] = normalizedLeaf(leaf.text)
	}
	scanSplitTokenTexts(leaves, texts, budget, emit)
	if skeleton := skeletonParts(texts); skeleton != nil {
		scanSplitTokenTexts(leaves, skeleton, budget, emit)
	}
}

// scanSplitTokenTexts scans one reading of the leaves; texts[i] is the
// normalized text of leaves[i].
func scanSplitTokenTexts(leaves []fieldLeaf, texts []string, budget *canonBudget, emit func(path string, h chainHit)) {
	type head struct {
		at   int
		text string
	}
	var heads []head
	for i, s := range texts {
		if len(s) == 0 || !isTokenByte(s[len(s)-1]) {
			continue
		}
		start := len(s)
		for start > 0 && isTokenByte(s[start-1]) {
			start--
		}
		if s = s[start:]; len(s) < 8 || !containsAnyLiteral(s, splitTokenHeads) {
			continue
		}
		if m := splitTokenHeadRX.FindStringSubmatch(s); m != nil && prefixedCredential(m[1]) == "" {
			heads = append(heads, head{i, m[1]})
		}
	}
	if len(heads) == 0 {
		return
	}
	shards := make([]string, len(leaves))
	for i, s := range texts {
		if splitTokenShardRX.MatchString(s) {
			shards[i] = s
		}
	}
	tries := 0
	for _, h := range heads {
		hit := func(joined, last string) bool {
			if tries++; tries > splitTokenMaxTries {
				budget.exceeded = true
				return true
			}
			// Key material holds digits; a name such as applyCouponStack2 is
			// words with hardly any.
			if !strings.ContainsAny(joined, "0123456789") ||
				len(proseWordRX.FindAllString(last, 2)) == 2 && len(digitsOnly(last)) <= 2 {
				return false
			}
			id := prefixedCredential(joined)
			if id != "" {
				emit(leaves[h.at].path, chainHit{id, "credential", chainHint})
			}
			return id != ""
		}
		found := false
		for i := 0; i < len(shards) && !found; i++ {
			found = i != h.at && shards[i] != "" && hit(h.text+shards[i], shards[i])
		}
		for _, step := range []int{1, -1} {
			joined, n := h.text, 0
			for i := h.at + step; i >= 0 && i < len(shards) && n < splitTokenMaxShards && !found; i += step {
				if shards[i] != "" {
					joined += shards[i]
					n++
					found = hit(joined, shards[i])
				}
			}
		}
		if budget.exceeded {
			return
		}
	}
}

func normalizedLeaf(s string) string {
	return strings.TrimSpace(foldCompatWidth(canonicalLexical(s)))
}

// isTokenByte reports whether b can be part of a prefixed token.
func isTokenByte(b byte) bool { return b < 0x80 && asciiWord[b] || b == '-' || b == '.' }

// prefixedCredential returns the rule of the credential s starts with.
func prefixedCredential(s string) string {
	for _, cp := range credentialPatterns {
		switch cp.id {
		case "CRED_PRIVATE_KEY", "CRED_BEARER", "CRED_TENANT_TOKEN", "CRED_SECRET_ASSIGN", "CRED_JWT":
			continue
		}
		if loc := cp.rx.FindStringIndex(s); loc != nil && loc[0] == 0 {
			return cp.id
		}
	}
	return ""
}
