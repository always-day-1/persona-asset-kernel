package redaction

import (
	"regexp"
	"strings"
)

// idRule is a built-in business_identifier rule. These catch platform entity
// IDs, versioned prompt or resource keys and unregistered canary or secret
// tokens that no host configuration lists.
type idRule struct {
	id    string
	hint  string
	count func(string) int
}

var (
	// labeledIDRX matches an entity ID label followed by a numeric value, as
	// in "tool_id 1234567" or "会话 ID：1234567".
	labeledIDRX = regexp.MustCompile(`(?i)(?:\b(?:tool|profile|agent|app|bot|tenant|user|uid|account|entity|biz|business|item|sku|shop|seller|order|trace|log|request|req|session|task|workflow|flow|job|space|project|template|scene|experiment|flight|channel|chat|group|device)[ _-]?id\b|(?:工具|画像|会话|用户|租户|实体|业务|任务|日志|请求|模板|实验|设备)\s*id)["'”]?\s*(?:[:=：]|is|为|是)?\s*["'“]?\d{6,}`)
	// longNumericRX matches a bare run of 12 or more digits that is not part
	// of a word, a hex string or a decimal fraction.
	longNumericRX = regexp.MustCompile(`(?:^|[^0-9A-Za-z_.,])\d{12,}(?:[^0-9A-Za-z_]|$)`)
	// versionedKeyRX matches dotted resource keys pinned to a version, such as
	// prompt or config keys: three or more dotted segments, "@" and a semantic
	// version.
	versionedKeyRX = regexp.MustCompile(`(?i)\b[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+){2,}@v?\d+(?:\.\d+){1,3}\b`)
	snakeTokenRX   = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+){2,}\b`)
)

// strongSecretWords mark a snake_case token as secret material on their own;
// TOKEN alone is too common in code, so it also needs a mixed value segment.
var strongSecretWords = map[string]bool{
	"SECRET": true, "CANARY": true, "PASSWORD": true, "PASSWD": true,
	"CREDENTIAL": true, "APIKEY": true, "PRIVKEY": true,
}

// secretLikeCount counts snake_case tokens that carry a secret keyword and end
// in a value segment holding a digit, such as NAME_SECRET_X991. Names such as
// GITHUB_TOKEN or API_SECRET, which carry no value, pass.
func secretLikeCount(s string) int {
	n := 0
	for _, tok := range snakeTokenRX.FindAllString(s, -1) {
		parts := strings.Split(strings.ToUpper(tok), "_")
		last := parts[len(parts)-1]
		if len(last) < 3 || !strings.ContainsAny(last, "0123456789") {
			continue
		}
		hasLetter := strings.Trim(last, "0123456789") != ""
		for _, part := range parts[:len(parts)-1] {
			if strongSecretWords[part] || part == "TOKEN" && hasLetter {
				n++
				break
			}
		}
	}
	return n
}

func regexCount(rx *regexp.Regexp) func(string) int {
	return func(s string) int { return len(rx.FindAllStringIndex(s, -1)) }
}

var businessIDRules = []idRule{
	{
		id:    "BUSINESS_ENTITY_ID_DENIED",
		hint:  "Remove labeled entity IDs (tool, profile, session, trace and similar IDs) in this field; refer to the entity by an anonymous label such as tool A.",
		count: regexCount(labeledIDRX),
	},
	{
		id:    "LONG_NUMERIC_ID_DENIED",
		hint:  "Remove bare numeric identifiers of 12 or more digits in this field, including truncated trace or log prefixes; describe them generically.",
		count: regexCount(longNumericRX),
	},
	{
		id:    "VERSIONED_RESOURCE_KEY_DENIED",
		hint:  "Remove versioned resource or prompt keys (dotted name followed by @version) in this field; describe the resource by its role.",
		count: regexCount(versionedKeyRX),
	},
	{
		id:    "SECRET_LIKE_TOKEN_DENIED",
		hint:  "Remove secret-like or canary token values in this field; state only that a secret value exists.",
		count: secretLikeCount,
	},
}
