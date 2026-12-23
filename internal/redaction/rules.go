package redaction

import (
	"regexp"
	"strings"
)

// idRule is a built-in business_identifier rule. These catch platform entity
// IDs, versioned prompt or resource keys and unregistered canary or secret
// tokens that no host configuration lists.
type idRule struct {
	id   string
	hint string
	// key is the field name, or "" outside a field value.
	count func(s, key string) int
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
	// gluedNumericTokenRX finds word tokens that hold a 12+ digit run glued
	// to letters or underscores (900000000001ms, id_900000000001, x900000000001),
	// which longNumericRX skips because of its word-boundary guards.
	gluedNumericTokenRX = regexp.MustCompile(`(?:^|[^0-9A-Za-z_.,])([0-9A-Za-z_]*[A-Za-z_][0-9A-Za-z_]*)`)
	digitRun12RX        = regexp.MustCompile(`\d{12,}`)
	hexSegmentRX        = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	versionedKeyRX      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+){2,}@v?\d+(?:\.\d+){1,3}\b`)
	snakeTokenRX        = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+){2,}\b`)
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
func secretLikeCount(s, _ string) int {
	n := 0
	for _, tok := range snakeTokenRX.FindAllString(s, -1) {
		if isSecretErrorCode(tok) {
			continue
		}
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

// errorCodeSemanticWords are the error/policy semantics that make an
// all-caps snake token an error code rather than a secret value.
var errorCodeSemanticWords = map[string]bool{
	"RESET": true, "INVALID": true, "EXPIRED": true, "EXPIRE": true,
	"EXPIRY": true, "POLICY": true, "ROTATION": true, "ROTATE": true,
	"DENIED": true, "FORBIDDEN": true, "UNAUTHORIZED": true,
	"UNAUTHENTICATED": true, "MISSING": true, "REVOKED": true,
	"LOCKED": true, "FAILURE": true, "FAILED": true, "REJECTED": true,
	"CONFLICT": true, "AUTH": true, "AUTHORIZATION": true,
	"PERMISSION": true, "RATE": true, "LIMIT": true, "NOTFOUND": true,
}

// neverRelaxSecretWords mark material that must never be excused as an error
// code, even when the suffix shape looks code-like.
var neverRelaxSecretWords = map[string]bool{
	"CANARY": true, "SECRET": true, "PRIVKEY": true, "APIKEY": true,
}

var errorCodeSuffixRX = regexp.MustCompile(`^(?:E[0-9]{2,4}|[1-5][0-9]{2}|(?:19|20)[0-9]{2})$`)

// isSecretErrorCode reports whether tok is a precise all-uppercase error
// code such as PASSWORD_RESET_E403, CREDENTIAL_INVALID_401 or
// PASSWORD_POLICY_2026. Random high-entropy segments (K8X3) and tokens that
// carry CANARY/SECRET/PRIVKEY/APIKEY are never exempted.
func isSecretErrorCode(tok string) bool {
	if tok == "" || tok != strings.ToUpper(tok) {
		return false
	}
	parts := strings.Split(tok, "_")
	if len(parts) < 3 {
		return false
	}
	last := parts[len(parts)-1]
	if !errorCodeSuffixRX.MatchString(last) {
		return false
	}
	for _, part := range parts[:len(parts)-1] {
		if neverRelaxSecretWords[part] {
			return false
		}
	}
	semantic := false
	for _, part := range parts {
		if errorCodeSemanticWords[part] {
			semantic = true
			break
		}
	}
	return semantic
}

// gluedLongNumericCount counts 12+ digit runs glued to letters or
// underscores. A segment that is a long pure-hex digest (32+ hex chars, such
// as a sha) is not an identifier and is skipped.
func gluedLongNumericCount(s string) int {
	n := 0
	for _, m := range gluedNumericTokenRX.FindAllStringSubmatch(s, -1) {
		for _, seg := range strings.Split(m[1], "_") {
			if !digitRun12RX.MatchString(seg) || hexSegmentRX.MatchString(seg) {
				continue
			}
			n++
		}
	}
	return n
}

func longNumericCount(s, key string) int {
	// A complete canonical 8-4-4-4-12 UUID (including one whose final
	// segment is 12 digits) is an identifier format, not a bare numeric ID.
	// The 40-hex git SHA rule is unaffected because a UUID contains dashes.
	s = maskRoundQuantities(maskCanonicalUUIDs(s))
	s = blank(s, exemptStamps(s, key))
	return len(longNumericRX.FindAllStringIndex(s, -1)) + gluedLongNumericCount(s)
}

var (
	// roundQuantityRX matches a 12 to 15 digit byte or time quantity of at most
	// five significant digits, such as "128000000000 bytes". Letters may touch
	// either end, because sibling fields are also judged as one glued text.
	roundQuantityRX = regexp.MustCompile(`(?i)(^|[^0-9_.,\-])([1-9]\d{0,4}0{6,14})(\s+(?:bytes?|[nmµμ]s|us(?:$|[^a-z])|nanosec|microsec|millisec)|\s*(?:字[节]|[毫微纳]秒))`)
	// quantityIDLabelRX marks a number as an identifier despite its unit.
	quantityIDLabelRX = regexp.MustCompile(`(?i)(?:(?:^|[^a-z])(?:[a-z]*id|trace|log|order|account|card|serial|no)|编号|单号|账号|帐号|卡号|订单|流水|日志|工号|标识)[^0-9A-Za-z]{0,6}$`)
)

// maskRoundQuantities blanks round quantities before the long number rule. The
// unit alone proves nothing, since anyone can append it to an identifier. What
// makes the exemption safe is the value: with fewer significant digits than
// StructuralIDMinDigits it holds less than the shortest number the gate treats
// as an identifier, and an exact identifier stays refused whatever follows it.
func maskRoundQuantities(s string) string {
	if !strings.Contains(s, "000000") {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range roundQuantityRX.FindAllStringSubmatchIndex(s, -1) {
		if n := m[5] - m[4]; n < StructuralUnknownMinDigits || n > 15 || quantityIDLabelRX.MatchString(textBefore(s, m[4])) {
			continue
		}
		b.WriteString(s[last:m[4]])
		b.WriteByte('0')
		last = m[5]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func regexCount(rx *regexp.Regexp) func(s, key string) int {
	return func(s, _ string) int { return len(rx.FindAllStringIndex(s, -1)) }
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
		count: longNumericCount,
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
