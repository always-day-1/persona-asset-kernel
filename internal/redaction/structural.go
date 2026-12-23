package redaction

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Structural thresholds for structured numeric leaves and map keys.
const (
	// StructuralIDMinDigits is the digit-run length at which an ID-semantic
	// key (order_id, session_id, traceId, ...) is refused.
	StructuralIDMinDigits = 6
	// StructuralUnknownMinDigits is the digit-run length at which an unknown
	// key or numeric leaf is refused by default.
	StructuralUnknownMinDigits = 12
	// SourceProseTokenWindow is the independent prose fingerprint window used
	// for long comments and import/package lines (18 tokens).
	SourceProseTokenWindow = 18

	maxCodepointArrayElements = 65536
	maxEncodedBlobChars       = 256 * 1024
	maxDecodedBlobBytes       = 64 * 1024
	// maxStructuralBlobs is the number of leading decoded blobs always
	// inspected per string leaf; see canonLeadingBlobsPerText.
	maxStructuralBlobs = 8
)

// isInvisibleRune reports whether r renders as nothing: every Unicode format
// character (zero-width spaces and joiners, soft hyphen, bidi controls, BOM,
// tags), variation selectors and the blank fillers. An attacker inserts them
// inside tokens to break regexes and n-gram windows.
func isInvisibleRune(r rune) bool {
	if r < 0xAD {
		return false
	}
	switch {
	case r == 0x034F, r == 0x115F, r == 0x1160, r == 0x3164, r == 0xFFA0,
		r >= 0x180B && r <= 0x180F, r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	case r >= 0x3400 && r <= 0x9FFF: // CJK fast path
		return false
	}
	return unicode.Is(unicode.Cf, r)
}

// normalizeKeyName lowercases a JSON/map key and removes separators so
// refresh_token, refreshToken and Refresh-Token compare equal.
func normalizeKeyName(k string) string {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range k {
		switch r {
		case '_', '-', ' ', '.', '/':
			continue
		}
		if isInvisibleRune(r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

var trailingVersionRX = regexp.MustCompile(`(?:v)?[0-9]+$`)

// sensitiveKeyExact lists credential-bearing key names in normalized form.
var sensitiveKeyExact = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"refreshtoken": true, "sessiontoken": true,
	"awssecretaccesskey": true, "awssecretkey": true, "secretaccesskey": true,
	"awsaccesskeyid": true,
	"apikey":         true, "clientsecret": true, "secret": true, "secrets": true,
	"token": true, "tokens": true, "authorization": true,
	"accesstoken": true, "authtoken": true, "authtokenvalue": true,
	"privatekey": true, "secretkey": true, "credential": true, "credentials": true,
	"authcode": true, "jwt": true,
	// <stem>_value / <stem>_material compounds still carry the secret itself.
	"secretvalue": true, "secretval": true, "secretmaterial": true,
	"secretblob": true, "secretdata": true,
	"passwordvalue": true, "passwordval": true,
	"tokenvalue": true, "tokenval": true,
}

// sensitiveKeySuffixes are normalized stems that mark a key as credential
// context when the key ends with them (after stripping a trailing version).
var sensitiveKeySuffixes = []string{
	"password", "passwd", "pwd", "token", "secret", "apikey",
	"privatekey", "accesskey", "authorization",
}

// sensitiveCredentialKey reports whether a map key names credential material.
func sensitiveCredentialKey(k string) bool {
	n := normalizeKeyName(skeletonKey(k))
	if n == "" {
		return false
	}
	if sensitiveKeyExact[n] {
		return true
	}
	// Strip a trailing numeric/version segment (password2, token_v2 -> token).
	if loc := trailingVersionRX.FindStringIndex(n); loc != nil {
		n = n[:loc[0]]
	}
	if sensitiveKeyExact[n] {
		return true
	}
	for _, suf := range sensitiveKeySuffixes {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	if strings.Contains(n, "secretaccesskey") {
		return true
	}
	return false
}

// nonIDKeyWords guards the suffix-based ID classification against ordinary
// English words that happen to end in "id" (valid, grid, rapid, ...).
var nonIDKeyWords = map[string]bool{
	"valid": true, "invalid": true, "grid": true, "fluid": true, "acid": true,
	"raid": true, "paid": true, "maid": true, "aid": true, "lid": true,
	"kid": true, "bid": true, "did": true, "rid": true, "solid": true,
	"rapid": true, "lucid": true, "vivid": true, "candid": true, "timid": true,
	"tepid": true, "stupid": true, "placid": true, "torpid": true, "rigid": true,
	"frigid": true, "livid": true, "sordid": true, "arid": true, "florid": true,
	"morbid": true, "intrepid": true, "staid": true, "flaccid": true,
	"insipid": true, "cupid": true, "gravid": true, "splendid": true,
}

var idSegmentSet = map[string]bool{
	"id": true, "ids": true, "uuid": true, "uid": true, "guid": true,
	"identifier": true, "identifiers": true, "idno": true,
}

// splitKeySegments splits a key on separators and camel-case boundaries.
func splitKeySegments(k string) []string {
	runes := []rune(k)
	var segs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.' || r == '/':
			flush()
		case unicode.IsUpper(r):
			if cur.Len() > 0 {
				prev := runes[i-1]
				if unicode.IsLower(prev) || unicode.IsDigit(prev) {
					flush()
				} else if i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
					flush()
				}
			}
			cur.WriteRune(unicode.ToLower(r))
		default:
			cur.WriteRune(unicode.ToLower(r))
		}
	}
	flush()
	return segs
}

// isIDSemanticKey reports whether a key names an entity/identifier field
// (id, ids, uuid, order_id, orderId, traceID, ...).
func isIDSemanticKey(k string) bool {
	k = skeletonKey(k)
	n := normalizeKeyName(k)
	if n == "" {
		return false
	}
	if idSegmentSet[n] {
		return true
	}
	for _, seg := range splitKeySegments(k) {
		if idSegmentSet[seg] {
			return true
		}
	}
	// Concatenated forms such as "orderid": suffix "id" with a real prefix.
	if strings.HasSuffix(n, "id") && len(n) > 2 && !nonIDKeyWords[n] {
		return true
	}
	if strings.HasSuffix(n, "ids") && len(n) > 3 {
		return true
	}
	return false
}

// aggregateMetricKeys names structured numeric fields that carry aggregate
// measurements or counters. Keys are stored in normalized form (separators
// removed by normalizeKeyName). Such values are allowed as numeric leaves
// even when long; the exemption never applies to string/free-text values.
var aggregateMetricKeys = map[string]bool{
	"count": true, "total": true, "totalcount": true, "sum": true,
	"average": true, "avg": true, "mean": true, "median": true,
	"min": true, "max": true, "value": true, "values": true,
	"score": true, "scores": true, "rate": true, "ratio": true,
	"percent": true, "percentage": true, "pct": true,
	"p50": true, "p90": true, "p95": true, "p99": true, "p999": true,
	"qps": true, "rps": true, "throughput": true,
	"latency": true, "latencyms": true, "latencys": true,
	"duration": true, "durationms": true, "durations": true,
	"elapsed": true, "elapsedms": true, "elapseds": true,
	"ms": true, "seconds": true, "timeoutseconds": true,
	"bytes": true, "bytesindexed": true, "size": true, "length": true,
	"tokens": true, "tokencount": true, "maxtokens": true,
	"passed": true, "failed": true, "skipped": true,
	"errors": true, "errorcount": true, "warnings": true,
	"retries": true, "retrycount": true, "attempts": true,
	"turns": true, "requests": true, "calls": true,
	"modelrequests": true, "modelcalls": true,
	"cases": true, "samples": true, "items": true,
	"files": true, "sourcefiles": true, "datafiles": true,
	"truncatedfiles": true, "skippedbinary": true, "readfailures": true,
	"occurrences": true, "remaining": true, "used": true,
	"budget": true, "budgetremaining": true,
	"confidence": true, "probability": true, "weight": true,
	"threshold": true, "window": true, "limit": true, "offset": true,
	"page": true, "pagesize": true, "revisionrefreshes": true,
	"cardcount": true, "changedsections": true, "testrunsobserved": true,
}

func isAggregateMetricKey(k string) bool {
	n := normalizeKeyName(k)
	if aggregateMetricKeys[n] {
		return true
	}
	// Common suffixed counters: event_count, file_count, retry_total, ...
	if strings.HasSuffix(n, "count") || strings.HasSuffix(n, "total") ||
		strings.HasSuffix(n, "rate") || strings.HasSuffix(n, "ms") ||
		strings.HasSuffix(n, "seconds") || strings.HasSuffix(n, "bytes") {
		return true
	}
	return false
}

// placeholderSecretValue reports whether a credential-keyed scalar is an
// explicit empty/masked value or an environment-variable reference rather
// than credential material.
func placeholderSecretValue(v string) bool {
	t := strings.TrimSpace(v)
	if t == "" {
		return true
	}
	lower := strings.ToLower(t)
	switch lower {
	case "redacted", "masked", "<redacted>", "[redacted]", "(redacted)",
		"{redacted}", "***", "****", "*****", "******", "*******", "********",
		"none", "null", "nil", "n/a", "na", "unknown", "placeholder":
		return true
	}
	if strings.Contains(lower, "redact") || strings.Contains(lower, "masked") {
		return true
	}
	if envVarRefRX.MatchString(t) {
		return true
	}
	// Runs made entirely of mask glyphs (**, xxxx, ••••, ████).
	maskGlyphs := 0
	for _, r := range t {
		switch r {
		case '*', 'x', 'X', '•', '●', '█', '■', '-', '_', '.', '=':
			maskGlyphs++
		}
	}
	return maskGlyphs == len([]rune(t))
}

var envVarRefRX = regexp.MustCompile(`^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]{1,64}\}\})$`)

// numberDigits returns the decimal digit run of a JSON number token. json.Number
// preserves the original textual representation, so long IDs are not rounded.
func numberDigits(v any) (string, bool) {
	switch n := v.(type) {
	case json.Number:
		return digitsOnly(n.String()), true
	case int:
		return strconv.Itoa(n), true
	case int64:
		return strconv.FormatInt(n, 10), true
	case float64:
		// Native Go trees outside the UseNumber decoder; integer-valued only.
		if n == float64(int64(n)) && !strings.ContainsAny(strconv.FormatFloat(n, 'f', -1, 64), "eE") {
			return strconv.FormatInt(int64(n), 10), true
		}
		return digitsOnly(strconv.FormatFloat(n, 'f', -1, 64)), true
	case string:
		if d := digitsOnly(n); d != "" {
			return d, true
		}
	}
	return "", false
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// codepointArrayText decodes a homogeneous array of integer code points, such
// as [104,116,116,112,...], into its text. It returns false for arrays that
// are not plausible encoded text (non-integers, control runes, too long).
func codepointArrayText(arr []any) (string, bool) {
	if len(arr) < 6 || len(arr) > maxCodepointArrayElements {
		return "", false
	}
	var b strings.Builder
	for _, item := range arr {
		raw, ok := numberDigits(item)
		if !ok || raw == "" {
			return "", false
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 0x10FFFF {
			return "", false
		}
		r := rune(n)
		if r != '\t' && r != '\n' && r != '\r' && unicode.IsControl(r) {
			return "", false
		}
		b.WriteRune(r)
	}
	text := b.String()
	if !textLooksTextual(text) {
		return "", false
	}
	return text, true
}

// textLooksTextual reports whether decoded bytes are overwhelmingly printable
// text (ASCII or valid UTF-8 with CJK and common punctuation).
func textLooksTextual(s string) bool {
	if s == "" {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		total++
		if r == '\t' || r == '\n' || r == '\r' {
			printable++
			continue
		}
		if unicode.IsPrint(r) || unicode.Is(unicode.Han, r) {
			printable++
		}
	}
	return total > 0 && printable*100 >= 85*total
}

var base64Decoders = []*base64.Encoding{
	base64.StdEncoding,
	base64.RawStdEncoding,
	base64.URLEncoding,
	base64.RawURLEncoding,
}

// internalHostCoreRX matches an internal-TLD hostname without consuming the
// trailing character so the caller can inspect a filename extension.
var internalHostCoreRX = regexp.MustCompile(`(?i)(?:[a-z0-9-]+\.)+(?:corp|internal|local|lan)\b`)

// knownFileExtensions lists config/data/source extensions whose presence after
// an internal TLD identifies a file name (config.local.yaml, foo.local.json).
var knownFileExtensions = map[string]bool{
	"yaml": true, "yml": true, "json": true, "jsonl": true, "toml": true,
	"ini": true, "conf": true, "cfg": true, "config": true, "env": true,
	"properties": true, "xml": true, "sql": true, "csv": true, "tsv": true,
	"md": true, "txt": true, "log": true, "lock": true, "sum": true,
	"go": true, "py": true, "js": true, "ts": true, "mjs": true, "cjs": true,
	"jsx": true, "tsx": true, "rs": true, "java": true, "kt": true, "kts": true,
	"rb": true, "php": true, "c": true, "h": true, "cpp": true, "cc": true,
	"cxx": true, "hpp": true, "hh": true, "cs": true, "swift": true,
	"scala": true, "sh": true, "bash": true, "zsh": true, "ps1": true,
	"dart": true, "lua": true, "pl": true, "pm": true, "r": true, "vue": true,
	"svelte": true, "css": true, "scss": true, "less": true, "html": true,
	"htm": true, "tf": true, "hcl": true, "proto": true, "gradle": true,
	"mod": true, "dockerfile": true, "makefile": true, "gitignore": true,
	"editorconfig": true, "webp": true, "png": true, "jpg": true, "jpeg": true,
	"gif": true, "svg": true, "avif": true, "ico": true,
}

// internalHostMatchCount counts internal-TLD hostnames, exempting known
// config/data/source file names such as config.local.yaml. Bare hosts
// (printer.local), hosts followed by ports/paths and controlled domains are
// still counted.
func internalHostMatchCount(s string) int {
	count := 0
	for _, loc := range internalHostCoreRX.FindAllStringIndex(s, -1) {
		start, end := loc[0], loc[1]
		if start > 0 {
			prev := s[start-1]
			if isRelPathWordByte(prev) || prev == '.' {
				// Part of a longer label or a preceding dot segment.
				if prev != '.' || start-1 == 0 {
					continue
				}
			}
		}
		if isKnownInternalFilenameSuffix(s, end) {
			continue
		}
		count++
	}
	return count
}

// isKnownInternalFilenameSuffix reports whether s[end:] starts with
// ".<known-extension>" (e.g. ".yaml" after "config.local").
func isKnownInternalFilenameSuffix(s string, end int) bool {
	if end >= len(s) || s[end] != '.' {
		return false
	}
	i := end + 1
	start := i
	for i < len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			i++
			continue
		}
		break
	}
	if i == start || i-start > 12 {
		return false
	}
	return knownFileExtensions[strings.ToLower(s[start:i])]
}

// retinaAssetEmailRX matches front-end asset references such as an icon at
// 2x resolution with an image extension, which are not email addresses.
var retinaAssetEmailRX = regexp.MustCompile(`(?i)^[A-Za-z0-9._%+-]+@[0-9]+x\.(?:png|jpe?g|gif|webp|svg|avif|ico|bmp|tiff?|jfif)$`)

// emailMatchCount counts email-like matches, those written in words included,
// excluding retina asset names.
func emailMatchCount(s string) int {
	n := spokenEmailCount(s)
	if !strings.Contains(s, "@") {
		return n
	}
	for _, loc := range emailRX.FindAllStringIndex(s, -1) {
		match := s[loc[0]:loc[1]]
		if retinaAssetEmailRX.MatchString(match) {
			continue
		}
		n++
	}
	return n
}

// credentialAssignRX covers散文 key=value/token: value forms for the full
// credential key family, including the previously missing refresh_token /
// session_token / aws_secret_access_key.
var credentialAssignRX = regexp.MustCompile(
	`(?i)\b(?:aws_secret_access_key|aws_secret_key|secret_access_key|refresh_token|session_token|access_token|auth_token|client_secret|api_key|apikey|private_key|secret_key|password|passwd|pwd|secret|token|authorization)\s*[:=]\s*['"]?([A-Za-z0-9._+/=@-]{12,})['"]?`)

// credentialAssignCount counts assignment-style credential matches while
// skipping explicit mask and environment-variable values.
func credentialAssignCount(s string) int {
	if !strings.ContainsAny(s, ":=") {
		return 0
	}
	n := 0
	for _, m := range credentialAssignRX.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 && placeholderSecretValue(m[1]) {
			continue
		}
		n++
	}
	return n
}

func payloadDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// InspectStructuralJSON runs the index-free structural and encoding checks
// shared by the OutboundRedactionGate and the MCP leaksToL1 backstop. It
// covers sensitive-key context, structured numeric IDs, map-key digits,
// ASCII codepoint arrays, bounded base64/blob decoding and zero-width
// normalization, plus the core credential/identifier pattern families.
func InspectStructuralJSON(raw []byte) Verdict {
	return InspectStructuralJSONWithRelPaths(raw, nil)
}

// InspectStructuralJSONWithRelPaths runs the same structural boundary and
// masks genuine repository-relative paths before the host-path classifier.
// All other rule families still inspect the original text.
func InspectStructuralJSONWithRelPaths(raw []byte, set *RelPathSet) Verdict {
	var rel *relPathIndex
	if set != nil {
		rel = &set.idx
	}
	sum := payloadDigest(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return Verdict{
			Passed:        false,
			PayloadSHA256: sum,
			Violations: []Violation{{
				RuleID:    "INVALID_PAYLOAD_JSON",
				Category:  "format",
				FieldPath: "$",
				Hint:      "Return exactly one valid JSON object.",
			}},
		}
	}

	var violations []Violation
	seen := map[string]bool{}
	add := func(fp, ruleID, category, hint string, occurrences ...int) {
		key := fp + "\x00" + ruleID
		if seen[key] {
			return
		}
		seen[key] = true
		item := Violation{RuleID: ruleID, Category: category, FieldPath: fp, Hint: hint}
		if len(occurrences) > 0 {
			item.Occurrences = occurrences[0]
		}
		violations = append(violations, item)
	}

	cb := &canonBudget{}
	walkStructural(decoded, "", "", cb, false, rel, add)
	for _, path := range nestedCredentialPaths(decoded) {
		add(path, "CREDENTIAL_KEY_CONTEXT_DENIED", "credential", nestedCredentialHint)
	}

	// Cross-field reconstruction parity with the Gate: same-parent sibling
	// compact/spaced joins, string arrays and object-array claims.
	var coll fieldCollector
	collectFields(decoded, "", &coll)
	ex := collectExemptValues(coll.leaves)
	for _, grp := range coll.siblingRecons {
		scanStructuralJoined(grp, rel, ex, add)
		for _, dec := range decodeReadings(grp.compact, cb, canonicalRedecodeBlobs) {
			scanStructuralText(grp.path, dec, "", false, rel, nil, add)
		}
	}
	for _, arr := range coll.arrays {
		scanStructuralJoined(arr, rel, ex, add)
		for _, dec := range decodeReadings(arr.compact, cb, canonicalRedecodeBlobs) {
			scanStructuralText(arr.path, dec, "", false, rel, nil, add)
		}
	}
	for _, rec := range coll.recons {
		scanStructuralJoined(rec, rel, ex, add)
		for _, dec := range decodeReadings(rec.compact, cb, canonicalRedecodeBlobs) {
			scanStructuralText(rec.path, dec, "", false, rel, nil, add)
		}
	}
	// Sliding windows over every fragment boundary, as in the Gate.
	for _, chain := range coll.chains {
		scanChain(chain, chainRules{}, cb,
			func(h chainHit) { add(chain.path, h.id, h.category, h.hint) },
			func(decoded string) { scanStructuralValue(chain.path, decoded, "", false, rel, nil, add) })
	}
	scanSplitTokens(coll.leaves, cb, func(path string, h chainHit) {
		if !slices.ContainsFunc(violations, func(v Violation) bool { return v.RuleID == h.id }) {
			add(path, h.id, h.category, h.hint)
		}
	})
	if cb.exceeded || coll.exceeded {
		add("$", "CANONICALIZATION_BUDGET_EXCEEDED", "format",
			"An encoded candidate exceeded the bounded canonicalization budget; remove the oversized or highly fragmented blob.")
	}

	return Verdict{
		Passed:        len(violations) == 0,
		PayloadSHA256: sum,
		Violations:    violations,
	}
}

// walkStructural is the shared-tree walker for InspectStructuralJSON. key is
// the direct map key of node (empty for roots and array elements). netCtx
// reports network-address context inherited from the parent map.
func walkStructural(node any, path, key string, cb *canonBudget, netCtx bool, rel *relPathIndex, add func(string, string, string, string, ...int)) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		mapHasNetworkKey := false
		for _, k := range keys {
			if isNetworkContextKey(k) {
				mapHasNetworkKey = true
				break
			}
		}
		for _, k := range keys {
			childPath := joinStructuralPath(path, k)
			checkStructuralKeyDigits(k, childPath, add)
			scanStructuralValue(childPath, canonicalLexical(k), k, false, rel, nil, add)
			for _, decoded := range decodeReadings(k, cb, canonicalDecodeBlobs) {
				scanStructuralValue(childPath, decoded, k, false, rel, nil, add)
			}
			childNet := isNetworkContextKey(k) || (mapHasNetworkKey && !isAggregateMetricKey(k))
			walkStructural(v[k], childPath, k, cb, childNet, rel, add)
		}
	case []any:
		if text, ok := codepointArrayText(v); ok {
			p := path
			if p == "" {
				p = "$"
			}
			scanStructuralValue(p, text, key, netCtx, rel, nil, add)
		}
		for i, item := range v {
			childPath := path + "[" + strconv.Itoa(i) + "]"
			if path == "" {
				childPath = "$[" + strconv.Itoa(i) + "]"
			}
			walkStructural(item, childPath, "", cb, netCtx, rel, add)
		}
	case string:
		clean := canonicalLexical(v)
		if sensitiveCredentialKey(key) && !placeholderSecretValue(clean) {
			add(pathOrDollar(path), "CREDENTIAL_KEY_CONTEXT_DENIED", "credential", credentialKeyHint)
		}
		if netCtx {
			if ip, ok := packedIPv4(clean); ok && ipv4RX.MatchString(ip) {
				add(pathOrDollar(path), "IPV4_ADDRESS_DENIED", "network_identifier",
					"Remove the packed IPv4 address in this network field; refer to the service by logical role only.")
			}
		}
		if n := len(mixedScriptWords(clean)); n > 0 {
			add(pathOrDollar(path), mixedScriptRule, "raw_source", mixedScriptHint, n)
		}
		// An array element has no name of its own; only the exemption for times
		// reads the name of the array ("timestamps").
		var ex *exemptValues
		if key == "" && hasDigitRun(clean, len(calendarStampLayout)) {
			ex = collectExemptValues([]fieldLeaf{{path: path, text: v, netCtx: netCtx}})
		}
		scanStructuralValue(pathOrDollar(path), clean, key, netCtx, rel, ex, add)
		if hyphenated := hyphenateInvisible(v); hyphenated != v {
			scanStructuralValue(pathOrDollar(path), canonicalLexical(hyphenated), key, netCtx, rel, nil, add)
		}
		for _, decoded := range decodeReadings(v, cb, canonicalDecodeBlobs) {
			scanStructuralValue(pathOrDollar(path), decoded, "", false, rel, nil, add)
		}
	case json.Number:
		if sensitiveCredentialKey(key) {
			add(pathOrDollar(path), "CREDENTIAL_KEY_CONTEXT_DENIED", "credential",
				"Remove the numeric credential value bound to this sensitive field name.")
		}
		checkStructuralNumber(key, v.String(), pathOrDollar(path), netCtx, add)
	}
}

func pathOrDollar(p string) string {
	if p == "" {
		return "$"
	}
	return p
}

func joinStructuralPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func checkStructuralKeyDigits(key, fp string, add func(string, string, string, string, ...int)) {
	longest := 0
	for _, run := range digitRuns(key) {
		if len(run) > longest {
			longest = len(run)
		}
	}
	if longest == 0 {
		return
	}
	switch {
	case isIDSemanticKey(key) && longest >= StructuralIDMinDigits:
		add(fp, "STRUCTURED_IDENTIFIER_DENIED", "business_identifier",
			"Remove the numeric identifier embedded in this object key; refer to the entity by an anonymous label.")
	case !isAggregateMetricKey(key) && longest >= StructuralUnknownMinDigits:
		add(fp, "LONG_NUMERIC_STRUCTURE_DENIED", "business_identifier",
			"Remove the long numeric value embedded in this object key; describe it generically.")
	}
}

func checkStructuralNumber(key, raw, fp string, netCtx bool, add func(string, string, string, string, ...int)) {
	// Network context: an exact uint32 packed address such as the WP10 peer
	// sample is refused as IPv4. Only network-semantic keys or maps that
	// already carry a network field reach this branch; aggregate counters are
	// excluded by the caller.
	if netCtx {
		if _, ok := packedIPv4(raw); ok {
			add(fp, "IPV4_ADDRESS_DENIED", "network_identifier",
				"Remove the packed IPv4 address in this network field; refer to the service by logical role only.")
		}
	}
	digits := digitsOnly(raw)
	n := len(digits)
	if n == 0 {
		return
	}
	if isPhoneKey(key) && phoneCount(raw, key) > 0 {
		add(fp, "PHONE_NUMBER_DENIED", "pii_or_identity",
			"Remove the personal phone number in this structured field; refer to the contact by role only.")
	}
	switch {
	case isIDSemanticKey(key) && n >= StructuralIDMinDigits:
		add(fp, "STRUCTURED_IDENTIFIER_DENIED", "business_identifier",
			"Remove the numeric entity identifier in this structured field; replace it with an anonymous slot.")
	case !isAggregateMetricKey(key) && n >= StructuralUnknownMinDigits:
		add(fp, "LONG_NUMERIC_STRUCTURE_DENIED", "business_identifier",
			"Remove the bare long numeric identifier in this structured field; aggregate metrics may stay only under metric keys.")
	}
}

func digitRuns(s string) []string {
	var runs []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			runs = append(runs, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if r >= '0' && r <= '9' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return runs
}

// scanStructuralValue scans one complete value: the pattern families plus the
// label-based credential and PII rules, on the text and on its folded readings.
// ex lists exempt numbers the caller knows from the surrounding field.
func scanStructuralValue(fp, s, key string, netCtx bool, rel *relPathIndex, ex *exemptValues, add func(string, string, string, string, ...int)) {
	for _, s := range append([]string{s}, foldedReadings(s)...) {
		scanStructuralText(fp, s, key, netCtx, rel, ex, add)
		if n := credentialProseCount(s); n > 0 {
			add(fp, "CREDENTIAL_PROSE_DENIED", "credential", credentialProseHint, n)
		}
		if hasDigitRun(s, piiMinDigitRun) {
			for _, rule := range piiRules {
				if n := rule.count(s, key); n > 0 {
					add(fp, rule.id, "pii_or_identity", rule.hint, n)
				}
			}
		}
	}
}

// scanStructuralJoined scans fragments joined without a separator, in the same
// readings the Gate takes of them: normalized, folded, and with a hyphen in
// place of an invisible character.
// Path matches that only exist because complete fields touch are dropped.
func scanStructuralJoined(arr arrayContainer, rel *relPathIndex, ex *exemptValues, report func(string, string, string, string, ...int)) {
	fp, key := arr.path, directMapKey(arr.path)
	add := func(path, ruleID, category, hint string, occurrences ...int) {
		if ruleID == "HOST_ABS_PATH_DENIED" {
			if seams, ok := openSeams(arr.lead, arr.compact, rel); ok {
				if host, _ := seamPathHit(seams.path, key, rel); !host {
					return
				}
			}
		}
		report(path, ruleID, category, hint, occurrences...)
	}
	scan := func(raw string) {
		s := canonicalLexical(raw)
		for _, reading := range append([]string{s}, foldedReadings(s)...) {
			scanStructuralText(fp, reading, key, false, rel, ex, add)
		}
	}
	scan(arr.compact)
	if hyphenated := hyphenateInvisible(arr.compact); hyphenated != arr.compact {
		scan(hyphenated)
	}
}

// scanStructuralText runs the index-free pattern families on one text value.
// Rule IDs mirror the Gate's per-field rules so the two boundaries share the
// same decision vocabulary. key carries the direct field name for the
// context-aware path/network classifiers. ex lists the numbers exempt at their
// own field when s joins several fields.
func scanStructuralText(fp, s, key string, netCtx bool, rel *relPathIndex, ex *exemptValues, add func(string, string, string, string, ...int)) {
	if s == "" {
		return
	}
	// URL/path classification shares the exact static W3C namespace exemption
	// with the main gate; every other pattern still sees the original text.
	boundaryText := maskStrictW3CNamespaceLiterals(s)
	if urlSchemeRX.MatchString(boundaryText) {
		add(fp, "URL_SCHEME_DENIED", "plan_a_boundary", "Remove all URLs in this field.")
	}
	if scpGitRX.MatchString(s) {
		add(fp, "SCP_GIT_REMOTE_DENIED", "plan_a_boundary", "Remove SCP-style Git remotes in this field.")
	}
	pathCtx := pathContext{key: key}
	pathText := boundaryText
	if rel != nil {
		// Only the path classifier sees masked known relative paths; URL,
		// credential, identifier and encoding rules still inspect the original.
		pathText = rel.maskText(pathText)
	}
	if starts := pathViolationStarts(pathText, pathCtx); len(starts) > 0 {
		add(fp, "HOST_ABS_PATH_DENIED", "plan_a_boundary", "Remove host or sandbox absolute paths in this field.", len(starts))
	}
	if ipv4Count(ex.maskQuads(s), key, netCtx) > 0 {
		add(fp, "IPV4_ADDRESS_DENIED", "network_identifier", "Remove all IPv4 addresses in this field.")
	}
	if netCtx {
		if ip, ok := packedIPv4(s); ok && ipv4RX.MatchString(ip) {
			add(fp, "IPV4_ADDRESS_DENIED", "network_identifier", "Remove the packed IPv4 address in this network field.")
		}
	}
	if n := networkPackedAssignCount(s); n > 0 {
		add(fp, "IPV4_ADDRESS_DENIED", "network_identifier", "Remove the packed IPv4 address in this network assignment.", n)
	}
	if n := emailMatchCount(s); n > 0 {
		add(fp, "EMAIL_ADDRESS_DENIED", "pii_or_identity", "Remove all email addresses in this field.", n)
	}
	if n := internalHostMatchCount(s); n > 0 {
		add(fp, "INTERNAL_DOMAIN_DENIED", "network_identifier", "Remove internal, controlled or document hostnames in this field.", n)
	}
	folded := foldForLiterals(s)
	for _, cp := range credentialPatterns {
		if containsAnyLiteral(folded, cp.literals) && cp.rx.MatchString(s) {
			add(fp, cp.id, "credential", "Remove all credentials, tokens, API keys or private keys in this field.")
		}
	}
	for _, id := range rot13CredentialRules(s) {
		add(fp, id, "credential", "Remove the rotated credential in this field.")
	}
	if n := credentialAssignCount(s); n > 0 {
		add(fp, "CREDENTIAL_ASSIGN_DENIED", "credential",
			"Remove key=value credential assignments (password, token, secret, access key) in this field.", n)
	}
	if ex.longRawIDCount(s) > 0 {
		add(fp, "RAW_LONG_IDENTIFIER_DENIED", "raw_identifier", "Remove raw long identifiers in this field.")
	}
	numeric := ex.maskStamps(s)
	for _, rule := range businessIDRules {
		if n := rule.count(numeric, key); n > 0 {
			add(fp, rule.id, "business_identifier", rule.hint, n)
		}
	}
}
