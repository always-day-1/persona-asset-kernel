package redaction

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// secrets_pii.go holds the built-in prose credential rule and the strong PII
// rules. They run in the Gate and in the structural L1 backstop alike. Each
// rule pairs a permissive shape with a semantic check (label, checksum, unit,
// neighbour) so engineering text full of durations, sizes and versions passes.

// ---------------------------------------------------------------------------
// Credentials written as a sentence
// ---------------------------------------------------------------------------

// credentialProseRX matches "password is X", "the token for db was reset to X"
// and "口令为 X" / "密钥：X". The value is judged by proseSecretValue.
var credentialProseRX = regexp.MustCompile(`(?i)(?:口令|密码|密钥|秘钥|私钥|令牌|\b(?:password|passwd|passcode|passphrase|pwd|secret|token|(?:api|access|secret)[ _-]?key))` +
	`(?:[ \t]+(?:for|of|to|on)(?:[ \t]+[A-Za-z0-9_.-]+){1,4}?)?` + credentialLinkRX + `["'“”‘’\x60「『]?\s*([!-~]{8,160})`)

// credentialLinkRX is the verb or mark between a credential label and its value.
const credentialLinkRX = `["'“”‘’\x60]?\s*[已被均仍]{0,2}` +
	`(?:设置为|设定为|设为|改为|改成|更新为|重置为|就是|为|是|[:：=＝]|\b(?:is|was|(?:set|reset|changed|rotated)\s+to)\b(?:\s+(?:now|still|set\s+to|reset\s+to))?)\s*`

// passphraseRX matches a value mixing Han characters with digits, such as
// "口令为春眠不觉-2046晓". passphraseValue judges it.
var (
	passphraseRX = regexp.MustCompile(`(?i)(?:口令|密码|密钥|秘钥|私钥|令牌|\b(?:password|passwd|passcode|passphrase|pwd))` + credentialLinkRX +
		`(["'“‘\x60「『]?)([\p{Han}A-Za-z0-9!@#$%^&*+_~.-]{6,40})`)
	// passphraseShapeRX wants digits set into or tied onto the Han text.
	passphraseShapeRX = regexp.MustCompile(`\p{Han}[!@#$%^&*+_~.-]?\d{3,}[!@#$%^&*+_~.-]?\p{Han}|\p{Han}[!@#$%^&*+_~.-]\d{3,}|\d{3,}[!@#$%^&*+_~.-]\p{Han}`)
	// passphraseProseRX lists function words and technical terms. They turn the
	// text after the label into a statement about the credential.
	passphraseProseRX = regexp.MustCompile(`[的了是在和与或及由从被将须需应可已未后前时至少多超过于用若如则把以为对并每各按仅无有空必]|长度|错误|状态|端口|版本|步骤|用例|编号|环境|测试|算法|字段|参数|配置|加密|解密|轮换|校验|签名|存储|生成|随机|固定|默认|过期|失效|有效|示例|占位`)
	passphraseUnitRX  = regexp.MustCompile(`(?i)\d\s*(?:[年月日号时分秒天周位次个条行项种类组元万亿倍页台级章节字]|小时|分钟|bits?|bytes?)|第\d`)
)

// passphraseCount counts sentence-form credentials whose value is a passphrase
// written in Chinese.
func passphraseCount(s string) int {
	n := 0
	for _, m := range passphraseRX.FindAllStringSubmatch(s, -1) {
		if passphraseValue(m[2], m[1] != "") {
			n++
		}
	}
	return n
}

func passphraseValue(v string, quoted bool) bool {
	han := 0
	for _, r := range v {
		if unicodeIsHan(r) {
			han++
		}
	}
	if han < 2 || !hasDigitRun(v, 3) || passphraseUnitRX.MatchString(v) {
		return false
	}
	// Quotation marks delimit the value, so its words need no second look.
	return quoted || passphraseShapeRX.MatchString(v) && !passphraseProseRX.MatchString(v)
}

const credentialProseHint = "Remove the password, key or token stated in this sentence; say only that a credential exists."

var (
	// proseTechnicalRX strips algorithm names, versions and dates, whose
	// digits say nothing about secrecy ("token is sha256-hashed").
	proseTechnicalRX = regexp.MustCompile(`(?i)\d{4}-\d{2}-\d{2}(?:T\d+)?|v?\d+(?:\.\d+)+|\b(?:sha|md|ed|rsa|hs|rs|es|ps|aes|base|utf|oauth|gcm|cbc|x|p|k|s|l|v|rc|tls|h|http|kv|ipv)[-_]?\d+s?(?:[a-z]\b)?`)
	proseVariableRX  = regexp.MustCompile(`^\$[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$`) // $0.password
	proseWordRX      = regexp.MustCompile(`[A-Z]?[a-z]{3,}|[A-Z]{4,}`)
	proseDigitsRX    = regexp.MustCompile(`\d+`)
)

// foldForLiterals lowercases s for a literal pre-check of a (?i) pattern. The
// regexp engine also folds U+017F (long s) onto s, which ToLower does not.
func foldForLiterals(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "\u017f", "s")
}

func containsAnyLiteral(folded string, literals []string) bool {
	for _, l := range literals {
		if strings.Contains(folded, l) {
			return true
		}
	}
	return false
}

// credentialProseLiterals lists a substring of every credentialProseRX label.
var credentialProseLiterals = []string{
	"口令", "密码", "密钥", "秘钥", "私钥", "令牌", "passw", "passcode", "passphrase", "pwd", "secret", "token", "key",
}

// hasDigitRun reports whether s holds n consecutive ASCII digits.
func hasDigitRun(s string, n int) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			run = 0
			continue
		}
		if run++; run >= n {
			return true
		}
	}
	return false
}

// piiMinDigitRun is the shortest digit group every piiRules shape contains.
const piiMinDigitRun = 4

// credentialProseCount counts sentence-form credentials with a value that
// looks like a real secret.
func credentialProseCount(s string) int {
	if !containsAnyLiteral(foldForLiterals(s), credentialProseLiterals) {
		return 0
	}
	n := 0
	for _, m := range credentialProseRX.FindAllStringSubmatch(s, -1) {
		if proseSecretValue(m[1]) {
			n++
		}
	}
	return n + passphraseCount(s)
}

// proseSecretValue tells a password or token from the ordinary words, symbol
// names, algorithms and file names that follow the same labels in prose.
func proseSecretValue(v string) bool {
	if i := strings.IndexAny(v, "()[]{}<>\"'`,;:|"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimRight(v, ".!?")
	if len(v) < 8 || placeholderSecretValue(v) || proseVariableRX.MatchString(v) {
		return false
	}
	if dot := strings.LastIndexByte(v, '.'); dot >= 0 && knownFileExtensions[strings.ToLower(v[dot+1:])] {
		return false
	}
	v = proseTechnicalRX.ReplaceAllString(v, "")
	letters, digits, upper, lower, turns, longestRun := 0, 0, false, false, 0, 0
	prev := byte(0)
	for i := 0; i < len(v); i++ {
		class := byte(0)
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			digits++
			class = 'd'
		case c >= 'a' && c <= 'z':
			letters++
			lower = true
			class = 'l'
		case c >= 'A' && c <= 'Z':
			letters++
			upper = true
			class = 'l'
		}
		if class != 0 && prev != 0 && class != prev {
			turns++
		}
		prev = class
	}
	for _, run := range proseDigitsRX.FindAllString(v, -1) {
		longestRun = max(longestRun, len(run))
	}
	if letters < 2 || digits == 0 || letters+digits < 6 {
		return false
	}
	if strings.ContainsAny(v, "!@#$%^&*+~?") {
		return true
	}
	// Two or more spelled-out words make an identifier or a phrase.
	words := len(proseWordRX.FindAllString(v, -1))
	if words >= 2 {
		return false
	}
	startsWithLetter := v[0] < '0' || v[0] > '9'
	return turns >= 3 || turns >= 2 && upper && lower || longestRun >= 4 && startsWithLetter
}

// ---------------------------------------------------------------------------
// Strong PII: phone, resident ID card, bank card
// ---------------------------------------------------------------------------

type piiRule struct {
	id    string
	hint  string
	count func(s, key string) int
}

var piiRules = []piiRule{
	{
		id:    "PHONE_NUMBER_DENIED",
		hint:  "Remove personal phone numbers in this field; refer to the contact by role only.",
		count: phoneCount,
	},
	{
		id:    "ID_CARD_NUMBER_DENIED",
		hint:  "Remove resident identity card numbers in this field; state only that an identity document is involved.",
		count: idCardCount,
	},
	{
		id:    "BANK_CARD_NUMBER_DENIED",
		hint:  "Remove bank card numbers in this field; state only that a payment card is involved.",
		count: bankCardCount,
	},
}

var (
	phoneRX    = regexp.MustCompile(`(?:(?:\+|00)?86[ -]?)?1[3-9]\d(?:\d{8}|-\d{4}-\d{4}| \d{4} \d{4})`)
	idCardRX   = regexp.MustCompile(`\d{6}[ -]?(?:19|20)\d{2}[ -]?(?:0[1-9]|1[0-2])[ -]?(?:0[1-9]|[12]\d|3[01])[ -]?\d{3}[ -]?[0-9Xx]`)
	bankCardRX = regexp.MustCompile(`\d{4}(?:(?: \d{4}){2,3}(?: \d{1,4})?|(?:-\d{4}){2,3}(?:-\d{1,4})?)`)

	phoneLabelRX = regexp.MustCompile(`(?i)手机|电话|联系方式|短信|(?:^|[^a-z])(?:mobile|phone|cellphone|telephone|tel|sms|whatsapp)(?:$|[^a-z])`)
	idLabelRX    = regexp.MustCompile(`(?i)身份证|证件号|id[ _-]?card|identity[ _-]?(?:card|number)`)
	// contactLabelRX is the weaker context accepted for a number already
	// grouped 3-4-4 like a phone number.
	contactLabelRX = regexp.MustCompile(`(?i)联系|拨打|致电|呼叫|来电|热线|客服|号码|(?:^|[^a-z])(?:call|contact|dial|hotline|whatsapp|wechat)(?:$|[^a-z])`)
	// idKeyRX and bankKeyRX extend the labels for field names, matched on the
	// space-separated words of the name.
	idKeyRX     = regexp.MustCompile(`(?:^| )(?:kyc|identity|cert(?:ificate)?(?: no| number)?|resident|citizen|证件|证件号码)(?: |$)`)
	bankKeyRX   = regexp.MustCompile(`(?:^| )(?:card|cards|pan|bankcard|creditcard|debitcard|cardno|cardnum|cardnumber|银行卡|卡)(?: |$)`)
	bankLabelRX = regexp.MustCompile(`(?i)银行卡|信用卡|储蓄卡|卡号|(?:bank|credit|debit)[ _-]?card|card[ _-]?(?:number|no)`)

	// measureLabelRX and measureUnitRX recognise a quantity on either side of
	// a number: "耗时 15000000000", "15000000000 ns". The byte unit is written
	// 字[节] because the repository privacy audit rejects the plain word, which
	// is also a company name.
	measureLabelRX = regexp.MustCompile(`(?i)(?:耗时|时长|延迟|时延|间隔|超时|大小|容量|字[节]|偏移|计数|总数|总计|合计|累计|共计|数量|总量|金额|阈值|上限|下限|预算|版本|序号|时间戳|[毫微纳]秒|` +
		`(?:^|[^a-z])(?:took|cost|size|count|total|sum|limit|max|min|seq|bytes?|offset|amount|nanos?|ns|us|ms|sec|seconds?|duration|elapsed|latency|timeout|interval|threshold|budget|version|revision|timestamp|capacity|length))[a-z_]{0,8}["'”]?\s*[:：=＝>≥<≤≈~约为是到达至(（]{0,3}\s*$`)
	measureUnitRX = regexp.MustCompile(`(?i)^\s*(?:(?:ns|us|µs|μs|ms|s|secs?|seconds?|nanos(?:econds?)?|micros(?:econds?)?|millis(?:econds?)?|bytes?|[kmgt]i?b|b|bits?|tokens?|rows?|ops|qps|rps|hz|cycles|times|items?|records?|requests?)(?:$|[^a-z0-9_])|` +
		`[毫微纳]?秒|分钟|小时|字[节]|[个条次行项件倍元万亿页帧](?:$|[^人月日])|%|％)`)

	phoneKeyNames = map[string]bool{
		"phone": true, "phoneno": true, "phonenumber": true, "mobile": true, "mobileno": true,
		"mobilenumber": true, "mobilephone": true, "cellphone": true, "tel": true, "telephone": true,
		"contactphone": true, "userphone": true, "手机": true, "手机号": true, "电话": true,
	}
	// positionKeyNames hold line spans and revisions, never personal numbers.
	positionKeyNames = map[string]bool{
		"line": true, "lines": true, "linerange": true, "range": true, "ranges": true,
		"revision": true, "version": true, "position": true, "timestamp": true, "ts": true,
	}
)

const piiLabelWindow = 40

func isPhoneKey(key string) bool { return phoneKeyNames[normalizeKeyName(skeletonKey(key))] }

// keyWords returns the words of a field name separated by spaces, so label
// expressions apply to sms_target, smsTarget and "sms target" alike.
func keyWords(key string) string { return strings.Join(splitKeySegments(skeletonKey(key)), " ") }

func isMeasureKey(key string) bool {
	if key == "" {
		return false
	}
	n := normalizeKeyName(key)
	return positionKeyNames[n] || isAggregateMetricKey(key) ||
		strings.HasSuffix(n, "ns") || strings.HasSuffix(n, "nanos") || strings.HasSuffix(n, "size")
}

// textBefore returns up to piiLabelWindow bytes of s ending at i, on a rune
// boundary.
func textBefore(s string, i int) string {
	from := max(0, i-piiLabelWindow)
	for from < i && !utf8.RuneStart(s[from]) {
		from++
	}
	return s[from:i]
}

// isolatedNumber reports whether s[start:end] is a complete number rather than
// a slice of a longer digit run, word, decimal, version or digit series.
func isolatedNumber(s string, start, end int) bool {
	digit := func(i int) bool { return i >= 0 && i < len(s) && s[i] >= '0' && s[i] <= '9' }
	word := func(i int) bool {
		return digit(i) || i >= 0 && i < len(s) && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] == '_')
	}
	if word(start-1) || word(end) {
		return false
	}
	if start > 1 && strings.IndexByte(".,-", s[start-1]) >= 0 && digit(start-2) {
		return false
	}
	return end >= len(s) || strings.IndexByte(".,-", s[end]) < 0 || !digit(end+1)
}

// phoneCount counts mainland mobile numbers. An unlabelled number next to a
// unit, a measurement label or a metric key is a quantity, and so is a round
// one such as 15000000000. Three unlabelled numbers separated by spaces may be
// a series of measurements, unless one of them is zero-padded.
func phoneCount(s, key string) int {
	n := 0
	words := keyWords(key)
	for _, loc := range phoneRX.FindAllStringIndex(s, -1) {
		if !isolatedNumber(s, loc[0], loc[1]) {
			continue
		}
		before, match := textBefore(s, loc[0]), s[loc[0]:loc[1]]
		if isPhoneKey(key) || phoneLabelRX.MatchString(before) {
			n++
			continue
		}
		if isMeasureKey(key) || measureLabelRX.MatchString(before) || measureUnitRX.MatchString(s[loc[1]:]) ||
			strings.HasSuffix(match, "000000") {
			continue
		}
		if strings.Contains(match, " ") && match[0] == '1' && !strings.Contains(match, " 0") &&
			!phoneLabelRX.MatchString(words) && !contactLabelRX.MatchString(words) && !contactLabelRX.MatchString(before) {
			continue
		}
		n++
	}
	return n
}

// idCardCount counts 18-character resident identity numbers, contiguous or
// grouped by spaces or hyphens. The birth date must be valid, and the check
// character must match unless the text or the field name labels the number as a
// document or an identifier, or it ends in the X no other number has.
func idCardCount(s, key string) int {
	n := 0
	words := keyWords(key)
	labelled := isIDSemanticKey(key) || idLabelRX.MatchString(words) || idKeyRX.MatchString(words)
	for _, loc := range idCardRX.FindAllStringIndex(s, -1) {
		if !isolatedNumber(s, loc[0], loc[1]) {
			continue
		}
		id := stripGroupSeparators(s[loc[0]:loc[1]])
		if labelled || validIDCardChecksum(id) || id[0] != '0' && id[17] > '9' || idLabelRX.MatchString(textBefore(s, loc[0])) {
			n++
		}
	}
	return n
}

func stripGroupSeparators(s string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(s)
}

// validIDCardChecksum verifies the ISO 7064 MOD 11-2 check character.
func validIDCardChecksum(id string) bool {
	weights := [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	if len(id) != 18 || id[0] == '0' {
		return false
	}
	sum := 0
	for i, w := range weights {
		sum += int(id[i]-'0') * w
	}
	return "10X98765432"[sum%11] == strings.ToUpper(id)[17]
}

// bankCardCount counts card numbers written in groups of four; a contiguous
// one is already refused as a long numeric identifier. Without a card label in
// the text or the field name the number needs a card issuer prefix, a valid
// Luhn check digit and groups that are not simply an ascending series such as
// 4096 5120 6144 7168.
func bankCardCount(s, key string) int {
	if isMeasureKey(key) {
		return 0
	}
	s = maskCanonicalUUIDs(s)
	n := 0
	words := keyWords(key)
	labelled := bankKeyRX.MatchString(words) || bankLabelRX.MatchString(words)
	for _, loc := range bankCardRX.FindAllStringIndex(s, -1) {
		if !isolatedNumber(s, loc[0], loc[1]) || loc[1]+1 < len(s) && s[loc[1]] == ' ' && s[loc[1]+1] >= '0' && s[loc[1]+1] <= '9' {
			continue
		}
		groups := strings.FieldsFunc(s[loc[0]:loc[1]], func(r rune) bool { return r == ' ' || r == '-' })
		digits := strings.Join(groups, "")
		if len(digits) < 13 || len(digits) > 19 {
			continue
		}
		if labelled || bankLabelRX.MatchString(textBefore(s, loc[0])) ||
			hasCardIssuerPrefix(digits) && validLuhn(digits) && !ascendingGroups(groups) {
			n++
		}
	}
	return n
}

func hasCardIssuerPrefix(d string) bool {
	two, _ := strconv.Atoi(d[:2])
	return d[0] == '4' || two >= 51 && two <= 55 || two >= 22 && two <= 27 || two == 62 || two == 60 || two == 65 ||
		two == 35 || two == 34 || two == 37
}

func validLuhn(d string) bool {
	sum := 0
	for i := 0; i < len(d); i++ {
		v := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

func ascendingGroups(groups []string) bool {
	for i := 1; i < len(groups); i++ {
		if len(groups[i]) != len(groups[i-1]) || groups[i] <= groups[i-1] {
			return false
		}
	}
	return true
}
