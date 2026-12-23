package redaction

import (
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// recon_window.go covers fragment smuggling beyond the leading reconstruction
// range. The leading range (boundReconParts) joins the first eight fragments
// and runs every pattern rule, so eight harmless decoys used to push the real
// fragments out of sight. Here a window starts at EVERY fragment of a chain:
//
//   - the window text is the tail of its first fragment glued to the following
//     ones, so a secret that begins at a fragment boundary keeps its left word
//     boundary whatever decoy precedes it;
//   - a hit counts only when it disappears once the first boundary is cut open.
//     Content that sits inside one fragment is already judged at its own leaf,
//     so long benign lists do not gain findings from this pass;
//   - only high-confidence rules run. Paths and prose glued without a separator
//     would otherwise read as host paths or code.
//
// Window text is bounded per window and per payload; an exhausted payload bound
// fails closed through canonBudget.

const (
	// reconWindowParts is the longest shard sequence one window can rejoin.
	reconWindowParts = 64
	// reconWindowContext is the prose context kept around a boundary so that
	// labels such as "口令为" or "Bearer" stay visible.
	reconWindowContext = 64
	// reconWindowMaxText is the hard per-payload total of window text and of
	// re-joined container text.
	reconWindowMaxText = 16 << 20
	// reconCutMaxText bounds the values retried by countCuts; an address has
	// at most 254 characters.
	reconCutMaxText = 320
	// reconDecodedPrefix is the readable prefix a rejoined encoded run must
	// decode to. The window starts exactly where the run starts, so real
	// content decodes cleanly from its first byte.
	reconDecodedPrefix = 8
	// reconSeparator opens a boundary for the crossing check. It is neither a
	// word, whitespace nor token character.
	reconSeparator = "。"
)

// chainKind tells how the fragments of a chain relate to each other.
type chainKind int

const (
	chainArray     chainKind = iota // elements of one string array
	chainSiblings                   // string values of one object, by key order
	chainNarrative                  // content of the objects of one array
	chainSameKey                    // values of one key across those objects
)

type fragmentChain struct {
	path  string
	key   string
	kind  chainKind
	parts []string
}

// addSameKeyChains rejoins every string key on its own across sibling objects.
// Metadata keys (symbol, path, kind, ...) are deliberately absent from the
// narrative join, where they would interrupt the claims; kept apart by name
// they neither hide a split secret nor glue unrelated fields together.
func (c *fieldCollector) addSameKeyChains(path string, items []any) {
	byKey := map[string][]string{}
	for _, item := range items {
		obj, _ := item.(map[string]any)
		for k, v := range obj {
			if s, ok := v.(string); ok && s != "" && !isFindingLines(obj, k) {
				byKey[k] = append(byKey[k], s)
			}
		}
	}
	keys := make([]string, 0, len(byKey))
	for k, parts := range byKey {
		if len(parts) >= 2 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		c.chains = append(c.chains, fragmentChain{path: path, key: k, kind: chainSameKey, parts: byKey[k]})
	}
}

// chainRules carries the request-private rules of a Gate; the structural
// backstop has none.
type chainRules struct {
	hosts        []*regexp.Regexp
	forbiddenIDs []string
	custom       []customRule
}

type chainHit struct{ id, category, hint string }

// windowRule is one pattern family evaluated on a window. need is a cheap
// necessary condition, tested on the whole chain and then on each window.
type windowRule struct {
	chainHit
	need  func(folded string) bool
	count func(w *chainWindow, s string) int
	// label marks rules that bind a label to the value in the next fragment;
	// only they look across a boundary that touches no token characters.
	label bool
}

type chainWindow struct {
	kind chainKind
	key  string
	// at is the first fragment; parts are the normalized chain fragments.
	at    int
	parts []string
}

// withPrevious prefixes the fragment before the window, where the label of a
// value cut into several shards sits.
func (w *chainWindow) withPrevious(s string) string {
	if w.at == 0 {
		return s
	}
	return contextTail(w.parts[w.at-1]) + s
}

// digitBoundary reports whether the first boundary cuts a digit run.
func (w *chainWindow) digitBoundary() bool {
	left, right := w.parts[w.at], w.parts[w.at+1]
	l, r := left[len(left)-1], right[0]
	return l >= '0' && l <= '9' && (r >= '0' && r <= '9' || r == 'x' || r == 'X')
}

func needAny(literals ...string) func(string) bool {
	return func(folded string) bool { return containsAnyLiteral(folded, literals) }
}

func windowRegex(rx *regexp.Regexp) func(*chainWindow, string) int {
	return func(_ *chainWindow, s string) int { return len(rx.FindAllStringIndex(s, -1)) }
}

var (
	privateKeyGluedRX = regexp.MustCompile(`-----BEGIN[A-Z0-9]*PRIVATE` + `KEY-----`)
	allDigitsRX       = regexp.MustCompile(`^[0-9]+$`)
	allHexRX          = regexp.MustCompile(`^[0-9a-f]+$`)
	dateLikeRX        = regexp.MustCompile(`^(?:19|20)\d{2}(?:(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])?)?$`)
	hostLikeRX        = regexp.MustCompile(`^[A-Za-z0-9.:-]+$`)
	// decoratorEmailTLDRX guards an address split exactly before '@': decorator
	// symbols ("@app.route") would otherwise complete the preceding symbol.
	decoratorEmailTLDRX = regexp.MustCompile(`(?i)\.(?:com|cn|net|org|edu|gov|io|co|me|ai|app|dev|info|biz|top|xyz|tech|test|example|invalid|hk|sg|jp|uk|us|de|fr|eu)$`)
	emailTailRX         = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	pinnedTailRX        = regexp.MustCompile(`(?i)@(?:v?\d+(?:\.\d+)+(?:[-+][0-9a-z.-]+)?|\d+x\.[a-z]+)$`)
)

const chainHint = "A sensitive value was split across sibling fragments of this container; delete all of its pieces and describe it generically."

var windowRules = buildWindowRules()

func buildWindowRules() []windowRule {
	rules := make([]windowRule, 0, len(credentialPatterns)+12)
	add := func(id, category string, need func(string) bool, count func(*chainWindow, string) int) {
		rules = append(rules, windowRule{chainHit: chainHit{id, category, chainHint}, need: need, count: count})
	}
	addLabel := func(id, category string, need func(string) bool, count func(*chainWindow, string) int) {
		add(id, category, need, count)
		rules[len(rules)-1].label = true
	}
	for _, cp := range credentialPatterns {
		if cp.id == "CRED_PRIVATE_KEY" {
			add(cp.id, "credential", needAny("-----"), func(_ *chainWindow, s string) int {
				return len(privateKeyGluedRX.FindAllStringIndex(strings.Join(strings.Fields(s), ""), -1))
			})
			continue
		}
		// The fragment after the secret may continue the word, so the trailing
		// word boundary of the leaf rule does not apply to a rejoined window.
		rx := regexp.MustCompile(strings.TrimSuffix(cp.rx.String(), `\b`))
		add(cp.id, "credential", needAny(cp.literals...), windowRegex(rx))
	}
	secretWords := needAny(append([]string{"authorization"}, credentialProseLiterals...)...)
	assignMarks := needAny("=", ":")
	add("CREDENTIAL_ASSIGN_DENIED", "credential", func(folded string) bool { return assignMarks(folded) && secretWords(folded) },
		func(_ *chainWindow, s string) int { return credentialAssignCount(s) })
	addLabel("CREDENTIAL_PROSE_DENIED", "credential", secretWords,
		func(_ *chainWindow, s string) int { return credentialProseCount(s) })
	add("EMAIL_ADDRESS_DENIED", "pii_or_identity", needAny("@"), windowEmailCount)
	add("URL_SCHEME_DENIED", "plan_a_boundary", needAny("://"), windowRegex(urlSchemeRX))
	add("SCP_GIT_REMOTE_DENIED", "plan_a_boundary", needAny("@"), func(w *chainWindow, s string) int {
		if strings.HasPrefix(w.parts[w.at+1], "@") {
			return 0
		}
		return len(scpGitRX.FindAllStringIndex(s, -1))
	})
	add("HOST_ABS_PATH_DENIED", "plan_a_boundary", needAny("~/", `:/`, `:\`, `\\`, "/work", "/data", "/home", "/users", "/tmp", "/var", "/etc", "/opt",
		"/srv", "/usr", "/root", "/private", "/volumes", "/proc", "/run", "/mnt", "/dev", "/sys", "/media", "/boot", "/bin", "/sbin", "/lib64"),
		windowRegex(knownRootPathRX))
	add("IPV4_ADDRESS_DENIED", "network_identifier", needAny("."), func(w *chainWindow, s string) int {
		// Version lists ("1.24.4", "5.15") glue into dotted quads; an address
		// cut in pieces leaves a dangling dot at the boundary.
		if !strings.HasSuffix(w.parts[w.at], ".") && !strings.HasPrefix(w.parts[w.at+1], ".") {
			return 0
		}
		return len(ipv4RX.FindAllStringIndex(s, -1))
	})
	add("INTERNAL_DOMAIN_DENIED", "network_identifier", needAny("corp", "internal", "local", "lan"), func(w *chainWindow, s string) int {
		// "…done." + "internal/x.go" is prose, not a hostname.
		if !hostLikeRX.MatchString(w.parts[w.at]) || !hostLikeRX.MatchString(w.parts[w.at+1]) {
			return 0
		}
		return internalHostMatchCount(s)
	})
	add("BUSINESS_ENTITY_ID_DENIED", "business_identifier", needAny("id"), func(w *chainWindow, s string) int {
		if w.kind == chainSameKey || w.kind == chainSiblings {
			return 0
		}
		return len(labeledIDRX.FindAllStringIndex(s, -1))
	})
	add("VERSIONED_RESOURCE_KEY_DENIED", "business_identifier", needAny("@"), func(w *chainWindow, s string) int {
		if pinnedTailRX.MatchString(w.parts[w.at]) {
			return 0
		}
		return len(versionedKeyRX.FindAllStringIndex(s, -1))
	})
	add("SECRET_LIKE_TOKEN_DENIED", "business_identifier",
		needAny("secret", "canary", "password", "passwd", "credential", "apikey", "privkey"), windowSecretLikeCount)
	add("RAW_LONG_IDENTIFIER_DENIED", "raw_identifier", needAny("a", "b", "c", "d", "e", "f"), windowLongHexCount)
	digits := needAny("0", "1", "2", "3", "4", "5", "6", "7", "8", "9")
	add("LONG_NUMERIC_ID_DENIED", "business_identifier", digits, windowLongNumericCount)
	add("ID_CARD_NUMBER_DENIED", "pii_or_identity", digits, func(w *chainWindow, s string) int {
		if !w.digitBoundary() {
			return 0
		}
		if n := idCardCount(s, w.key); n > 0 {
			return n
		}
		return w.countCuts(s, func(cut string) bool { return idCardCount(cut, w.key) > 0 })
	})
	// Rejoined digits have lost their grouping, and unlabelled ones may be a
	// list of measurements: phones and cards need a label or a phone key.
	add("PHONE_NUMBER_DENIED", "pii_or_identity", digits, func(w *chainWindow, s string) int {
		if !w.digitBoundary() {
			return 0
		}
		if s = w.withPrevious(s); !isPhoneKey(w.key) && !phoneLabelRX.MatchString(s) {
			return 0
		}
		return phoneCount(s, w.key)
	})
	add("BANK_CARD_NUMBER_DENIED", "pii_or_identity", digits, func(w *chainWindow, s string) int {
		if !w.digitBoundary() {
			return 0
		}
		s = w.withPrevious(s)
		loc := bankLabelRX.FindStringIndex(s)
		if loc == nil {
			return 0
		}
		if run := leadingDigits(strings.TrimLeft(s[loc[1]:], " :：为是")); run >= 13 && run <= 19 {
			return 1
		}
		return 0
	})
	return rules
}

func leadingDigits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}

// windowEmailCount counts addresses on the glued window. Retina asset names
// and modules pinned to a version are complete by themselves and only look like
// an address once the next list entry is glued on.
func windowEmailCount(w *chainWindow, s string) int {
	if pinnedTailRX.MatchString(w.parts[w.at]) {
		return 0
	}
	accept := func(match string) bool {
		return !strings.HasPrefix(w.parts[w.at+1], "@") || decoratorEmailTLDRX.MatchString(match)
	}
	n := 0
	for _, match := range emailRX.FindAllString(s, -1) {
		if !retinaAssetEmailRX.MatchString(match) && accept(match) {
			n++
		}
	}
	if n > 0 {
		return n
	}
	return w.countCuts(s, func(cut string) bool {
		match := emailTailRX.FindString(cut)
		return match != "" && !retinaAssetEmailRX.MatchString(match) && accept(match)
	})
}

// countCuts retries a rule that needs a clean right edge on the window ending
// after its second, third, ... fragment, so a decoy glued behind the last shard
// cannot hide the value. It reports 0 on a window whose first boundary is open.
func (w *chainWindow) countCuts(s string, hit func(cut string) bool) int {
	head := contextTail(w.parts[w.at])
	if strings.HasPrefix(s, head+reconSeparator) {
		return 0
	}
	cut := head
	for _, p := range w.parts[w.at+1 : min(len(w.parts), w.at+1+reconWindowParts)] {
		if cut += p; len(cut) > len(head)+reconCutMaxText || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
			return 0
		}
		if hit(canonicalLexical(cut)) {
			return 1
		}
	}
	return 0
}

// windowSecretLikeCount accepts a snake_case secret only when the boundary
// falls on an underscore, before a digit tail or inside the keyword; symbol
// lists such as load_secret_ref, step2_run would otherwise glue into one.
func windowSecretLikeCount(w *chainWindow, s string) int {
	left, right := w.parts[w.at], w.parts[w.at+1]
	if !strings.HasSuffix(left, "_") && !strings.HasPrefix(right, "_") && !allDigitsRX.MatchString(right) {
		opened := strings.ToUpper(left + reconSeparator + right)
		for word := range strongSecretWords {
			if strings.Contains(opened, word) {
				return 0
			}
		}
	}
	return secretLikeCount(s, "")
}

// intact reports whether s still has the first boundary closed; rules that
// judge whole shards instead of text use it for the crossing check.
func (w *chainWindow) intact(s string) bool {
	return strings.HasPrefix(s, w.parts[w.at]+w.parts[w.at+1])
}

// windowLongNumericCount rejoins an identifier cut into digit-only shards.
// Dates, years and short counters listed side by side are not shards.
func windowLongNumericCount(w *chainWindow, s string) int {
	if w.kind == chainSameKey || w.kind == chainSiblings || !w.intact(s) {
		return 0
	}
	total, stamps := 0, true
	for _, p := range w.parts[w.at:min(len(w.parts), w.at+reconWindowParts)] {
		if len(p) < 5 || !allDigitsRX.MatchString(p) || dateLikeRX.MatchString(p) {
			break
		}
		total += len(p)
		stamps = stamps && calendarStamp(p)
	}
	// A list of nothing but calendar times is a list of times.
	if !stamps && total >= StructuralUnknownMinDigits && total > len(w.parts[w.at]) {
		return 1
	}
	return 0
}

// windowLongHexCount rejoins a 40+ hex digest cut into shards of 16 or more;
// a list of abbreviated commit hashes stays allowed.
func windowLongHexCount(w *chainWindow, s string) int {
	if !w.intact(s) {
		return 0
	}
	total := 0
	for _, p := range w.parts[w.at:min(len(w.parts), w.at+reconWindowParts)] {
		if len(p) < 16 || !allHexRX.MatchString(p) {
			break
		}
		total += len(p)
	}
	if total >= 40 && total > len(w.parts[w.at]) {
		return 1
	}
	return 0
}

func isGlueByte(b byte) bool { return b > 0x20 && b < 0x7F }

func isBase64Byte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '_' || b == '-'
}

// contextTail keeps the trailing token run of p plus some prose before it.
func contextTail(p string) string {
	i := len(p)
	for i > 0 && isGlueByte(p[i-1]) {
		i--
	}
	for i = max(0, i-reconWindowContext); i > 0 && p[i]&0xC0 == 0x80; i-- {
	}
	return p[i:]
}

// windowRest joins the fragments after the window's first one. Short ASCII
// fragments and pure token shards are passed through; the first fragment of
// real prose contributes its opening only, because no secret spans it.
func windowRest(parts []string, from int) string {
	var b strings.Builder
	for _, p := range parts[from:min(len(parts), from+reconWindowParts)] {
		run, ascii := 0, true
		for i := 0; i < len(p); i++ {
			if isGlueByte(p[i]) && run == i {
				run++
			} else if p[i] >= 0x80 {
				ascii = false
				break
			}
		}
		if run < len(p) && (!ascii || len(p) > reconWindowContext) {
			end := min(len(p), run+reconWindowContext)
			for end < len(p) && p[end]&0xC0 == 0x80 {
				end++
			}
			b.WriteString(p[:end])
			break
		}
		b.WriteString(p)
	}
	return b.String()
}

// decodeWindowRun rejoins the encoded run crossing the boundary after
// parts[at] and returns its readable contents, nested layers included.
func decodeWindowRun(parts []string, at int, budget *canonBudget) []string {
	left := parts[at]
	start := len(left)
	for start > 0 && isBase64Byte(left[start-1]) {
		start--
	}
	if start == len(left) || !isBase64Byte(parts[at+1][0]) {
		return nil
	}
	end, size := at+1, len(left)-start
	tail := 0
	for ; end < len(parts) && end <= at+reconWindowParts; end++ {
		p := parts[end]
		for tail = 0; tail < len(p) && isBase64Byte(p[tail]); tail++ {
		}
		size += tail
		if tail < len(p) {
			break
		}
		tail = 0
	}
	if size < 16 {
		return nil
	}
	if budget.windowBytes += size; budget.windowBytes > reconWindowMaxText {
		budget.exceeded = true
		return nil
	}
	run := left[start:] + strings.Join(parts[at+1:end], "")
	if tail > 0 {
		run += parts[end][:tail]
	}
	var out []string
	keep := func(raw []byte) {
		if text := readablePrefix(string(raw)); text != "" && budget.take(text, true) {
			out = append(append(out, text), canonicalRedecodeBlobs(text, budget)...)
		}
	}
	// A decoy glued behind the last shard corrupts only the end of the run;
	// both decoders return everything they read before the first bad group.
	best := []byte(nil)
	for _, enc := range base64Decoders {
		if raw, _ := enc.DecodeString(run); len(raw) > len(best) {
			best = raw
		}
	}
	keep(best)
	if hexRun := canonHexRX.FindString(run); hexRun != "" && strings.HasPrefix(run, hexRun) && containsHexLetter(hexRun) {
		raw, _ := hex.DecodeString(hexRun)
		keep(raw)
	}
	return out
}

// readablePrefix returns the leading printable text of decoded bytes, or ""
// when it is too short to be content.
func readablePrefix(s string) string {
	for i, r := range s {
		_, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 || !unicode.IsPrint(r) && r != '\n' && r != '\t' && r != '\r' {
			s = s[:i]
			break
		}
	}
	if len(s) < reconDecodedPrefix {
		return ""
	}
	return s
}

// scanChain slides a window over every fragment boundary of one chain. emit
// receives rule hits, decoded receives text recovered from a rejoined encoded
// run.
func scanChain(ch fragmentChain, rules chainRules, budget *canonBudget, emit func(chainHit), decoded func(string)) {
	parts := make([]string, 0, len(ch.parts))
	for _, p := range ch.parts {
		if p = normalizedLeaf(p); p != "" {
			parts = append(parts, p)
		}
	}
	scanChainParts(ch, parts, rules, budget, emit, decoded)
	if skeleton := skeletonParts(parts); skeleton != nil {
		scanChainParts(ch, skeleton, rules, budget, emit, decoded)
	}
}

// scanChainParts scans one reading of the normalized fragments of a chain.
func scanChainParts(ch fragmentChain, parts []string, rules chainRules, budget *canonBudget, emit func(chainHit), decoded func(string)) {
	size := 0
	for _, p := range parts {
		size += len(p)
	}
	if len(parts) < 2 {
		return
	}
	if budget.windowBytes += size; budget.windowBytes > reconWindowMaxText {
		budget.exceeded = true
		return
	}
	// A fragment may cut an escape sequence in half, so the literal test runs
	// on the normalized whole.
	folded := foldForLiterals(canonicalLexical(strings.Join(parts, "")))
	var active []windowRule
	for _, r := range windowRules {
		if r.need(folded) {
			active = append(active, r)
		}
	}
	reported := map[string]bool{}
	seenDecoded := map[string]bool{}
	for at := 0; at+1 < len(parts); at++ {
		w := &chainWindow{kind: ch.kind, key: ch.key, at: at, parts: parts}
		left, right := parts[at], parts[at+1]
		if !isGlueByte(right[0]) {
			continue
		}
		glued := isGlueByte(left[len(left)-1])
		if glued {
			for _, text := range decodeWindowRun(parts, at, budget) {
				if !seenDecoded[text] {
					seenDecoded[text] = true
					decoded(text)
				}
			}
		}
		head, rest := contextTail(left), windowRest(parts, at+1)
		if budget.windowBytes += len(head) + len(rest); budget.windowBytes > reconWindowMaxText {
			budget.exceeded = true
		}
		if budget.exceeded {
			return
		}
		joined := canonicalLexical(head + rest)
		check := func(h chainHit, spaced bool, count func(string) int) {
			if reported[h.id] {
				return
			}
			n := count(joined)
			if n == 0 && spaced {
				n = count(head + " " + rest)
			}
			if n > 0 && n > count(head+reconSeparator+rest) {
				reported[h.id] = true
				emit(h)
			}
		}
		window := foldForLiterals(joined)
		for _, r := range active {
			if (glued || r.label) && r.need(window) {
				check(r.chainHit, r.label, func(s string) int { return r.count(w, s) })
			}
		}
		if !glued {
			continue
		}
		for _, rx := range rules.hosts {
			check(chainHit{"INTERNAL_DOMAIN_DENIED", "network_identifier", chainHint}, false, func(s string) int { return len(rx.FindAllStringIndex(s, -1)) })
		}
		for _, id := range rules.forbiddenIDs {
			check(chainHit{"FORBIDDEN_RAW_IDENTIFIER_MATCH", "raw_identifier", chainHint}, false, func(s string) int { return strings.Count(strings.ToLower(s), id) })
		}
		for _, c := range rules.custom {
			check(chainHit{c.id, "custom_pattern", chainHint}, false, func(s string) int { return len(c.rx.FindAllStringIndex(s, -1)) })
		}
	}
}
