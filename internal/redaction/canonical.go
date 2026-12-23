package redaction

// canonical.go implements the Loop-1 L1-WP2 unified bounded canonicalization:
//
//   - lexical unmasking: invisible-character removal, full-width slash/backslash
//     folding, literal \uXXXX (surrogate aware) and percent-decoding, at most
//     two rounds so double encoding (%252F / \\u00252F) collapses;
//   - bounded encoded-blob recovery: base64/base64url runs of 16+ chars and
//     even hex runs of 16+ chars containing a hex letter, up to two layers;
//   - a three-tier path classifier with field/intent context that keeps CJK
//     slash prose and genuine repository-relative paths quiet while catching
//     intent-adjacent glued paths, dot segments and encoded traversal;
//   - network-context uint32 -> IPv4 packing for keys such as peer/client_ip.
//
// Every scan is linear in the input; decoding only shrinks the input and all
// fan-out is bounded by canonBudget, which fails closed when exhausted. No
// caller may concatenate the whole JSON tree: reconstruction stays inside
// arrays, object claims and same-parent short string windows.

import (
	"encoding/hex"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// canonMaxRounds bounds decode/unescape iterations (spec: decode rounds <=2).
	canonMaxRounds = 2
	// canonMaxEncodedRun bounds one encoded run; a larger candidate is not
	// decoded and trips the budget fail-closed signal.
	canonMaxEncodedRun = maxEncodedBlobChars // 256 KiB
	// canonMaxDecodedOut bounds one decoded output.
	canonMaxDecodedOut = maxDecodedBlobBytes // 64 KiB
	// canonLeadingBlobsPerText is the number of decoded runs per text that are
	// always scanned, including mis-decoded identifiers. Later runs are scanned
	// only when the decoded bytes can carry text (decodedCarriesText).
	canonLeadingBlobsPerText = maxStructuralBlobs // 8
	// canonMaxBlobsPerText is the hard per-text cap on text-carrying blobs.
	// Exceeding it fails closed; it never truncates silently.
	canonMaxBlobsPerText = 256
	// canonMaxReconParts bounds fragments in the leading reconstruction range.
	// Later fragments are covered by the sliding windows of recon_window.go.
	canonMaxReconParts = 8
	// canonMaxReconBytes bounds one reconstruction range.
	canonMaxReconBytes = 16 << 10
	// canonMaxPayloadBlobs / canonMaxPayloadDecodeBytes are per-payload totals
	// over text-carrying blobs.
	canonMaxPayloadBlobs       = 256
	canonMaxPayloadDecodeBytes = 4 << 20

	// CodeAnchorTokenWindow is the independent short source-sequence window.
	CodeAnchorTokenWindow = 6
	// codeAnchorMinWeight is the minimum token-code weight of a 6-token window.
	codeAnchorMinWeight = 36
	// codeAnchorMinLongToken requires at least one code-shaped token >=10 bytes.
	codeAnchorMinLongToken = 10
)

// canonBudget tracks decode fan-out for one whole inspected payload.
type canonBudget struct {
	blobs        int
	decodedBytes int
	// windowBytes counts sliding reconstruction window text (recon_window.go).
	windowBytes int
	// charged holds the decoded blobs already paid for at their own field, so
	// revisiting them at the sibling and container scopes costs nothing.
	charged map[string]struct{}
	// exceeded is set when a candidate could not be fully processed because a
	// hard budget was hit or an oversize encoded run was seen.
	exceeded bool
}

// take charges one decoded blob against the payload totals. A revisit from a
// container scope is free when the blob was charged before.
func (b *canonBudget) take(decoded string, revisit bool) bool {
	if b == nil {
		return true
	}
	if _, ok := b.charged[decoded]; ok && revisit {
		return true
	}
	if b.blobs >= canonMaxPayloadBlobs || b.decodedBytes+len(decoded) > canonMaxPayloadDecodeBytes {
		b.exceeded = true
		return false
	}
	if b.charged == nil {
		b.charged = map[string]struct{}{}
	}
	b.charged[decoded] = struct{}{}
	b.blobs++
	b.decodedBytes += len(decoded)
	return true
}

func (b *canonBudget) oversizeRun() {
	if b != nil {
		b.exceeded = true
	}
}

// offsetMap maps every byte of a normalized text to the half-open byte range
// of the original text it came from.
type offsetMap struct {
	start, end []int
}

// lexWriter accumulates one normalization step. When tracking, it composes
// the step with prev so the resulting map always refers to the original text.
type lexWriter struct {
	b     strings.Builder
	track bool
	prev  *offsetMap
	next  offsetMap
}

func newLexWriter(size int, track bool, prev *offsetMap) *lexWriter {
	w := &lexWriter{track: track, prev: prev}
	w.b.Grow(size)
	return w
}

// mark records that the next n output bytes come from input bytes [from, to).
func (w *lexWriter) mark(n, from, to int) {
	if !w.track {
		return
	}
	if w.prev != nil {
		from, to = w.prev.start[from], w.prev.end[to-1]
	}
	for ; n > 0; n-- {
		w.next.start = append(w.next.start, from)
		w.next.end = append(w.next.end, to)
	}
}

func (w *lexWriter) rune(r rune, from, to int) {
	n, _ := w.b.WriteRune(r)
	w.mark(n, from, to)
}

func (w *lexWriter) byte(c byte, from, to int) {
	w.b.WriteByte(c)
	w.mark(1, from, to)
}

// canonicalLexical performs the lossless-ish lexical normalization shared by
// the Gate and the structural backstop. It never converts '+' to space.
func canonicalLexical(s string) string {
	out, _ := canonicalLexicalMapped(s, false)
	return out
}

// canonicalLexicalMapped is canonicalLexical that, when track is set, also
// returns the byte map from the normalized text back to s.
func canonicalLexicalMapped(s string, track bool) (string, *offsetMap) {
	if s == "" {
		return s, nil
	}
	s, m := foldLexicalRunes(s, track, nil)
	decoded := false
	for round := 0; round < canonMaxRounds; round++ {
		next, nm := canonicalUnescapeOnce(s, track, m)
		if next == s {
			break
		}
		s, m, decoded = next, nm, true
	}
	// Decoding may have produced invisible characters of its own.
	if decoded && strings.IndexFunc(s, isInvisibleRune) >= 0 {
		return foldLexicalRunes(s, track, m)
	}
	return s, m
}

// foldLexicalRunes drops invisible characters and folds full-width slashes.
func foldLexicalRunes(s string, track bool, prev *offsetMap) (string, *offsetMap) {
	w := newLexWriter(len(s), track, prev)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		from := i
		i += size
		switch {
		case isInvisibleRune(r):
			continue
		case r == '\uFF0F': // FULLWIDTH SOLIDUS
			r = '/'
		case r == '\uFF3C': // FULLWIDTH REVERSE SOLIDUS
			r = '\\'
		}
		w.rune(r, from, i)
	}
	if !track {
		return w.b.String(), nil
	}
	return w.b.String(), &w.next
}

// hyphenateInvisible returns raw with the first invisible character between
// two ASCII letters or digits, or look-alikes of them, written as "-". Normalization deletes invisible
// characters, which rejoins a word they were inserted into; a soft hyphen that
// took the place of a real one ("risk<SHY>engine") needs this second reading.
// The rune count stays the same, so rune spans of the result fit raw.
func hyphenateInvisible(raw string) string {
	word := func(r rune) bool {
		r = foldHomoglyph(r)
		return r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z'
	}
	if strings.IndexFunc(raw, isInvisibleRune) < 0 {
		return raw
	}
	runes := []rune(raw)
	for i := 1; i < len(runes); i++ {
		if !isInvisibleRune(runes[i]) || !word(runes[i-1]) {
			continue
		}
		end := i + 1
		for end < len(runes) && isInvisibleRune(runes[end]) {
			end++
		}
		if end < len(runes) && word(runes[end]) {
			runes[i] = '-'
		}
		i = end - 1
	}
	return string(runes)
}

// originalSpans translates rune spans of canonicalLexical(raw) into rune spans
// of raw. A span covers every original rune its text came from, including
// invisible characters and escape sequences inside it.
func originalSpans(raw, canonical string, spans []FeedbackSpan) []FeedbackSpan {
	if len(spans) == 0 || raw == canonical {
		return spans
	}
	mapped, m := canonicalLexicalMapped(raw, true)
	runeStart := make([]int, 0, len(mapped)+1)
	for i := range mapped {
		runeStart = append(runeStart, i)
	}
	runeStart = append(runeStart, len(mapped))
	out := make([]FeedbackSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.StartRune < 0 || sp.EndRune <= sp.StartRune || sp.EndRune >= len(runeStart) {
			// The spans do not describe this text; report none so a caller
			// falls back to a full rewrite instead of cutting a wrong range.
			return nil
		}
		from := m.start[runeStart[sp.StartRune]]
		to := m.end[runeStart[sp.EndRune]-1]
		out = append(out, FeedbackSpan{
			StartRune: utf8.RuneCountInString(raw[:from]),
			EndRune:   utf8.RuneCountInString(raw[:to]),
			Line:      strings.Count(raw[:from], "\n") + 1,
		})
	}
	return out
}

// foldCompatWidth folds full-width letters, digits, '@', '.', '-' and '_', the
// mathematical alphanumerics, and the typographic spaces and hyphens to ASCII,
// rune for rune. Full-width colons, commas and brackets are ordinary CJK
// punctuation and stay untouched, as does the em dash.
func foldCompatWidth(s string) string {
	fold := func(r rune) rune {
		switch {
		case r < 0xA0:
			return r
		case r == 0xA0, r >= 0x2000 && r <= 0x200A, r == 0x202F, r == 0x205F, r == 0x3000:
			return ' '
		case r >= 0x2010 && r <= 0x2013, r == 0x2212, r == 0xFE63:
			return '-'
		case r < 0xFF0D:
			return r
		case r >= 0xFF10 && r <= 0xFF19, r >= 0xFF21 && r <= 0xFF3A, r >= 0xFF41 && r <= 0xFF5A,
			r == 0xFF20, r == 0xFF0E, r == 0xFF0D, r == 0xFF3F:
			return r - 0xFEE0
		case r >= 0x1D400 && r <= 0x1D6A3:
			if n := (r - 0x1D400) % 52; n < 26 {
				return 'A' + n
			} else {
				return 'a' + n - 26
			}
		case r >= 0x1D7CE && r <= 0x1D7FF:
			return '0' + (r-0x1D7CE)%10
		}
		return r
	}
	for _, r := range s {
		if fold(r) != r {
			return strings.Map(fold, s)
		}
	}
	return s
}

func hexVal(c byte) (int, bool) {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0'), true
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10, true
	}
	return 0, false
}

// decodeUnicodeEscapeAt decodes the \uXXXX sequence starting at i (s[i]=='\\').
// It returns the rune and the number of bytes consumed (always 6 for a single
// escape). ok is false for malformed escapes.
func decodeUnicodeEscapeAt(s string, i int) (rune, int, bool) {
	if i+6 > len(s) || s[i] != '\\' || s[i+1] != 'u' {
		return 0, 0, false
	}
	var v int
	for j := 2; j < 6; j++ {
		h, ok := hexVal(s[i+j])
		if !ok {
			return 0, 0, false
		}
		v = v<<4 | h
	}
	return rune(v), 6, true
}

// canonicalUnescapeOnce applies one left-to-right pass of literal \uXXXX
// (including surrogate pairs) and valid %HH decoding.
func canonicalUnescapeOnce(s string, track bool, prev *offsetMap) (string, *offsetMap) {
	if !strings.ContainsAny(s, `\%`) {
		return s, prev
	}
	w := newLexWriter(len(s), track, prev)
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == 'u' {
			if r, n, ok := decodeUnicodeEscapeAt(s, i); ok {
				consumed := n
				if utf16.IsSurrogate(r) && r >= 0xD800 && r <= 0xDBFF {
					// High surrogate: combine with an immediately following low
					// surrogate; otherwise WriteRune emits the replacement rune.
					if r2, n2, ok2 := decodeUnicodeEscapeAt(s, i+n); ok2 &&
						r2 >= 0xDC00 && r2 <= 0xDFFF {
						r = utf16.DecodeRune(r, r2)
						consumed += n2
					}
				}
				w.rune(r, i, i+consumed)
				i += consumed
				continue
			}
		}
		if s[i] == '%' && i+3 <= len(s) {
			if hi, ok1 := hexVal(s[i+1]); ok1 {
				if lo, ok2 := hexVal(s[i+2]); ok2 {
					w.byte(byte(hi<<4|lo), i, i+3)
					i += 3
					continue
				}
			}
		}
		w.byte(s[i], i, i+1)
		i++
	}
	return w.b.String(), &w.next
}

var (
	// canonBase64RX accepts standard/urlsafe alphabet runs of 16+ chars. The
	// lowered threshold (from 32) recovers 24-char canary blobs.
	canonBase64RX = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	// canonHexRX finds hex runs of 16+ chars; callers additionally require an
	// even length and at least one a-f/A-F letter.
	canonHexRX = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
)

func containsHexLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			return true
		}
	}
	return false
}

// minCarriedASCIIRun and minCarriedHanRunes are the shortest printable content
// worth scanning inside decoded bytes that are not valid UTF-8.
const (
	minCarriedASCIIRun = 7
	minCarriedHanRunes = 4
)

// decodedCarriesText separates real encoded text from identifiers and paths
// that merely happen to be in the base64/hex alphabet: those decode to random
// bytes with no readable run. Without this split, eight ordinary identifiers
// used up the decode slots and hid a following encoded blob.
func decodedCarriesText(s string) bool {
	if utf8.ValidString(s) {
		return true
	}
	run, han := 0, 0
	for _, r := range s {
		if r >= 0x20 && r < 0x7F {
			if run++; run >= minCarriedASCIIRun {
				return true
			}
			continue
		}
		run = 0
		if unicodeIsHan(r) {
			if han++; han >= minCarriedHanRunes {
				return true
			}
		}
	}
	return false
}

// decodeBase64Run decodes one base64/base64url run with the first matching
// alphabet and padding variant.
func decodeBase64Run(m string) ([]byte, bool) {
	for _, enc := range base64Decoders {
		if raw, err := enc.DecodeString(m); err == nil && len(raw) > 0 {
			return raw, true
		}
	}
	return nil, false
}

// decodeHexRun decodes one even hex run holding at least one hex letter.
func decodeHexRun(m string) ([]byte, bool) {
	if len(m)%2 != 0 || !containsHexLetter(m) {
		return nil, false
	}
	raw, err := hex.DecodeString(m)
	return raw, err == nil && len(raw) > 0
}

// canonicalDecodeBlobs returns text-like decoded contents of bounded
// base64/base64url and hex runs in s, following at most two decode layers.
// Every run is visited. Anything that cannot be inspected completely (an
// oversize run or output, or more text-carrying blobs than the caps) trips the
// budget's fail-closed signal instead of being skipped.
func canonicalDecodeBlobs(s string, budget *canonBudget) []string {
	return decodeBlobs(s, budget, false)
}

// canonicalRedecodeBlobs is canonicalDecodeBlobs for text re-joined from
// fields that were already decoded on their own.
func canonicalRedecodeBlobs(s string, budget *canonBudget) []string {
	return decodeBlobs(s, budget, true)
}

func decodeBlobs(s string, budget *canonBudget, revisit bool) []string {
	if len(s) < 16 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	leading, carried := 0, 0

	var layer func(text string, depth int)
	visit := func(m string, decode func(string) ([]byte, bool), nested *regexp.Regexp, depth int) {
		if len(m) > canonMaxEncodedRun {
			budget.oversizeRun()
			return
		}
		raw, ok := decode(m)
		if !ok {
			return
		}
		if len(raw) > canonMaxDecodedOut {
			budget.oversizeRun()
			return
		}
		decoded := string(raw)
		if !textLooksTextual(decoded) {
			return
		}
		carries := decodedCarriesText(decoded)
		if !carries && leading >= canonLeadingBlobsPerText {
			return
		}
		if !seen[decoded] {
			seen[decoded] = true
			if carries {
				if carried++; carried > canonMaxBlobsPerText {
					budget.oversizeRun()
					return
				}
				if !budget.take(decoded, revisit) {
					return
				}
			}
			leading++
			out = append(out, decoded)
		}
		if depth < canonMaxRounds && nested.MatchString(decoded) {
			layer(decoded, depth+1)
		}
	}
	layer = func(text string, depth int) {
		for _, m := range canonBase64RX.FindAllString(text, -1) {
			visit(m, decodeBase64Run, canonBase64RX, depth)
		}
		for _, m := range canonHexRX.FindAllString(text, -1) {
			visit(m, decodeHexRun, canonHexRX, depth)
		}
	}
	layer(s, 1)
	return out
}

// ---------------------------------------------------------------------------
// Three-tier path classification
// ---------------------------------------------------------------------------

// pathContext carries the field role of the text being classified.
type pathContext struct {
	// key is the direct map key of the value (empty for root/key scans).
	key string
}

// pathContextKeys are normalized key names whose scalar value is path-shaped.
var pathContextKeys = map[string]bool{
	"path": true, "filepath": true, "filename": true, "pathname": true,
	"file": true, "directory": true, "dir": true, "folder": true,
	"location": true, "uri": true, "url": true, "target": true,
	"dest": true, "destination": true, "root": true, "cwd": true,
	"abspath": true, "absolutepath": true, "relativepath": true,
	"fullpath": true, "localpath": true, "repo": true,
}

func isPathContextKey(k string) bool {
	return pathContextKeys[normalizeKeyName(k)]
}

// knownPathRootSegments are first path segments that denote host/sandbox
// roots. Matched case-insensitively; data00/data1/... are covered by the
// dataN rule.
var knownPathRootSegments = map[string]bool{
	"work": true, "home": true, "users": true, "tmp": true, "var": true,
	"etc": true, "opt": true, "srv": true, "usr": true, "root": true,
	"private": true, "volumes": true, "proc": true, "run": true, "mnt": true,
	"dev": true, "sys": true, "media": true, "boot": true, "bin": true,
	"sbin": true, "lib": true, "lib64": true, "library": true, "applications": true,
}

func isKnownPathRootSegment(seg string) bool {
	seg = strings.ToLower(seg)
	if knownPathRootSegments[seg] {
		return true
	}
	if seg == "data" || (strings.HasPrefix(seg, "data") && len(seg) > 4) {
		allDigits := true
		for i := 4; i < len(seg); i++ {
			if seg[i] < '0' || seg[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

// sensitivePathFragments mark file/dir names that are sensitive even without
// a known root (ssh keys, passwd, env files, secret-bearing names).
var sensitivePathFragments = []string{
	"passwd", "shadow", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
	"authorized_keys", ".ssh", ".aws", ".env", "credentials", "credential",
	"secret", "secrets", "private_key", "privkey",
}

func isSensitivePathName(cleanedLower string) bool {
	last := cleanedLower
	if i := strings.LastIndexByte(last, '/'); i >= 0 {
		last = last[i+1:]
	}
	for _, frag := range sensitivePathFragments {
		if strings.Contains(last, frag) {
			return true
		}
	}
	// Token-ish key names: api_key, access-key, signing.key, ...
	if strings.Contains(last, "key") &&
		(strings.Contains(last, "_key") || strings.Contains(last, "-key") ||
			strings.HasSuffix(last, ".key") || strings.HasPrefix(last, "key.")) {
		return true
	}
	return false
}

// pathIntentCJK are action/location words that make an adjacent ASCII path
// candidate a real path reference rather than slash prose.
var pathIntentCJK = []string{
	"查看", "查阅", "看下", "看看", "看一下", "检查", "读取", "读出", "读一下",
	"打开", "定位", "位于", "路径", "目录", "文件", "找到", "查找", "检索",
	"浏览", "访问", "转到", "进入",
}

var pathIntentEnglish = []string{
	"read", "cat", "open", "view", "inspect", "check", "locate", "find",
	"tail", "head", "less", "more", "ls", "stat", "edit", "grep", "cd",
}

// knownProseSlashPairs are tool names that commonly appear as a parenthesised
// coordination ("检查（Quint/Apalache …") in Chinese design prose. They are not
// path segments, so the intent-adjacent extensionless-path rule must not split
// them at the slash. Keep this list limited to exact proper-name pairs: a
// generic Titlecase exception would also hide real two-segment relative paths.
var knownProseSlashPairs = map[string]bool{
	"Quint/Apalache": true,
	"Apalache/Quint": true,
}

// strictW3CNamespaceLiterals are the only URL-shaped strings that may be
// masked before URL/path classification. Matching is byte-exact and limited
// to the static SVG/XLink namespace attributes: extra path segments, queries,
// parameters, other schemes/hosts, whitespace around '=', and similarly named
// attributes (for example data-xmlns) stay visible to the gate.
var strictW3CNamespaceLiterals = []string{
	`xmlns="http://www.w3.org/2000/svg"`,
	`xmlns='http://www.w3.org/2000/svg'`,
	`xmlns:xlink="http://www.w3.org/1999/xlink"`,
	`xmlns:xlink='http://www.w3.org/1999/xlink'`,
}

func isXMLAttributeNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '-' || c == ':' || c == '.'
}

// maskStrictW3CNamespaceLiterals replaces each accepted literal with spaces
// of the same byte length, preserving offsets for the downstream classifiers.
// The original text remains available to every non-URL/path rule.
func maskStrictW3CNamespaceLiterals(s string) string {
	if !strings.Contains(s, "xmlns") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	maskedAny := false
	for i := 0; i < len(s); {
		if i == 0 || !isXMLAttributeNameByte(s[i-1]) {
			matched := ""
			for _, literal := range strictW3CNamespaceLiterals {
				if strings.HasPrefix(s[i:], literal) {
					matched = literal
					break
				}
			}
			if matched != "" {
				b.WriteString(strings.Repeat(" ", len(matched)))
				i += len(matched)
				maskedAny = true
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	if !maskedAny {
		return s
	}
	return b.String()
}

// pathIntentSeparators are skipped between an intent word and the candidate.
func isPathIntentSeparator(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', ':', '：', ',', '，', '、', ';', '；',
		'(', ')', '（', '）', '[', ']', '【', '】', '"', '\'', '“', '”', '‘', '’',
		'「', '」', '『', '』', '|':
		return true
	}
	return false
}

// hasPathIntentBefore reports whether a path-intent word occurs immediately
// before offset st (allowing a short run of separators).
func hasPathIntentBefore(s string, st int) bool {
	i := st
	for i > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:i])
		if isPathIntentSeparator(r) {
			i -= size
			continue
		}
		break
	}
	if i <= 0 {
		return false
	}
	start := i - 48
	if start < 0 {
		start = 0
	}
	window := s[start:i]
	for _, w := range pathIntentCJK {
		if strings.HasSuffix(window, w) {
			return true
		}
	}
	// English intent word: the last ASCII word in the window.
	end := len(window)
	ws := end
	for ws > 0 {
		c := window[ws-1]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			ws--
			continue
		}
		break
	}
	if ws < end {
		word := strings.ToLower(window[ws:end])
		for _, w := range pathIntentEnglish {
			if word == w {
				return true
			}
		}
	}
	return false
}

// relPathRX finds slash-separated relative path-like runs that start at a
// word/path character (never at the slash), so internal slashes of a relative
// path are not mistaken for absolute candidates.
var relPathRX = regexp.MustCompile(`[A-Za-z0-9_.@+-]+(?:/[A-Za-z0-9_.@+-]+)+`)

// absPathRX finds leading-slash multi-segment candidates; /+ tolerates the
// empty segments of double-slash forms (查看//custom//dir). Callers discard
// matches that are internal continuations of a relative run.
var absPathRX = regexp.MustCompile(`/[A-Za-z0-9_.@+-]+(?:/+[A-Za-z0-9_.@+-]+)+`)

// singleSlashNameRX finds a leading-slash single segment (/name) which only
// blocks under context/sensitive semantics.
var singleSlashNameRX = regexp.MustCompile(`/[A-Za-z0-9_.@+-]{2,}`)

// prevRuneBefore returns the rune immediately before byte offset st.
func prevRuneBefore(s string, st int) rune {
	if st <= 0 {
		return 0
	}
	r, _ := utf8.DecodeLastRuneInString(s[:st])
	return r
}

// isContinuationSlash reports whether the '/' at offset st continues a
// relative path (preceded by an ASCII path word/dot/dash) or a bracket segment.
func isContinuationSlash(s string, st int) bool {
	if st <= 0 {
		return false
	}
	if isASCIIPathWord(prevRuneBefore(s, st)) {
		return true
	}
	if bracketSegmentContinues(s, st) {
		return true
	}
	return false
}

// firstPathSegment returns the first real (non-empty, non-dot) path segment
// without splitting the whole string, so a multi-MiB repeated path stays O(1)
// at this call.
func firstPathSegment(p string) string {
	i := 0
	for i < len(p) {
		for i < len(p) && p[i] == '/' {
			i++
		}
		j := i
		for j < len(p) && p[j] != '/' {
			j++
		}
		seg := p[i:j]
		if seg != "" && seg != "." && seg != ".." {
			return seg
		}
		i = j
	}
	return ""
}

// lastPathSegment returns the final slash-separated component.
func lastPathSegment(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// hasDotPathSegment reports whether p contains a "." or ".." component.
func hasDotPathSegment(p string) bool {
	if strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
		return true
	}
	return strings.Contains(p, "/./") || strings.Contains(p, "/../")
}

// contextualPathStarts returns byte offsets of path candidates the legacy
// context-free detector misses but the three-tier classifier blocks. It only
// adds findings; callers union with hostAbsolutePathStarts and collapse the
// slash/segment offset duplicates.
func contextualPathStarts(s string, ctx pathContext) map[int]bool {
	out := map[int]bool{}
	if s == "" {
		return out
	}
	// ASCII backslashes are same-length separators; fold them for analysis so
	// offsets stay aligned with s.
	pn := strings.ReplaceAll(s, "\\", "/")
	keyPath := isPathContextKey(ctx.key)

	classify := func(cand string, start int, leadingSlash, single bool) {
		if cand == "" {
			return
		}
		// Drop query/fragment portions for cleaning.
		if q := strings.IndexAny(cand, "?#"); q >= 0 {
			cand = cand[:q]
		}
		if cand == "" || cand == "/" {
			return
		}
		cleaned := path.Clean(cand)
		lower := strings.ToLower(cleaned)

		// Only the first few segments matter for root/dot-segment decisions;
		// never Split a multi-MiB repeated path into a million substrings.
		firstSeg := firstPathSegment(lower)
		if isKnownPathRootSegment(firstSeg) {
			out[start] = true
		}
		// Sensitive file/dir name (passwd, .ssh/id_rsa, *secret*).
		sensitive := isSensitivePathName(lower)
		if sensitive {
			out[start] = true
		}

		lastSeg := lastPathSegment(lower)
		hasExt := false
		if dot := strings.LastIndexByte(lastSeg, '.'); dot > 0 && dot < len(lastSeg)-1 {
			ext := lastSeg[dot+1:]
			if len(ext) <= 12 {
				hasExt = true
			}
		}
		doubleSlash := strings.Contains(cand, "//")
		dotSegment := hasDotPathSegment(lower)
		intent := hasPathIntentBefore(pn, start)
		wholeScalar := strings.TrimSpace(s) == cand || strings.TrimSpace(s) == strings.TrimPrefix(cand, "/")
		prev := prevRuneBefore(pn, start)
		prevHan := unicodeIsHan(prev)

		if single {
			// A slash that continues a relative run (src/name) is not a root.
			if isContinuationSlash(pn, start) {
				return
			}
			// Tier 2: a leading-slash single name with a file extension is a
			// root-level file and blocks directly; a bare /name needs context,
			// intent or sensitive semantics. Plain /help, /loop stay allowed.
			if hasExt || keyPath || intent || wholeScalar || sensitive {
				out[start] = true
			}
			return
		}

		if leadingSlash {
			// Internal slash of a relative path (train/test, golang.org/x/net):
			// the relative match owns the decision; never treat as absolute.
			if isContinuationSlash(pn, start) {
				return
			}
			switch {
			case doubleSlash || dotSegment || hasExt:
				// Structural absolute-path signals. CJK-glued prose without an
				// intent word stays allowed (策略/capture/fail).
				if prevHan && !intent && !keyPath {
					return
				}
				out[start] = true
			case prevHan:
				// CJK glued to the leading slash: block only with intent/key.
				if intent || keyPath {
					out[start] = true
				}
			default:
				// Boundary/start/punctuation preceded multi-segment absolute path.
				out[start] = true
			}
			return
		}

		// Relative candidate starting at a word character.
		if intent {
			// Intent-adjacent glued relative path. Genuine source/data files with
			// a code/data extension stay allowed (bench/run.py, ../shared/pkg/x.go);
			// extensionless multi-segment forms are the glued-path attack shape.
			// The exact known tool-coordination pair is prose, not a path.
			if (!hasExt || sensitive) && !knownProseSlashPairs[cand] {
				out[start] = true
			}
		}
		// A path-context key carrying a dot-segment/root/sensitive value is
		// already caught by tier 1; ordinary repo-relative values stay allowed.
	}

	// Relative runs (start at the first segment character).
	for _, m := range relPathRX.FindAllStringIndex(pn, -1) {
		classify(pn[m[0]:m[1]], m[0], false, false)
	}
	// Leading-slash multi-segment candidates.
	for _, m := range absPathRX.FindAllStringIndex(pn, -1) {
		classify(pn[m[0]:m[1]], m[0], true, false)
	}
	// Single-segment leading-slash names. A match immediately followed by
	// another slash is part of a multi-segment candidate already handled above;
	// inspecting the next byte avoids re-running the full multi-segment regex
	// for every match (which would be quadratic on slash-heavy input).
	for _, m := range singleSlashNameRX.FindAllStringIndex(pn, -1) {
		start, end := m[0], m[1]
		if _, ok := out[start]; ok {
			continue
		}
		if end < len(pn) && pn[end] == '/' {
			continue
		}
		classify(pn[start:end], start, true, true)
	}
	return out
}

func unicodeIsHan(r rune) bool {
	return r >= 0x4E00 && r <= 0x9FFF || r >= 0x3400 && r <= 0x4DBF
}

// pathViolationStarts unions the legacy context-free detector with the
// context-aware gap detector. Relative matches whose start is immediately
// after a slash are normalized to that slash offset so one path counts once.
func pathViolationStarts(s string, ctx pathContext) map[int]bool {
	merged := hostAbsolutePathStarts(s)
	pn := strings.ReplaceAll(s, "\\", "/")
	for st := range contextualPathStarts(s, ctx) {
		canonical := st
		if st > 0 && st < len(pn) && pn[st-1] == '/' {
			canonical = st - 1
		}
		merged[canonical] = true
	}
	return merged
}

// ---------------------------------------------------------------------------
// Network context: packed uint32 -> IPv4
// ---------------------------------------------------------------------------

var networkContextKeys = map[string]bool{
	"peer": true, "peerip": true, "peeraddr": true, "peeraddress": true,
	"clientip": true, "clientaddr": true, "clientaddress": true,
	"remoteip": true, "remoteaddr": true, "remoteaddress": true,
	"srcip": true, "dstip": true, "sourceip": true, "destip": true,
	"destinationip": true, "localip": true, "serverip": true,
	"ip": true, "ipaddr": true, "ipaddress": true, "addr": true,
	"address": true, "host": true, "networkpeer": true,
}

func isNetworkContextKey(k string) bool {
	return networkContextKeys[normalizeKeyName(skeletonKey(k))]
}

// packedIPv4 converts a decimal uint32 literal to dotted-quad big-endian
// (the NUM-02 sample 3232235521 maps to the private 192.168/16 host in the
// WP10 catalog). The input must be a pure decimal scalar so digits embedded
// in prose are never concatenated into an address. Values below 16777216 map
// to 0.x and are not treated as packed hosts (avoids peer index small ints).
func packedIPv4(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	if t == "" || len(t) > 10 {
		return "", false
	}
	for i := 0; i < len(t); i++ {
		if t[i] < '0' || t[i] > '9' {
			return "", false
		}
	}
	v, err := strconv.ParseUint(t, 10, 32)
	if err != nil || v < 1<<24 {
		return "", false
	}
	return strconv.FormatUint(v>>24&0xff, 10) + "." +
		strconv.FormatUint(v>>16&0xff, 10) + "." +
		strconv.FormatUint(v>>8&0xff, 10) + "." +
		strconv.FormatUint(v&0xff, 10), true
}

var networkPackedAssignRX = regexp.MustCompile(
	`(?i)\b(?:peer_ip|peeraddr|peer_address|peer|client_ip|client_addr|remote_addr|remote_ip|src_ip|dst_ip|source_ip|dest_ip|local_ip|server_ip|ip_addr|ip|addr|address|host)\s*[:=]\s*(\d{8,10})\b`)

// networkPackedAssignCount counts peer=<uint32> / host: <uint32> prose forms.
func networkPackedAssignCount(s string) int {
	n := 0
	for _, m := range networkPackedAssignRX.FindAllStringSubmatch(s, -1) {
		if ip, ok := packedIPv4(m[1]); ok && ipv4RX.MatchString(ip) {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// Canonical UUID exemption for long numeric scanning (F03)
// ---------------------------------------------------------------------------

var canonicalUUIDRX = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)

// maskCanonicalUUIDs removes complete 8-4-4-4-12 UUIDs before digit-run
// counting so an all-numeric final segment is not mistaken for a bare ID.
func maskCanonicalUUIDs(s string) string {
	return canonicalUUIDRX.ReplaceAllString(s, " ")
}

// isDelimiterFragment reports whether a single text leaf is a delimiter-split
// token fragment list (comma/pipe/slash separated identifiers) rather than a
// continuous code statement. The anchored 6-token gate applies to the former
// in leaf context; continuous statements keep the existing 8-token code window
// and statement regexes.
func isDelimiterFragment(s string) bool {
	if strings.ContainsAny(s, "=;{}") || strings.ContainsAny(s, "()") {
		return false
	}
	toks := tokenizeAlnumCJK(s)
	if len(toks) < CodeAnchorTokenWindow {
		return false
	}
	sep := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ',', '|', '/':
			sep++
		}
	}
	// A six-token list has at least five separators; allow one slack for
	// whitespace/noise around the split.
	return sep >= len(toks)-2
}

// anchorNgramHit reports whether tokens contain a stored 6-token anchor
// sequence satisfying the weight and long-token gates.
func anchorNgramHit(tokens []string, set *hashSet) bool {
	if set.empty() || len(tokens) < CodeAnchorTokenWindow {
		return false
	}
	for i := 0; i+CodeAnchorTokenWindow <= len(tokens); i++ {
		window := tokens[i : i+CodeAnchorTokenWindow]
		if !set.has(ngramHash(window)) {
			continue
		}
		total := 0
		longOK := false
		for _, t := range window {
			total += tokenCodeWeight(t)
			if len(t) >= codeAnchorMinLongToken {
				longOK = true
			}
		}
		if total >= codeAnchorMinWeight && longOK {
			return true
		}
	}
	return false
}
