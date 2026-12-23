package redaction

import (
	"regexp"
	"slices"
	"strings"
)

// recon_seams.go tells a split value from two complete fields that merely sit
// next to each other. A reconstruction joins its fragments without a separator,
// so "pkg/store.go" followed by "shard_key" reads "pkg/store.goshard_key", a
// file name that looks sensitive, and "... in the same package." followed by
// "scripts/run.go" reads like a package declaration. No single field carries
// the match, and a rewriter cannot remove it: the path is a locked anchor.
//
// A path or inline-code match on a joined text therefore counts only when it
// survives opening the natural seams with a space. A seam is natural when what
// stands on one side is complete by itself and nothing about the match depends
// on the two sides touching. Every doubtful seam stays closed.

// seamText is a joined text in every reading the rules inspect, with its
// natural seams opened.
type seamText struct {
	path []string // seams next to a complete relative file path opened
	code []string // seams behind a prose sentence opened
}

// openSeams opens the natural seams of parts, whose plain join is compact. ok
// is false when the parts cannot be judged one by one, because an escape
// sequence spans two of them. An invisible character reads as nothing, as in
// the join, and inside a part also as the hyphen it may stand for.
func openSeams(parts []string, compact string, rel *relPathIndex) (seamText, bool) {
	if len(parts) < 2 {
		return seamText{}, false
	}
	plain := mapParts(parts, canonicalLexical)
	if strings.Join(plain, "") != canonicalLexical(compact) {
		return seamText{}, false
	}
	written := [][]string{plain}
	if strings.IndexFunc(compact, isInvisibleRune) >= 0 {
		written = append(written, mapParts(mapParts(parts, hyphenateInvisible), canonicalLexical))
	}
	var out seamText
	for _, plain := range written {
		width := mapParts(plain, foldCompatWidth)
		for _, reading := range [][]string{plain, width, mapParts(width, foldHomoglyphs)} {
			out.path = append(out.path, joinSeams(reading, func(s seam) bool { return s.naturalForPaths(rel) }))
			out.code = append(out.code, joinSeams(reading, seam.naturalForCode))
		}
	}
	return out, true
}

func mapParts(parts []string, fold func(string) string) []string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = fold(p)
	}
	return out
}

// seam is the place where two parts touch: left is the text so far, next the
// part that follows and rest everything from there on.
type seam struct {
	left, next, rest string
}

// joinSeams joins parts, putting a space into every natural seam.
func joinSeams(parts []string, natural func(seam) bool) string {
	rest := strings.Join(parts, "")
	var b strings.Builder
	for _, p := range parts {
		if b.Len() > 0 && p != "" && natural(seam{left: b.String(), next: p, rest: rest}) {
			b.WriteByte(' ')
		}
		b.WriteString(p)
		rest = rest[len(p):]
	}
	return b.String()
}

// naturalForPaths reports whether a complete relative file path ends or starts
// at the seam. What makes a path a host path is its beginning, so text behind
// a complete relative path cannot turn it into one, and neither can a word in
// front of it unless the two spell a root directory. A path that carries on
// behind the seam, or a sensitive name split by it, keeps it closed.
func (s seam) naturalForPaths(rel *relPathIndex) bool {
	l, r := trailingPathToken(s.left), leadingPathToken(s.rest)
	if l == "" || r == "" || strings.IndexByte("/~", l[0]) >= 0 || l[len(l)-1] == '/' || strings.Contains(l, "//") {
		return false
	}
	tail, _, deeper := strings.Cut(r, "/")
	first := leadingPathToken(s.next)
	startsFile := completeRelFile(first, rel) && !strings.Contains(r[len(first):], "/")
	if !strings.Contains(l, "/") {
		return startsFile && !isKnownPathRootSegment(l+tail)
	}
	return completeRelFile(l, rel) && strings.IndexByte("/_-.@+~", r[0]) < 0 && (startsFile || !deeper) &&
		!splitsSensitiveName(lastPathSegment(l), tail)
}

// maxSeamName bounds the name whose prefixes splitsSensitiveName tries.
const maxSeamName = 256

// splitsSensitiveName reports whether head and tail, or a leading piece of
// tail, form a sensitive file name that neither carries alone. A tail with an
// extension is the rest of a file name rather than a symbol.
func splitsSensitiveName(head, tail string) bool {
	if sensitiveSeamName(head) {
		return false
	}
	if len(tail) > maxSeamName {
		return true
	}
	for i := 1; i <= len(tail); i++ {
		if sensitiveSeamName(head+tail[:i]) && (!sensitiveSeamName(tail[:i]) || strings.Contains(tail, ".")) {
			return true
		}
	}
	return false
}

func sensitiveSeamName(name string) bool { return isSensitivePathName(strings.ToLower(name)) }

// completeRelFile reports whether token is a relative path that names a whole
// file: a registered one, or one with a well-known extension.
func completeRelFile(token string, rel *relPathIndex) bool {
	token = strings.TrimSuffix(token, ".")
	if !strings.Contains(token, "/") || token[0] == '/' {
		return false
	}
	if rel != nil && rel.isExact(token) {
		return true
	}
	name := lastPathSegment(token)
	dot := strings.LastIndexByte(name, '.')
	return dot > 0 && knownFileExtensions[strings.ToLower(name[dot+1:])]
}

func trailingPathToken(s string) string {
	i := len(s)
	for i > 0 && isHostPathTokenByte(s[i-1]) {
		i--
	}
	return strings.ReplaceAll(s[i:], `\`, "/")
}

func leadingPathToken(s string) string {
	i := 0
	for i < len(s) && isHostPathTokenByte(s[i]) {
		i++
	}
	return strings.ReplaceAll(s[:i], `\`, "/")
}

// seamClauseWords is the fewest words that make a clause prose. A statement cut
// in two is shorter, starts with its keyword or holds code punctuation.
const seamClauseWords = 4

var (
	seamClauseStartRX = regexp.MustCompile(`[.,;:!?]\s|[，。；：！？\n]`)
	// seamPackageRootRX matches the first label of a package name cut behind
	// its dot, which a sentence about "the same package." does not end in.
	seamPackageRootRX = regexp.MustCompile(`\bpackage\s+(?:com|org|net|io|edu|gov|cn|me|dev)\.$`)
	// seamCodeTailRX matches text that carries on a dotted name: a call, a
	// statement end, a further label or a plain lowercase word.
	seamCodeTailRX = regexp.MustCompile(`^\w+(?:\.\w+)*\s*[(;]|^\w+\.[a-z_]|^[a-z]+(?:[^\w/]|$)`)
)

// naturalForCode reports whether the seam follows a finished sentence of prose
// and the text behind it does not carry on a dotted name.
func (s seam) naturalForCode() bool {
	clause := s.left
	if starts := seamClauseStartRX.FindAllStringIndex(clause, -1); len(starts) > 0 {
		clause = clause[starts[len(starts)-1][1]:]
	}
	words := strings.Fields(clause)
	return strings.HasSuffix(clause, ".") && len(words) >= seamClauseWords && words[0] != "package" &&
		!strings.ContainsAny(clause, "={}();") &&
		!seamPackageRootRX.MatchString(clause) &&
		!seamCodeTailRX.MatchString(s.rest) && !seamCodeTailRX.MatchString(s.next)
}

// seamPathHit reports whether a path rule still matches the opened text, and
// whether only the legacy slash rule does.
func seamPathHit(texts []string, key string, rel *relPathIndex) (host, legacy bool) {
	for _, s := range texts {
		s = maskStrictW3CNamespaceLiterals(s)
		legacy = legacy || legacyAbsPathRX.MatchString(s)
		if rel != nil {
			s = rel.maskText(s)
		}
		if len(pathViolationStarts(s, pathContext{key: key})) > 0 {
			return true, false
		}
	}
	return false, legacy
}

func seamCodeHit(texts []string) bool {
	return slices.ContainsFunc(texts, func(s string) bool { return inlineCodeCount(s) > 0 })
}

// CredentialPlaceholder is the value a repair stores under a credential field
// name; every credential rule accepts it.
const CredentialPlaceholder = "[redacted]"

// credentialKeyHint names the only repair that works: the rule reads the field
// name, so any other text under it is refused again.
const credentialKeyHint = `Set this field to exactly "[redacted]"; its name marks a credential, so any other text under it is refused. Describe how the credential is handled in a differently named field.`
