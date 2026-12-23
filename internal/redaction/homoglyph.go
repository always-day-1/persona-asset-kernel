package redaction

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// homoglyph.go folds letters of other scripts that look like Latin ones, so a
// Cyrillic "е" inside an address, a key or a source identifier does not hide
// it. The folded text is an additional reading: the text as written is always
// scanned too, because folding can also glue a letter onto a token and take
// away the word boundary a rule needs.

// homoglyphPairs lists letters of other scripts and the Latin letters they look
// like, position by position. Lowercase Cyrillic letters that only resemble a
// Latin capital are included, because fingerprints ignore case.
var homoglyphPairs = [][2]string{
	// Cyrillic
	{"авсԁеһіјкӏмнорԛѕтԝхуүѵ", "abcdehijklmhopqstwxyyv"},
	{"АВСԀЕҺІЈКӀМНОРԚЅТԜХУҮѴ", "ABCDEHIJKLMHOPQSTWXYYV"},
	// Greek; the micro sign and mu stay, they are units.
	{"αεικνορτυχ", "aeikvoptux"},
	{"ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ABEZHIKMNOPTYX"},
	// Armenian
	{"հոսօԼՕՍ", "hnuoLOU"},
}

// latinVariantPairs lists Latin letters that are read as another one, such as
// the Turkish dotless i. They belong to no other script and ordinary words
// contain them, so they are folded for the content rules and never count as a
// disguise.
var latinVariantPairs = [][2]string{{"ıȷɑɡ", "ijag"}}

const (
	homoglyphMin = 0x0100
	homoglyphMax = 0x0590
)

var homoglyphs = func() (table [homoglyphMax - homoglyphMin]byte) {
	for _, pair := range slices.Concat(homoglyphPairs, latinVariantPairs) {
		i := 0
		for _, r := range pair[0] {
			table[r-homoglyphMin] = pair[1][i]
			i++
		}
	}
	return table
}()

func foldHomoglyph(r rune) rune {
	if r >= homoglyphMin && r < homoglyphMax && homoglyphs[r-homoglyphMin] != 0 {
		return rune(homoglyphs[r-homoglyphMin])
	}
	return r
}

// foldHomoglyphs replaces look-alikes rune for rune, so rune positions in the
// result are positions in s.
func foldHomoglyphs(s string) string {
	for i := 0; i < len(s); i++ {
		// Lead bytes of U+0100..U+05BF. They never occur inside other
		// characters, so CJK and ASCII text is settled here.
		if s[i] >= 0xC4 && s[i] <= 0xD6 {
			return strings.Map(foldHomoglyph, s)
		}
	}
	return s
}

// foldedReadings returns the readings of a normalized text that differ from it:
// width and style folded, then look-alikes folded as well. All are rune for
// rune.
func foldedReadings(s string) []string {
	var out []string
	width := foldCompatWidth(s)
	if width != s {
		out = append(out, width)
	}
	if skeleton := foldHomoglyphs(width); skeleton != width {
		out = append(out, skeleton)
	}
	return out
}

// skeletonText is the most folded reading of a raw text.
func skeletonText(s string) string {
	return foldHomoglyphs(foldCompatWidth(canonicalLexical(s)))
}

// skeletonKey folds a field name for the checks that refuse by name. Checks
// that exempt by name must keep reading the name as written.
func skeletonKey(k string) string { return foldHomoglyphs(foldCompatWidth(k)) }

// skeletonParts returns the skeletons of already folded parts, or nil when
// they hold no look-alike.
func skeletonParts(parts []string) []string {
	var out []string
	for i, p := range parts {
		if s := foldHomoglyphs(p); s != p {
			if out == nil {
				out = append([]string(nil), parts...)
			}
			out[i] = s
		}
	}
	return out
}

// hidesASCII reports whether s holds letters written in another script or cut
// by invisible characters.
func hidesASCII(s string) bool {
	return strings.IndexFunc(s, isInvisibleRune) >= 0 || foldHomoglyphs(foldCompatWidth(s)) != s
}

// skeletonContainer returns the skeleton of a container whose fragments hold
// hidden ASCII, for the fingerprint windows that run across its fragments.
func skeletonContainer(arr arrayContainer) (arrayContainer, bool) {
	if !hidesASCII(arr.joined) {
		return arr, false
	}
	parts := make([]string, len(arr.parts))
	for i, p := range arr.parts {
		parts[i] = skeletonText(p)
	}
	out := arrayContainer{path: arr.path, joined: strings.Join(parts, " "), parts: parts}
	out.leading = strings.Join(boundReconParts(parts), " ")
	return out, true
}

// decodeReadings recovers encoded blobs from a raw text. The skeleton is tried
// besides the plain reading, not instead of it: a look-alike glued behind an
// intact blob would otherwise spoil it.
func decodeReadings(raw string, budget *canonBudget, decode func(string, *canonBudget) []string) []string {
	s := foldCompatWidth(canonicalLexical(raw))
	out := decode(s, budget)
	if skeleton := foldHomoglyphs(s); skeleton != s {
		for _, text := range canonicalRedecodeBlobs(skeleton, budget) {
			if !slices.Contains(out, text) {
				out = append(out, text)
			}
		}
	}
	return out
}

const (
	mixedScriptRule = "MIXED_SCRIPT_IDENTIFIER_DENIED"
	mixedScriptHint = "Words in this field mix Latin letters with look-alike Cyrillic letters; describe the element by its role instead of spelling its name."
	// mixedScriptMinLetters keeps short units and abbreviations out.
	mixedScriptMinLetters = 4
)

// mixedScriptWords returns the words that mix ASCII letters with Cyrillic
// look-alikes of them, such as "\u0430mountCents". Fingerprints only see an
// excerpt in its original order; the disguise is refused for itself, since no
// language spells words this way. Greek letters ("\u03b1Rate") and Latin letters
// outside ASCII ("P\u0131nar") are ordinary in formulas and names: they are
// folded for the content rules, but do not make a word suspicious. A look-alike
// must stand in front of an ASCII letter: a Russian ending glued to an acronym
// only follows it. The spans let a repair cut the words out like any other
// located finding.
func mixedScriptWords(s string) []FeedbackSpan {
	if foldHomoglyphs(s) == s {
		return nil
	}
	var out []FeedbackSpan
	runes := []rune(s)
	line := 1
	for i := 0; i < len(runes); i++ {
		if !mixedScriptWordRune(runes[i]) {
			if runes[i] == '\n' {
				line++
			}
			continue
		}
		start, letters := i, 0
		russian, disguised, previous := false, false, false
		for ; i < len(runes) && mixedScriptWordRune(runes[i]); i++ {
			r := runes[i]
			switch {
			case unicode.Is(unicode.Cyrillic, r):
				if foldHomoglyph(r) == r {
					russian = true
				}
				previous = true
				letters++
			case r < utf8.RuneSelf && unicode.IsLetter(r):
				disguised = disguised || previous
				previous = false
				letters++
			}
		}
		if disguised && !russian && letters >= mixedScriptMinLetters {
			out = append(out, FeedbackSpan{StartRune: start, EndRune: i, Line: line})
		}
		i--
	}
	return out
}

// mixedScriptWordRune reports whether r continues a word: letters of the
// alphabets above, digits and the underscore. Han characters, kana and other
// scripts written without spaces end it.
func mixedScriptWordRune(r rune) bool {
	return r == '_' || unicode.IsDigit(r) || unicode.In(r, unicode.Latin, unicode.Cyrillic, unicode.Greek)
}

// keepGreekInitials returns the folded reading of written with the Greek
// letters that open a word put back. There they are symbols, so a constant
// named "\u03b1Limit" is no more code than one named "\u03b2Limit", which has no
// Latin twin. Both texts have the same runes in the same places.
func keepGreekInitials(folded, written string) string {
	if folded == written {
		return folded
	}
	out, from := []rune(folded), []rune(written)
	for i, r := range from {
		if unicode.Is(unicode.Greek, r) && (i == 0 || !mixedScriptWordRune(from[i-1])) {
			out[i] = r
		}
	}
	return string(out)
}
