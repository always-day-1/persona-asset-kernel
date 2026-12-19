package redaction

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// FeedbackSpan is a sanitized rune range inside one field. It carries only
// offsets and a line number, never the matched text, n-gram window or source
// excerpt, so feedback cannot echo protected content back to the rewriter or
// audit log.
type FeedbackSpan struct {
	StartRune int `json:"start_rune"`
	EndRune   int `json:"end_rune"`
	Line      int `json:"line,omitempty"`
}

// tokenSpan is an alnum/CJK token with byte offsets in the source string.
// Token text is lower-cased exactly like tokenizeAlnumCJK so n-gram hashes
// stay identical to the index pipeline.
type tokenSpan struct {
	text      string
	byteStart int
	byteEnd   int
}

// tokenizeAlnumCJKSpans mirrors tokenizeAlnumCJK but retains byte offsets so
// matched windows can be mapped back to sanitized rune spans.
func tokenizeAlnumCJKSpans(s string) []tokenSpan {
	var out []tokenSpan
	start := -1
	flush := func(end int) {
		if start >= 0 {
			out = append(out, tokenSpan{text: strings.ToLower(s[start:end]), byteStart: start, byteEnd: end})
			start = -1
		}
	}
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
				if start < 0 {
					start = i
				}
			} else {
				flush(i)
			}
			i++
			continue
		}
		flush(i)
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.Is(unicode.Han, r) {
			out = append(out, tokenSpan{text: strings.ToLower(s[i : i+size]), byteStart: i, byteEnd: i + size})
		}
		i += size
	}
	flush(len(s))
	return out
}

// tokenTexts extracts the lower-cased token strings.
func tokenTexts(spans []tokenSpan) []string {
	out := make([]string, len(spans))
	for i, t := range spans {
		out[i] = t.text
	}
	return out
}

// ngramHashesOf returns the set of n-gram hashes in tokens that are present in
// the frozen index set. It is the hash-collecting counterpart of hasNgramHit.
func ngramHashesOf(tokens []string, width int, set *hashSet) map[uint64]struct{} {
	hits := map[uint64]struct{}{}
	if set.empty() || len(tokens) < width {
		return hits
	}
	for i := 0; i+width <= len(tokens); i++ {
		h := ngramHash(tokens[i : i+width])
		if set.has(h) {
			hits[h] = struct{}{}
		}
	}
	return hits
}

// ngramLocalization is the sanitized positional/density view of matched windows
// inside one scope text.
type ngramLocalization struct {
	spans       []FeedbackSpan
	occurrences int
	rLongest    int
	cCovered    int
	tTotal      int
}

// localizeNgram marks every width-w window in locate whose hash is in want and
// merges adjacent/overlapping windows into contiguous segments. Offsets are rune
// indices into locate; no matched text is retained.
func localizeNgram(locate string, width int, want map[uint64]struct{}) ngramLocalization {
	loc := ngramLocalization{}
	if len(want) == 0 {
		return loc
	}
	spans := tokenizeAlnumCJKSpans(locate)
	loc.tTotal = len(spans)
	if len(spans) < width {
		return loc
	}
	tokens := tokenTexts(spans)
	marked := make([]bool, len(spans))
	for i := 0; i+width <= len(spans); i++ {
		h := ngramHash(tokens[i : i+width])
		if _, ok := want[h]; !ok {
			continue
		}
		for k := i; k < i+width; k++ {
			marked[k] = true
		}
	}
	for i := 0; i < len(spans); {
		if !marked[i] {
			i++
			continue
		}
		j := i
		for j < len(spans) && marked[j] {
			j++
		}
		// Token run [i,j). Map its byte range to rune offsets in locate.
		byteStart := spans[i].byteStart
		byteEnd := spans[j-1].byteEnd
		startRune := utf8.RuneCountInString(locate[:byteStart])
		endRune := utf8.RuneCountInString(locate[:byteEnd])
		line := strings.Count(locate[:byteStart], "\n") + 1
		loc.spans = append(loc.spans, FeedbackSpan{StartRune: startRune, EndRune: endRune, Line: line})
		segLen := j - i
		if segLen > loc.rLongest {
			loc.rLongest = segLen
		}
		loc.cCovered += segLen
		loc.occurrences++
		i = j
	}
	return loc
}

// ngramMatch bundles the detected hash set with its sanitized localization.
type ngramMatch struct {
	hashes map[uint64]struct{}
	loc    ngramLocalization
}

// evaluateNgram runs one detector: detection tokens may be path-masked while
// locate is the unmodified scope text used for exact rune spans.
func evaluateNgram(detectTokens []string, locate string, width int, set *hashSet) ngramMatch {
	hashes := ngramHashesOf(detectTokens, width, set)
	if len(hashes) == 0 {
		return ngramMatch{}
	}
	return ngramMatch{hashes: hashes, loc: localizeNgram(locate, width, hashes)}
}

// hasAnyNewHash reports whether scopeHashes contains a (rule, hash) that no
// concrete value leaf produced. An empty leaf universe means every hash is new.
func hasAnyNewHash(scopeHashes map[uint64]struct{}, leafHashes map[uint64]struct{}) bool {
	for h := range scopeHashes {
		if leafHashes == nil {
			return true
		}
		if _, ok := leafHashes[h]; !ok {
			return true
		}
	}
	return false
}
