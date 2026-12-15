package redaction

import (
	"bytes"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultMaxIndexFileBytes bounds the prefix read from one indexed file.
	DefaultMaxIndexFileBytes int64 = 4 << 20
	// DefaultMaxIndexTotalBytes bounds the bytes read across all indexed files
	// of one gate. Every file is indexed until it is spent; there is no file
	// count limit.
	DefaultMaxIndexTotalBytes int64 = 256 << 20

	binarySniffBytes = 8000
	anchorLen        = 12
)

// IndexStats is the content-free summary of what one gate indexed. It is
// safe to return to L1 as verification evidence.
type IndexStats struct {
	SourceFiles     int   `json:"source_files"`
	DataFiles       int   `json:"data_files"`
	BytesIndexed    int64 `json:"bytes_indexed"`
	SkippedBinary   int   `json:"skipped_binary,omitempty"`
	TruncatedFiles  int   `json:"truncated_files,omitempty"`
	BudgetExhausted bool  `json:"budget_exhausted,omitempty"`
}

// hashSet stores 64-bit fingerprints in a sorted slice: 8 bytes per entry, so
// a repository of thousands of files stays indexable.
type hashSet struct {
	values []uint64
	frozen bool
}

func (s *hashSet) add(h uint64) {
	s.values = append(s.values, h)
	s.frozen = false
}

func (s *hashSet) freeze() {
	if s.frozen {
		return
	}
	slices.Sort(s.values)
	s.values = slices.Compact(s.values)
	s.values = slices.Clip(s.values)
	s.frozen = true
}

func (s *hashSet) empty() bool { return len(s.values) == 0 }

func (s *hashSet) has(h uint64) bool {
	_, found := slices.BinarySearch(s.values, h)
	return found
}

const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func fnvString(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime
	}
	return h
}

// ngramHash hashes a token window with a separator so that ["ab","c"] and
// ["a","bc"] differ.
func ngramHash(window []string) uint64 {
	h := uint64(fnvOffset)
	for _, t := range window {
		h = fnvString(h, t)
		h ^= 0x1f
		h *= fnvPrime
	}
	return h
}

// substringIndex finds whether a text contains any indexed substring by
// probing a hash of every 12-byte window, instead of scanning every entry.
type substringIndex struct {
	byAnchor map[uint64][]string
}

func (x *substringIndex) add(s string) {
	if len(s) < anchorLen {
		return
	}
	if x.byAnchor == nil {
		x.byAnchor = map[uint64][]string{}
	}
	key := fnvString(fnvOffset, s[:anchorLen])
	if slices.Contains(x.byAnchor[key], s) {
		return
	}
	x.byAnchor[key] = append(x.byAnchor[key], s)
}

func (x *substringIndex) empty() bool { return len(x.byAnchor) == 0 }

func (x *substringIndex) foundIn(text string) bool {
	if len(x.byAnchor) == 0 {
		return false
	}
	for i := 0; i+anchorLen <= len(text); i++ {
		for _, sub := range x.byAnchor[fnvString(fnvOffset, text[i:i+anchorLen])] {
			if strings.HasPrefix(text[i:], sub) {
				return true
			}
		}
	}
	return false
}

// tokenizeAlnumCJK lowercases s and returns its ASCII [a-z0-9_] runs and
// single Han ideographs, in order.
func tokenizeAlnumCJK(s string) []string {
	lower := strings.ToLower(s)
	var out []string
	start := -1
	for i := 0; i < len(lower); {
		c := lower[i]
		if c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' {
				if start < 0 {
					start = i
				}
			} else if start >= 0 {
				out = append(out, lower[start:i])
				start = -1
			}
			i++
			continue
		}
		if start >= 0 {
			out = append(out, lower[start:i])
			start = -1
		}
		r, size := utf8.DecodeRuneInString(lower[i:])
		if unicode.Is(unicode.Han, r) {
			out = append(out, lower[i:i+size])
		}
		i += size
	}
	if start >= 0 {
		out = append(out, lower[start:])
	}
	return out
}

func addNgrams(tokens []string, width, minJoined int, set *hashSet) {
	addNgramsWeighted(tokens, width, minJoined, set, func(t string) int { return len(t) })
}

// tokenCodeWeight returns byte length for ASCII tokens and rune count (1) for
// CJK Han tokens so 8-token code/trace windows do not inflate short Chinese
// phrases by 3x UTF-8 byte expansion while keeping ASCII thresholds identical.
func tokenCodeWeight(t string) int {
	if len(t) == 0 {
		return 0
	}
	if t[0] < utf8.RuneSelf {
		return len(t)
	}
	return utf8.RuneCountInString(t)
}

func addCodeNgrams(tokens []string, width, minJoined int, set *hashSet) {
	addNgramsWeighted(tokens, width, minJoined, set, tokenCodeWeight)
}

func addNgramsWeighted(tokens []string, width, minJoined int, set *hashSet, weight func(string) int) {
	if len(tokens) < width {
		return
	}
	total := 0
	for _, t := range tokens[:width] {
		total += weight(t)
	}
	for i := 0; ; i++ {
		if total >= minJoined {
			set.add(ngramHash(tokens[i : i+width]))
		}
		if i+width >= len(tokens) {
			return
		}
		total += weight(tokens[i+width]) - weight(tokens[i])
	}
}

// relPathIndex stores real repository-relative file paths (and their multi-segment
// directory prefixes) belonging to the indexed repo. It allows token-smuggling
// checks to collapse genuine relative paths into a single neutral token without
// ever exempting arbitrary slash-delimited code smuggling or absolute paths.
type relPathIndex struct {
	byPrefix map[string][]string
	exact    map[string]bool
}

func normalizeKnownRelPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimSuffix(p, "/")
	if len(p) < 4 || strings.HasPrefix(p, "/") || !strings.Contains(p, "/") {
		return ""
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n") {
		return ""
	}
	return strings.ToLower(p)
}

func (x *relPathIndex) add(rel string) {
	norm := normalizeKnownRelPath(rel)
	if norm == "" {
		return
	}
	if x.exact == nil {
		x.exact = map[string]bool{}
		x.byPrefix = map[string][]string{}
	}
	// Register the file path and every multi-segment directory prefix (must still hold '/').
	cur := norm
	for {
		if !x.exact[cur] {
			x.exact[cur] = true
			slash := strings.IndexByte(cur, '/')
			if slash > 0 {
				key := cur[:slash+1]
				x.byPrefix[key] = append(x.byPrefix[key], cur)
			}
		}
		last := strings.LastIndexByte(cur, '/')
		if last <= 0 {
			break
		}
		parent := cur[:last]
		if !strings.Contains(parent, "/") {
			break
		}
		cur = parent
	}
}

func (x *relPathIndex) freeze() {
	for k, list := range x.byPrefix {
		slices.SortFunc(list, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a) // longest first
			}
			return strings.Compare(a, b)
		})
		x.byPrefix[k] = list
	}
}

func (x *relPathIndex) isExact(s string) bool {
	if len(x.exact) == 0 {
		return false
	}
	norm := normalizeKnownRelPath(s)
	return norm != "" && x.exact[norm]
}

func isRelPathLeftBoundary(b byte) bool {
	return !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '_' || b == '.' || b == '-' || b == '~' || b == '/')
}

func isRelPathWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '_' || b == '-'
}

func isRelPathRightBoundary(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	b := s[end]
	if isRelPathWordByte(b) || b == '/' {
		return false
	}
	if b == '.' && end+1 < len(s) && isRelPathWordByte(s[end+1]) {
		return false
	}
	return true
}

// maskText replaces exact occurrences of known repository-relative paths in s
// with a single neutral ASCII token ("repopath") so deep paths with 8+
// slash/hyphen segments do not falsely trip token-smuggling n-gram gates.
func (x *relPathIndex) maskText(s string) string {
	if len(x.byPrefix) == 0 || !strings.Contains(s, "/") {
		return s
	}
	var b strings.Builder
	lastCopied := 0
	for i := 0; i < len(s); {
		if i > 0 && !isRelPathLeftBoundary(s[i-1]) {
			i++
			continue
		}
		c := s[i]
		if !isRelPathWordByte(c) && c != '.' {
			i++
			continue
		}
		// Scan forward to the first '/' within one path segment.
		slashPos := -1
		limit := min(len(s), i+64)
		for j := i; j < limit; j++ {
			ch := s[j]
			if ch == '/' {
				slashPos = j
				break
			}
			if !isRelPathWordByte(ch) && ch != '.' && ch != '@' && ch != '+' {
				break
			}
		}
		if slashPos <= i {
			i++
			continue
		}
		prefix := strings.ToLower(s[i : slashPos+1])
		cands := x.byPrefix[prefix]
		if len(cands) == 0 {
			i++
			continue
		}
		matchedLen := 0
		for _, cand := range cands {
			end := i + len(cand)
			if end <= len(s) && strings.EqualFold(s[i:end], cand) && isRelPathRightBoundary(s, end) {
				matchedLen = len(cand)
				break
			}
		}
		if matchedLen > 0 {
			if lastCopied == 0 {
				b.Grow(len(s))
			}
			b.WriteString(s[lastCopied:i])
			b.WriteString("repopath")
			i += matchedLen
			lastCopied = i
			continue
		}
		i++
	}
	if lastCopied == 0 {
		return s
	}
	b.WriteString(s[lastCopied:])
	return b.String()
}

func hasNgramHit(tokens []string, width int, set *hashSet) bool {
	if set.empty() || len(tokens) < width {
		return false
	}
	for i := 0; i <= len(tokens)-width; i++ {
		if set.has(ngramHash(tokens[i : i+width])) {
			return true
		}
	}
	return false
}

// readIndexPrefix reads at most limit bytes of path. It reports binary files
// (a NUL byte in the first 8000 bytes) and whether the file was cut short.
func readIndexPrefix(path string, limit int64) (data []byte, binary, truncated bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, false, err
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, false, err
	}
	if int64(len(data)) > limit {
		data, truncated = data[:limit], true
	}
	if bytes.IndexByte(data[:min(len(data), binarySniffBytes)], 0) >= 0 {
		return nil, true, false, nil
	}
	return data, false, truncated, nil
}
