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
	if len(tokens) < width {
		return
	}
	total := 0
	for _, t := range tokens[:width] {
		total += len(t)
	}
	for i := 0; ; i++ {
		if total >= minJoined {
			set.add(ngramHash(tokens[i : i+width]))
		}
		if i+width >= len(tokens) {
			return
		}
		total += len(tokens[i+width]) - len(tokens[i])
	}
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
