package redaction

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// M0 metadata field recognition. These keys are grammatically constrained
// identifiers (paths, symbols, line ranges, enums). A value that is fully
// syntactically legal cannot carry a sentence, code statement, URL, credential
// or encoded blob, so its n-gram windows are folded. Every hard rule
// (absolute path, URL, credential, exact substring, identifier, decoding) still
// runs unchanged; any malformed value falls back to the strict N1/B2 scan.
//
// This is a syntax recognition only: it never relaxes the source/PROSE/DOC
// thresholds for claim/summary/free-text fields and never exempts a value by
// key name alone.

const (
	m0MaxPathRunes   = 512
	m0MaxPathSegs    = 24
	m0MaxPathSegRune = 128
	m0MaxSymbolRunes = 192
	m0MaxLinesRunes  = 96
	m0MaxEnumRunes   = 64
)

var (
	m0PathAllowedRX   = regexp.MustCompile(`^[A-Za-z0-9._/@+\-]+$`)
	m0SymbolAllowedRX = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)
	m0LinesAllowedRX  = regexp.MustCompile(`^[0-9]{1,5}(?:-[0-9]{1,5})?(?:,[0-9]{1,5}(?:-[0-9]{1,5})?)*$`)
	m0EnumAllowedRX   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
	m0HexBlobRX       = regexp.MustCompile(`^[0-9a-f]{32,}$`)
	m0B64BlobRX       = regexp.MustCompile(`^[A-Za-z0-9+/]{24,}={0,2}$`)
)

// m0MetadataKind classifies a direct JSON key into the M0 grammar family.
func m0MetadataKind(directKey string) (kind string, ok bool) {
	switch normalizeKeyName(directKey) {
	case "path", "filepath", "file_path", "file", "filename":
		return "path", true
	case "symbol", "method":
		return "symbol", true
	case "lines", "line_range", "linerange":
		return "lines", true
	case "severity":
		return "enum", true
	case "status":
		return "status", true
	case "verified":
		return "verified", true
	default:
		return "", false
	}
}

// m0FoldNgram reports whether a value under directKey is a fully legal M0
// metadata token whose n-gram scan may be folded. It is deliberately strict:
// whitespace, quotes, backticks, code punctuation, leading separators, "..",
// percent/query/fragment/colon characters and encoded blobs all reject M0 and
// leave the value on the strict scan.
func m0FoldNgram(directKey, value string) bool {
	kind, ok := m0MetadataKind(directKey)
	if !ok {
		return false
	}
	if value == "" {
		return false
	}
	// Any whitespace or quoting/backtick means it cannot be a metadata token.
	if strings.ContainsAny(value, " \t\r\n\v\f\"'`") {
		return false
	}
	switch kind {
	case "path":
		return m0PathLegal(value)
	case "symbol":
		return m0SymbolLegal(value)
	case "lines":
		return utf8.RuneCountInString(value) <= m0MaxLinesRunes && m0LinesAllowedRX.MatchString(value)
	case "enum":
		return utf8.RuneCountInString(value) <= m0MaxEnumRunes && m0EnumAllowedRX.MatchString(value)
	case "status":
		// Status is an enum but also accepts the explicit boolean spelling.
		if strings.EqualFold(value, "true") || strings.EqualFold(value, "false") {
			return true
		}
		return utf8.RuneCountInString(value) <= m0MaxEnumRunes && m0EnumAllowedRX.MatchString(value)
	case "verified":
		return strings.EqualFold(value, "true") || strings.EqualFold(value, "false")
	}
	return false
}

func m0PathLegal(v string) bool {
	if utf8.RuneCountInString(v) > m0MaxPathRunes {
		return false
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "\\") {
		return false
	}
	// Windows drive prefix, e.g. C:\ or C:/ .
	if len(v) >= 2 && v[1] == ':' && ((v[0] >= 'a' && v[0] <= 'z') || (v[0] >= 'A' && v[0] <= 'Z')) {
		return false
	}
	if strings.Contains(v, "..") {
		return false
	}
	// Colon/percent/question/hash are never legal in the strict M0 grammar:
	// they mark URLs, schemes, queries, fragments or percent-encoding.
	if strings.ContainsAny(v, ":%?#") {
		return false
	}
	if !m0PathAllowedRX.MatchString(v) {
		return false
	}
	segs := strings.Split(v, "/")
	if len(segs) > m0MaxPathSegs {
		return false
	}
	for _, seg := range segs {
		if seg == "" || utf8.RuneCountInString(seg) > m0MaxPathSegRune {
			return false
		}
		// Encoded blobs (long hex / base64) are not genuine path segments.
		if m0HexBlobRX.MatchString(strings.ToLower(seg)) || m0B64BlobRX.MatchString(seg) {
			return false
		}
	}
	return true
}

func m0SymbolLegal(v string) bool {
	if utf8.RuneCountInString(v) > m0MaxSymbolRunes {
		return false
	}
	if !m0SymbolAllowedRX.MatchString(v) {
		return false
	}
	// Require at least one identifier character; a bare punctuation run is not
	// a symbol.
	for _, r := range v {
		if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
			return true
		}
	}
	return false
}

// hasPathTraversalSegment reports whether v contains a literal ".." path
// segment (split on '/' or '\\'), e.g. "../a", "a/../../b", "..\\x". A clean
// repository-relative path never contains a parent segment.
func hasPathTraversalSegment(v string) bool {
	if !strings.Contains(v, "..") {
		return false
	}
	normalized := strings.ReplaceAll(v, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
