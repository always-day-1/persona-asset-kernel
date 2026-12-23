package redaction

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

var hostPathLineSuffixRX = regexp.MustCompile(`:\d+(?:[-:]\d+)*$`)

func isHostPathTokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		strings.IndexByte("_.@+-/\\~", b) >= 0
}

// HostPathRewriteFunc supplies a safe replacement for one absolute path token.
// core excludes a trailing :line[:column] suffix, which the walker appends to
// the returned replacement. Returning ok=false leaves the token untouched.
// The callback never decides a verdict: every candidate is re-inspected by
// InspectJSON in full.
type HostPathRewriteFunc func(core, lineSuffix string) (replacement string, ok bool)

// RelativizeHostPaths losslessly rewrites the spans that the host-absolute-path
// classifier (the HOST_ABS_PATH_DENIED detector, with ctxKey as the direct
// field key) flags in s: a span whose tail is a registered genuine
// repository-relative path collapses to that relative path, keeping a trailing
// :line suffix, and a directory of the repository ("located in modules/mail")
// is spelled "modules > mail". Any other flagged span is left untouched (never
// masked with a placeholder) so model repair or fail-closed still applies.
//
// It never decides a verdict and never exempts anything: callers must re-run
// InspectJSON on the whole payload, and any residual violation still blocks.
func (g *Gate) RelativizeHostPaths(s, ctxKey string) (string, bool) {
	if g == nil || s == "" {
		return s, false
	}
	return g.rewriteHostPathTokens(s, ctxKey, func(core, lineSuffix string) (string, bool) {
		if g.knownRelPaths.isExact(core) {
			return "", false
		}
		folded := strings.ReplaceAll(core, "\\", "/")
		for i := 0; i < len(folded); i++ {
			if folded[i] != '/' {
				continue
			}
			if tail := folded[i+1:]; g.knownRelPaths.isExact(tail) {
				return tail + lineSuffix, true
			}
		}
		if lineSuffix == "" && g.knownRelPaths.holdsDirectory(folded) {
			return strings.ReplaceAll(folded, "/", " > "), true
		}
		return "", false
	})
}

// holdsDirectory reports whether dir is a run of whole directory names inside
// a registered path. Root directories and sensitive names never qualify.
func (x *relPathIndex) holdsDirectory(dir string) bool {
	if !strings.Contains(dir, "/") || path.Clean(dir) != dir || strings.IndexByte("/~.", dir[0]) >= 0 ||
		isKnownPathRootSegment(firstPathSegment(dir)) || isSensitivePathName(strings.ToLower(dir)) {
		return false
	}
	if strings.Count(dir, "/") < maxDirRunSegments {
		return x.dirs[dir]
	}
	for rel := range x.exact { // deeper than the runs the index keeps
		if strings.HasPrefix(rel, dir+"/") || strings.Contains(rel, "/"+dir+"/") {
			return true
		}
	}
	return false
}

// RewriteHostPaths applies a caller-supplied deterministic replacement only to
// path tokens that the unchanged HOST_ABS_PATH_DENIED detector would flag. It
// is a repair helper, not a gate rule: URLs, SCP-like remotes and unified diff
// text are skipped so a cleanup pass cannot alter their structure or make a
// patch inapplicable. The caller must still run the original gate in full.
func (g *Gate) RewriteHostPaths(s, ctxKey string, rewrite HostPathRewriteFunc) (string, bool) {
	if g == nil || s == "" || rewrite == nil {
		return s, false
	}
	return g.rewriteHostPathTokens(s, ctxKey, rewrite)
}

func (g *Gate) rewriteHostPathTokens(s, ctxKey string, rewrite HostPathRewriteFunc) (string, bool) {
	// A unified diff is an atomic applicable artifact. Never rewrite any of
	// its lines (including context/add/remove lines), because even a correct
	// path prefix substitution can invalidate a hunk's context. Such content
	// remains subject to the ordinary gate rules and will usually be blocked
	// as raw source/forbidden diff content.
	if diffHunkRX.MatchString(s) {
		return s, false
	}
	// Only act on text the gate itself would flag (relative paths masked the
	// same way the gate masks them).
	boundary := maskStrictW3CNamespaceLiterals(s)
	if len(pathViolationStarts(g.knownRelPaths.maskText(boundary), pathContext{key: ctxKey})) == 0 {
		return s, false
	}
	// Offsets come from the unmasked text (the W3C mask is length-preserving);
	// genuine relative-path tokens are skipped explicitly below.
	starts := pathViolationStarts(boundary, pathContext{key: ctxKey})
	type span struct {
		start, end int
		repl       string
	}
	seen := map[int]bool{}
	spans := make([]span, 0, len(starts))
	for st := range starts {
		if st < 0 || st >= len(s) {
			continue
		}
		tokStart := st
		for tokStart > 0 && isHostPathTokenByte(s[tokStart-1]) {
			tokStart--
		}
		if seen[tokStart] || hostPathTokenBelongsToRemote(s, tokStart) {
			continue
		}
		seen[tokStart] = true
		tokEnd := st
		for tokEnd < len(s) && (isHostPathTokenByte(s[tokEnd]) || s[tokEnd] == ':') {
			tokEnd++
		}
		for tokEnd > tokStart && strings.IndexByte(".,:-", s[tokEnd-1]) >= 0 {
			tokEnd--
		}
		if tokEnd <= tokStart {
			continue
		}
		token := s[tokStart:tokEnd]
		lineSuffix := hostPathLineSuffixRX.FindString(token)
		core := strings.TrimSuffix(token, lineSuffix)
		repl, ok := rewrite(core, lineSuffix)
		if !ok || repl == token || repl == "" {
			continue
		}
		spans = append(spans, span{start: tokStart, end: tokEnd, repl: repl})
	}
	if len(spans) == 0 {
		return s, false
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if sp.start < last {
			continue
		}
		b.WriteString(s[last:sp.start])
		b.WriteString(sp.repl)
		last = sp.end
	}
	b.WriteString(s[last:])
	out := b.String()
	return out, out != s
}

// hostPathTokenBelongsToRemote avoids editing the path half of a URL or an
// SCP-like Git remote, where replacing the prefix could break a separate
// structural detection rule without removing the remote itself.
func hostPathTokenBelongsToRemote(s string, tokStart int) bool {
	if tokStart <= 0 || s[tokStart-1] != ':' {
		return false
	}
	if strings.HasPrefix(s[tokStart:], "//") {
		return true
	}
	i := tokStart - 2
	for i >= 0 {
		switch s[i] {
		case ' ', '\t', '\r', '\n', '"', '\'', '`', '(', ')', '[', ']', '{', '}':
			goto prefixDone
		}
		i--
	}
prefixDone:
	return strings.Contains(s[i+1:tokStart-1], "@")
}
