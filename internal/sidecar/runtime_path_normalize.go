package sidecar

import (
	"path"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// runtimePathStats is a content-free count of deterministic path cleanup. It
// records categories and field counts only, never the original paths.
type runtimePathStats struct {
	ChangedFields int `json:"changed_fields"`
	Relative      int `json:"relative_replacements"`
	Temp          int `json:"temp_replacements"`
	Cache         int `json:"cache_replacements"`
}

func (s runtimePathStats) add(other runtimePathStats) runtimePathStats {
	s.ChangedFields += other.ChangedFields
	s.Relative += other.Relative
	s.Temp += other.Temp
	s.Cache += other.Cache
	return s
}

// runtimePathPolicy knows only paths that are provably part of the current L2
// run: the target/checkout roots, the isolated work copy, the private L2 temp
// root, and the conventional sandbox mounts. Unknown host paths (for example
// an unrelated /data00 tree) deliberately do not match and remain for model
// repair or fail-closed.
type runtimePathPolicy struct {
	repoRoots    []string
	tempRoots    []string
	cacheMarkers []string
}

func newRuntimePathPolicy(targetPath string, extraRepoRoots []string, tempRoot string, nativeSandbox bool) *runtimePathPolicy {
	p := &runtimePathPolicy{
		cacheMarkers: []string{
			"/modules",
			"/.cargo",
			"/cargo-home",
			"/cargo-target",
			"/cargo/registry",
			"/cargo/git",
			"/.rustup",
			"/rustup/toolchains",
			"/go/pkg/mod",
			"/pkg/mod",
			"/.cache/go-build",
			"/Library/Caches/go-build",
			"/.npm",
			"/.cache/npm",
			"/.yarn/cache",
			"/.pnpm-store",
			"/.cache/pnpm",
			"/node_modules",
		},
	}
	repoRoots := []string{targetPath, "/workspace"}
	repoRoots = append(repoRoots, extraRepoRoots...)
	if nativeSandbox {
		// The native L2 launcher binds the work root at /work.
		repoRoots = append(repoRoots, "/work")
	}
	p.repoRoots = cleanPathRoots(repoRoots)

	tempRoots := []string{
		tempRoot,
		"/tmp",
		"/var/tmp",
		"/private/tmp",
		"/var/folders",
		"/private/var/folders",
	}
	if defaultTemp, err := config.DefaultL2TempRoot(); err == nil {
		tempRoots = append(tempRoots, defaultTemp)
	}
	p.tempRoots = cleanPathRoots(tempRoots)
	return p
}

func cleanPathRoots(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, root := range raw {
		root = normalizeRootSlash(root)
		if root == "" || root == "/" || seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	// Longest prefix wins so an isolated copy below the private temp root is
	// relativized against the checkout instead of becoming <temp_path>.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func normalizeRootSlash(root string) string {
	root = strings.TrimSpace(root)
	if root == "" {
		return ""
	}
	root = strings.ReplaceAll(root, "\\", "/")
	if !strings.HasPrefix(root, "/") && !windowsAbsPathRX(root) {
		return ""
	}
	cleaned := path.Clean(root)
	if cleaned == "." || cleaned == "/" {
		return ""
	}
	return strings.TrimSuffix(cleaned, "/")
}

func windowsAbsPathRX(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' && s[2] == '/'
}

func relativeUnderRoot(core, root string) (string, bool) {
	if core == root {
		return ".", true
	}
	if !strings.HasPrefix(core, root+"/") {
		return "", false
	}
	rel := strings.TrimPrefix(core, root+"/")
	if rel == "" || rel == "." {
		return ".", true
	}
	return rel, true
}

// replacement classifies an absolute path core. Repository roots produce a
// lossless repo-relative tail; temp and cache paths become a single stable
// anonymous placeholder (plus an optional numeric line suffix), because
// retaining any slash-led tail would still look absolute to the gate.
func (p *runtimePathPolicy) replacement(core, lineSuffix string) (string, string, bool) {
	folded := strings.ReplaceAll(core, "\\", "/")
	for _, root := range p.repoRoots {
		if rel, ok := relativeUnderRoot(folded, root); ok {
			return rel + lineSuffix, "relative", true
		}
	}
	for _, root := range p.tempRoots {
		if _, ok := relativeUnderRoot(folded, root); ok {
			// Replace the whole token. Leaving a slash-separated tail such as
			// <temp_path>/run/out.log would make /run/out.log look like a new
			// absolute path to the unchanged generic detector.
			return "<temp_path>" + lineSuffix, "temp", true
		}
	}
	for _, marker := range p.cacheMarkers {
		// /modules and /cargo-* are fixed sandbox mount roots, not arbitrary
		// nested directory names. Home-relative caches such as .cargo or
		// .npm may appear below varying host prefixes and are matched anywhere.
		if marker == "/modules" || marker == "/cargo-home" || marker == "/cargo-target" {
			if folded != marker && !strings.HasPrefix(folded, marker+"/") {
				continue
			}
		}
		idx := strings.Index(folded, marker)
		if idx < 0 {
			continue
		}
		end := idx + len(marker)
		if end < len(folded) && folded[end] != '/' {
			continue
		}
		return "<cache_path>" + lineSuffix, "cache", true
	}
	return "", "", false
}

func normalizeRuntimeHostPath(g *redaction.Gate, s, ctxKey string, policy *runtimePathPolicy, stats *runtimePathStats) string {
	return normalizeRuntimeHostPathMode(g, s, ctxKey, policy, stats, true)
}

// normalizePolicyHostPath is the pre-gate source cleanup. It uses only the
// explicit current-run policy (checkout/isolated/temp/cache/sandbox roots),
// leaving generic registered-tail collapsing to the repair phase. This keeps
// the first inspection's attribution stable for custom executors while still
// removing paths whose root is known for this run.
func normalizePolicyHostPath(g *redaction.Gate, s, ctxKey string, policy *runtimePathPolicy, stats *runtimePathStats) string {
	return normalizeRuntimeHostPathMode(g, s, ctxKey, policy, stats, false)
}

func normalizeRuntimeHostPathMode(g *redaction.Gate, s, ctxKey string, policy *runtimePathPolicy, stats *runtimePathStats, registeredTail bool) string {
	if g == nil || s == "" || policy == nil {
		return s
	}
	before := s
	if registeredTail {
		if out, changed := g.RelativizeHostPaths(s, ctxKey); changed {
			s = out
			if stats != nil {
				stats.Relative++
			}
		}
	}
	if out, changed := g.RewriteHostPaths(s, ctxKey, func(core, lineSuffix string) (string, bool) {
		repl, kind, ok := policy.replacement(core, lineSuffix)
		if !ok {
			return "", false
		}
		if stats != nil {
			switch kind {
			case "relative":
				stats.Relative++
			case "temp":
				stats.Temp++
			case "cache":
				stats.Cache++
			}
		}
		return repl, true
	}); changed {
		s = out
	}
	if s != before && stats != nil {
		stats.ChangedFields++
	}
	return s
}

// normalizePayload walks JSON-like worker output before the first full gate
// inspection. It handles the concrete container types used by harvested
// receipts without converting typed numeric/bool values or replacing whole
// structs. Map keys are normalized too (file paths are legitimate keys), but a
// key collision is left untouched for the gate to reject rather than merged.
func (p *runtimePathPolicy) normalizePayload(g *redaction.Gate, root map[string]any) runtimePathStats {
	var stats runtimePathStats
	if p == nil || root == nil {
		return stats
	}
	p.normalizeMap(g, root, &stats)
	return stats
}

func (p *runtimePathPolicy) normalizeMap(g *redaction.Gate, obj map[string]any, stats *runtimePathStats) {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		obj[k] = p.normalizeValue(g, obj[k], k, stats)
	}
	for _, k := range keys {
		v, exists := obj[k]
		if !exists {
			continue
		}
		next := normalizePolicyHostPath(g, k, "", p, stats)
		if next == k || next == "" {
			continue
		}
		if _, clash := obj[next]; clash {
			continue
		}
		obj[next] = v
		delete(obj, k)
	}
}

func (p *runtimePathPolicy) normalizeValue(g *redaction.Gate, v any, fieldKey string, stats *runtimePathStats) any {
	switch t := v.(type) {
	case string:
		return normalizePolicyHostPath(g, t, fieldKey, p, stats)
	case map[string]any:
		p.normalizeMap(g, t, stats)
		return t
	case []any:
		for i, child := range t {
			t[i] = p.normalizeValue(g, child, fieldKey, stats)
		}
		return t
	case []string:
		for i, child := range t {
			t[i] = normalizePolicyHostPath(g, child, fieldKey, p, stats)
		}
		return t
	case map[string]string:
		for k, child := range t {
			t[k] = normalizePolicyHostPath(g, child, k, p, stats)
		}
		return t
	default:
		return v
	}
}
