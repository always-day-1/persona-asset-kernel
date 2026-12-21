package sidecar

import (
	"context"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// runtimePathStats is a content-free count of deterministic path cleanup. It
// records categories and field counts only, never the original paths.
type runtimePathStats struct {
	ChangedFields int `json:"changed_fields"`
	Relative      int `json:"relative_replacements"`
	Temp          int `json:"temp_replacements"`
	Cache         int `json:"cache_replacements"`
	LegacyProse   int `json:"legacy_prose_replacements"`
	AnchorUnglued int `json:"anchor_unglued"`
}

func (s runtimePathStats) add(other runtimePathStats) runtimePathStats {
	s.ChangedFields += other.ChangedFields
	s.Relative += other.Relative
	s.Temp += other.Temp
	s.Cache += other.Cache
	s.LegacyProse += other.LegacyProse
	s.AnchorUnglued += other.AnchorUnglued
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
	realRoot     string
	// strictLegacySlash mirrors the gate's strict legacy-slash mode. When on,
	// slash-joined prose and bare route tokens that only the legacy wire rule
	// rejects are rewritten before the first inspection (see
	// normalizeLegacyProseSlash); real host paths are never touched. The
	// production worker always turns it on (see DefaultStrictLegacySlash).
	strictLegacySlash bool
}

type runtimePathPolicyContextKey struct{}

func withRuntimePathPolicy(ctx context.Context, policy *runtimePathPolicy) context.Context {
	if policy == nil {
		return ctx
	}
	return context.WithValue(ctx, runtimePathPolicyContextKey{}, policy)
}

func runtimePathPolicyFromContext(ctx context.Context) *runtimePathPolicy {
	if ctx == nil {
		return nil
	}
	policy, _ := ctx.Value(runtimePathPolicyContextKey{}).(*runtimePathPolicy)
	return policy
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
	resolvedRoots := make([]string, 0, len(repoRoots))
	for _, root := range repoRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			resolvedRoots = append(resolvedRoots, resolved)
			if p.realRoot == "" && root != "/workspace" && root != "/work" {
				p.realRoot = resolved
			}
		}
	}
	repoRoots = append(repoRoots, resolvedRoots...)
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

func findingObjectAt(root map[string]any, index int) (map[string]any, bool) {
	findings, ok := root["findings"].([]any)
	if !ok || index < 0 || index >= len(findings) {
		return nil, false
	}
	finding, ok := findings[index].(map[string]any)
	return finding, ok
}

func findingIndexFromContainerPath(path string) (int, bool) {
	path = strings.TrimPrefix(strings.TrimSpace(path), "$.")
	if !strings.HasPrefix(path, "findings[") {
		return 0, false
	}
	end := strings.IndexByte(path, ']')
	if end < len("findings[") {
		return 0, false
	}
	index, err := strconv.Atoi(path[len("findings["):end])
	if err != nil {
		return 0, false
	}
	if end+1 != len(path) {
		return 0, false
	}
	return index, true
}

func sensitiveAnchorBase(name string) bool {
	name = strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(name), "\\", "/")))
	if strings.HasPrefix(name, ".env") ||
		strings.HasSuffix(name, ".pem") ||
		strings.HasSuffix(name, ".key") ||
		name == "id_rsa" ||
		name == "id_ed25519" ||
		name == "passwd" ||
		name == "shadow" ||
		name == "credentials" ||
		strings.HasPrefix(name, "secret") {
		return true
	}
	return false
}

func findingViolationsAreHostOnly(verdict redaction.Verdict, index int) bool {
	prefix := "findings[" + strconv.Itoa(index) + "]"
	found := false
	for _, violation := range verdict.Violations {
		if violation.FieldPath != prefix {
			continue
		}
		found = true
		if violation.RuleID != "HOST_ABS_PATH_DENIED" {
			return false
		}
	}
	return found
}

// normalizeAnchoredFindingBoundaries applies the deliberately narrow
// counterfactual-oracle repair. It changes only the path field of a finding
// after all five independent proofs pass; the complete candidate is still
// inspected by the frozen gate after this function returns.
func normalizeAnchoredFindingBoundaries(g *redaction.Gate, candidate map[string]any, policy *runtimePathPolicy) runtimePathStats {
	var stats runtimePathStats
	if g == nil || candidate == nil || policy == nil || policy.realRoot == "" {
		return stats
	}
	verdict := g.InspectJSON(candidate)
	if verdict.Passed {
		return stats
	}
	findings, ok := candidate["findings"].([]any)
	if !ok {
		return stats
	}
	lineCounts := map[string]int{}
	budget := int64(evidenceMaxReadBytes)
	for index := range findings {
		if !findingViolationsAreHostOnly(verdict, index) {
			continue
		}
		finding, ok := findingObjectAt(candidate, index)
		if !ok {
			continue
		}
		rawPath, ok := finding["path"].(string)
		if !ok {
			continue
		}
		p := strings.TrimSpace(rawPath)
		if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") ||
			strings.HasPrefix(p, "..") || sensitiveAnchorBase(p) {
			continue
		}
		if rel, changed := g.RelativizeHostPaths("/"+p, "path"); !changed || rel != p {
			continue
		}
		if status, _ := checkCodeAnchor(policy.realRoot, p, finding["lines"], lineCounts, &budget); status != mcp.EvidenceVerified {
			continue
		}
		clean := true
		for key, value := range finding {
			if !g.InspectJSON(map[string]any{key: value}).Passed {
				clean = false
				break
			}
		}
		if !clean {
			continue
		}
		probe, err := cloneJSONMap(map[string]any{"finding": finding})
		if err != nil {
			continue
		}
		probeFinding, ok := probe["finding"].(map[string]any)
		if !ok {
			continue
		}
		probeFinding["path"] = "repopath"
		if !g.InspectJSON(probeFinding).Passed {
			continue
		}
		finding["path"] = " " + p + " "
		stats.AnchorUnglued++
		stats.ChangedFields++
	}
	return stats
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
		return p.normalizeProseValue(normalizePolicyHostPath(g, t, fieldKey, p, stats), fieldKey, stats)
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
			t[i] = p.normalizeProseValue(normalizePolicyHostPath(g, child, fieldKey, p, stats), fieldKey, stats)
		}
		return t
	case map[string]string:
		for k, child := range t {
			t[k] = p.normalizeProseValue(normalizePolicyHostPath(g, child, k, p, stats), k, stats)
		}
		return t
	default:
		return v
	}
}

// normalizeProseValue applies the strict-mode legacy prose cleanup to one
// string value after host-path normalization. Keys, anchor metadata and code
// payload fields are left to the gate (see legacyProseExemptKey).
func (p *runtimePathPolicy) normalizeProseValue(s, fieldKey string, stats *runtimePathStats) string {
	if p == nil || !p.strictLegacySlash || legacyProseExemptKey(fieldKey) {
		return s
	}
	out, n := normalizeLegacyProseSlash(s)
	if n > 0 && stats != nil {
		stats.LegacyProse += n
		stats.ChangedFields++
	}
	return out
}

// legacyProseExemptKey reports whether values under key are anchors or code
// payloads rather than prose: finding path/file/symbol/lines metadata (which
// host evidence verification resolves verbatim) and patch/diff bodies (which
// the gate denies as raw keys). Rewriting '/' to '、' there would corrupt an
// anchor or a diff, so such values reach the gate byte-identical and any
// legacy-slash hit is repaired or fails closed there instead.
func legacyProseExemptKey(key string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		switch r {
		case '_', '-', ' ', '.':
			continue
		}
		b.WriteRune(r)
	}
	switch b.String() {
	case "path", "paths", "filepath", "file", "files", "filename",
		"symbol", "method", "lines", "linerange",
		"patch", "patches", "diff", "diffs", "hunk", "hunks", "unifieddiff":
		return true
	}
	return false
}

// legacyWireSlashRX is the unmodified legacy wire auditor's absolute-path
// rule (identical to the strict gate's legacy detector). It is used only to
// find candidates; every rewritten value is re-inspected by the full gate.
var legacyWireSlashRX = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~-])(?:~?/|[A-Za-z]:\\)[A-Za-z0-9_.@+-]+[/\\]`)

// legacySingleSegmentRX matches a bare single-segment route token such as
// /api/ or /@fs/ that is NOT followed by another path segment.
var legacySingleSegmentRX = regexp.MustCompile(`(^|[^A-Za-z0-9_.~-])/([A-Za-z0-9_.@+-]+)/([^A-Za-z0-9_.@+-]|$)`)

// legacyHostRootSegmentRX names single segments that are host or sandbox
// roots. A bare /data00/ or /home/ is a host layout hint, not a route, so it
// is never unwrapped into prose; it stays for the strict gate to reject.
var legacyHostRootSegmentRX = regexp.MustCompile(`(?i)^(?:work|workspaces?|data\d*|home|users|tmp|var|etc|opt|srv|usr|root|private|volumes|proc|run|mnt|dev|sys|media|boot|bin|sbin|lib|lib64)$`)

// stripBareRouteSegments unwraps bare single-segment route tokens
// (/api/ -> api), leaving host-root segments untouched.
func stripBareRouteSegments(s string) string {
	for range 8 {
		locs := legacySingleSegmentRX.FindAllStringSubmatchIndex(s, -1)
		if len(locs) == 0 {
			return s
		}
		var b strings.Builder
		last, changed := 0, false
		for _, loc := range locs {
			seg := s[loc[4]:loc[5]]
			if legacyHostRootSegmentRX.MatchString(seg) {
				continue
			}
			b.WriteString(s[last:loc[0]])
			b.WriteString(s[loc[2]:loc[3]])
			b.WriteString(seg)
			b.WriteString(s[loc[6]:loc[7]])
			last, changed = loc[1], true
		}
		if !changed {
			return s
		}
		b.WriteString(s[last:])
		s = b.String()
	}
	return s
}

// rewriteLegacyProseSlash is the single legacy-only slash rewrite shared by
// the pre-gate normalizer and the deterministic feedback repair: CJK-glued
// slash words and route prefixes (via the gate-owned
// redaction.NormalizeLegacyProsePaths), then bare single-segment route
// tokens. It never introduces a host-path shape the input did not have. It
// performs no whole-value refusal itself; callers decide what may be
// rewritten. It returns the value and the number of rewritten tokens.
func rewriteLegacyProseSlash(s string) (string, int) {
	if !legacyWireSlashRX.MatchString(s) {
		return s, 0
	}
	before := len(legacyWireSlashRX.FindAllStringIndex(s, -1))
	out, _ := redaction.NormalizeLegacyProsePaths(s)
	out = stripBareRouteSegments(out)
	if out == s {
		return s, 0
	}
	// Defense in depth: the rewrite must not create a new host-path shape.
	if redaction.HasHostAbsolutePath(out) && !redaction.HasHostAbsolutePath(s) {
		return s, 0
	}
	after := len(legacyWireSlashRX.FindAllStringIndex(out, -1))
	return out, max(1, before-after)
}

// normalizeLegacyProseSlash is the pre-gate form of rewriteLegacyProseSlash.
// It refuses to touch a value that contains any host or sandbox absolute path
// according to the gate's own detector, a URL scheme, a home-relative path or
// a backslash, so no host path, drive path or link can ever be disguised as
// prose: those values stay for HOST_ABS_PATH_DENIED and model repair. Paths
// under the current run's known roots were already relativized by the
// policy, so a mixed value is cleaned once its known roots are gone.
func normalizeLegacyProseSlash(s string) (string, int) {
	if !legacyWireSlashRX.MatchString(s) {
		return s, 0
	}
	if redaction.HasHostAbsolutePath(s) || strings.Contains(s, "://") || strings.Contains(s, "~/") || strings.Contains(s, "\\") {
		return s, 0
	}
	return rewriteLegacyProseSlash(s)
}
