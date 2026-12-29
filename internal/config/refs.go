package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Logical handles are the only asset identifiers the L1 transport accepts or
// receives. A repo_ref names a registered root and may add a relative
// structural path below it; a doc_ref names one controlled document.
var (
	refName          = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	host             = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,63}$`)
	explicitSecIDRX  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

func (d *DomainsConfig) validateRefs() error {
	for i, h := range d.DocumentHosts {
		d.DocumentHosts[i] = strings.ToLower(strings.TrimSpace(h))
		if !host.MatchString(d.DocumentHosts[i]) {
			return fmt.Errorf("domains.document_hosts[%d] must be a host name", i)
		}
	}
	for name, root := range d.RepoRefs {
		clean := filepath.Clean(expandHome(strings.TrimSpace(root)))
		if !refName.MatchString(name) || !filepath.IsAbs(clean) {
			return fmt.Errorf("domains.repo_refs.%s must map a lowercase handle to an absolute directory", name)
		}
		if !slices.ContainsFunc(d.ControlledPaths, func(p string) bool {
			return clean == p || strings.HasPrefix(clean, p+string(filepath.Separator)) || pathWithinCanonical(clean, p)
		}) {
			return fmt.Errorf("domains.repo_refs.%s must lie inside domains.controlled_paths", name)
		}
		d.RepoRefs[name] = clean
	}
	seen := map[string]bool{}
	for _, ref := range d.ReadOnlyRefs {
		if d.RepoRefs[ref] == "" && d.DocRefs[ref] == "" {
			return fmt.Errorf("unknown read-only handle")
		}
	}
	// A writable handle on the same tree as a read-only one would let
	// mode=code publish into it under a second name.
	for name, root := range d.RepoRefs {
		if slices.Contains(d.ReadOnlyRefs, name) {
			continue
		}
		for _, ro := range d.ReadOnlyRefs {
			if roRoot := d.RepoRefs[ro]; roRoot != "" {
				overlap, err := pathsOverlapCheck(root, roRoot)
				if err != nil || overlap {
					return fmt.Errorf("domains.repo_refs.%s overlaps read-only handle %s", name, ro)
				}
			}
		}
	}
	for name, id := range d.DocRefs {
		if !refName.MatchString(name) || !slices.Contains(d.ControlledDocs, id) {
			return fmt.Errorf("domains.doc_refs.%s must map a lowercase handle to a controlled_docs ID", name)
		}
		if d.RepoRefs[name] != "" {
			return fmt.Errorf("domains.doc_refs.%s collides with domains.repo_refs.%s", name, name)
		}
		if seen[id] {
			return fmt.Errorf("domains.doc_refs maps one document under two handles")
		}
		seen[id] = true
	}
	if err := d.validateDocProtectedSections(); err != nil {
		return err
	}
	return d.validateAssetHints()
}

// validateDocProtectedSections enforces the narrow per-doc explicit section ID
// deny-list contract: keys must reference explicit controlled_docs IDs and
// entries must be explicit, unique section IDs (never title prefixes or globs).
func (d *DomainsConfig) validateDocProtectedSections() error {
	for docID, sectionIDs := range d.DocProtectedSections {
		if docID == "" || docID != strings.TrimSpace(docID) || !slices.Contains(d.ControlledDocs, docID) {
			return fmt.Errorf("domains.doc_protected_sections.%s must reference an explicit doc ID in domains.controlled_docs", docID)
		}
		seen := make(map[string]bool, len(sectionIDs))
		cleaned := make([]string, 0, len(sectionIDs))
		for _, raw := range sectionIDs {
			if raw == "" || raw != strings.TrimSpace(raw) || !explicitSecIDRX.MatchString(raw) {
				return fmt.Errorf("domains.doc_protected_sections.%s contains invalid explicit section ID %q", docID, raw)
			}
			if seen[raw] {
				return fmt.Errorf("domains.doc_protected_sections.%s contains duplicate section ID %q", docID, raw)
			}
			seen[raw] = true
			cleaned = append(cleaned, raw)
		}
		d.DocProtectedSections[docID] = cleaned
	}
	return nil
}

func (d DomainsConfig) Writable(ref string) bool {
	name, _, _ := strings.Cut(ref, "/")
	if d.RepoRefs[name] == "" && d.DocRefs[name] == "" {
		return false
	}
	if slices.Contains(d.ReadOnlyRefs, name) {
		return false
	}
	if repoRoot := d.RepoRefs[name]; repoRoot != "" {
		if d.IsReadOnlyTarget(ref, repoRoot) {
			return false
		}
	}
	return true
}

// IsReadOnlyTarget reports whether ref or any of its resolved filesystem paths
// matches or overlaps a configured read-only repository handle by handle name,
// canonical disk path (including APFS case-insensitive aliases and symlinks),
// or directory identity (os.SameFile). Resolution errors fail closed (true).
func (d DomainsConfig) IsReadOnlyTarget(ref string, targetPaths ...string) bool {
	name, _, _ := strings.Cut(strings.TrimSpace(ref), "/")
	if name != "" && slices.Contains(d.ReadOnlyRefs, name) {
		return true
	}
	candidates := make([]string, 0, len(targetPaths)+1)
	if name != "" {
		if reg := strings.TrimSpace(d.RepoRefs[name]); reg != "" {
			candidates = append(candidates, reg)
		}
	}
	for _, p := range targetPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			candidates = append(candidates, trimmed)
		}
	}
	if len(candidates) == 0 {
		return false
	}
	for _, ro := range d.ReadOnlyRefs {
		roRoot := strings.TrimSpace(d.RepoRefs[ro])
		if roRoot == "" {
			continue
		}
		for _, cand := range candidates {
			overlap, err := pathsOverlapCheck(cand, roRoot)
			if err != nil || overlap {
				return true
			}
		}
	}
	return false
}

// validateAssetHints bounds operator-authored selection hints and binds them
// to a registered ref. Hints are free text but must stay short and single-line;
// the outbound redaction gate re-checks them before they reach L1.
func (d *DomainsConfig) validateAssetHints() error {
	for ref, hint := range d.AssetHints {
		if d.RepoRefs[ref] == "" && d.DocRefs[ref] == "" {
			return fmt.Errorf("domains.asset_hints.%s must reference a registered repo_ref or doc_ref", ref)
		}
		desc := strings.TrimSpace(hint.Description)
		if desc == "" {
			// An empty description is harmless; keep the trimmed value.
			hint.Description = ""
		} else {
			if strings.ContainsAny(desc, "\x00\r\n") {
				return fmt.Errorf("domains.asset_hints.%s.description must be a single line", ref)
			}
			if utf8.RuneCountInString(desc) > MaxAssetHintDescriptionRunes {
				return fmt.Errorf("domains.asset_hints.%s.description exceeds %d runes", ref, MaxAssetHintDescriptionRunes)
			}
			hint.Description = desc
		}
		keywords := make([]string, 0, len(hint.Keywords))
		seenKW := map[string]bool{}
		for _, raw := range hint.Keywords {
			kw := strings.TrimSpace(raw)
			if kw == "" {
				continue
			}
			if strings.ContainsAny(kw, "\x00\r\n\t /\\:@") || utf8.RuneCountInString(kw) > MaxAssetHintKeywordRunes {
				return fmt.Errorf("domains.asset_hints.%s.keywords entries must be short single tokens without paths or separators", ref)
			}
			key := strings.ToLower(kw)
			if seenKW[key] {
				continue
			}
			seenKW[key] = true
			keywords = append(keywords, kw)
		}
		if len(keywords) > MaxAssetHintKeywords {
			return fmt.Errorf("domains.asset_hints.%s.keywords exceeds %d entries", ref, MaxAssetHintKeywords)
		}
		hint.Keywords = keywords
		d.AssetHints[ref] = hint
	}
	return nil
}

// Secrets lists configured raw identifiers that must never cross to L1:
// controlled roots, registered repository roots, document and folder IDs,
// controlled Git hosts and document hosts.
func (d DomainsConfig) Secrets() []string {
	out := slices.Clone(d.ControlledPaths)
	for _, root := range d.RepoRefs {
		out = append(out, root)
	}
	out = append(out, d.ControlledDocs...)
	out = append(out, d.AllowedFolders...)
	out = append(out, d.ControlledHosts...)
	return append(out, d.DocumentHosts...)
}

// resolveOverlapTarget resolves an absolute path to its canonical disk spelling
// (via F_GETPATH on Darwin) and returns both the canonical full path and the
// deepest existing canonical ancestor (equal to full when the target exists).
// Dangling symlinks and non-ENOENT errors fail closed.
func resolveOverlapTarget(p string) (canonical string, existingAncestor string, err error) {
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return "", "", fmt.Errorf("non-absolute path %q", p)
	}
	info, lerr := os.Lstat(clean)
	if lerr == nil {
		real, cerr := canonicalPath(clean)
		if cerr != nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("dangling or unresolvable symlink %q: %w", p, cerr)
			}
			return "", "", cerr
		}
		return real, real, nil
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", "", lerr
	}
	// Truly missing leaf: walk up to the deepest existing ancestor without
	// tolerating dangling symlinks or permission errors along the way.
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean, cur, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		pinfo, perr := os.Lstat(cur)
		if perr == nil {
			realAnc, cerr := canonicalPath(cur)
			if cerr != nil {
				if pinfo.Mode()&os.ModeSymlink != 0 {
					return "", "", fmt.Errorf("dangling symlink ancestor %q: %w", cur, cerr)
				}
				return "", "", cerr
			}
			full := realAnc
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			return full, realAnc, nil
		}
		if !errors.Is(perr, os.ErrNotExist) {
			return "", "", perr
		}
	}
}

func sameOrAncestorIdentity(childExisting, targetExisting string) (bool, error) {
	targetInfo, err := os.Stat(targetExisting)
	if err != nil {
		return false, err
	}
	for cur := childExisting; ; cur = filepath.Dir(cur) {
		curInfo, err := os.Stat(cur)
		if err != nil {
			return false, err
		}
		if os.SameFile(curInfo, targetInfo) {
			return true, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
	}
	return false, nil
}

func pathWithinCanonical(child, parent string) bool {
	sep := string(filepath.Separator)
	rc, _, errC := resolveOverlapTarget(child)
	rp, ep, errP := resolveOverlapTarget(parent)
	if errC != nil || errP != nil {
		return false
	}
	if rc == rp || strings.HasPrefix(rc, rp+sep) {
		return true
	}
	if ep == rp {
		if _, ec, err := resolveOverlapTarget(child); err == nil {
			if same, serr := sameOrAncestorIdentity(ec, ep); serr == nil && same {
				return true
			}
		}
	}
	return false
}

// pathsOverlapCheck reports whether two cleaned absolute paths are equal or one
// lies below the other, comparing as written, by canonical disk path (F_GETPATH
// on Darwin), and by filesystem directory identity (os.SameFile).
func pathsOverlapCheck(a, b string) (bool, error) {
	sep := string(filepath.Separator)
	within := func(x, y string) bool {
		return x == y || strings.HasPrefix(x, y+sep) || strings.HasPrefix(y, x+sep)
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if within(ca, cb) {
		return true, nil
	}
	ra, ea, errA := resolveOverlapTarget(ca)
	if errA != nil {
		return true, errA
	}
	rb, eb, errB := resolveOverlapTarget(cb)
	if errB != nil {
		return true, errB
	}
	if within(ra, rb) {
		return true, nil
	}
	// Check filesystem directory identity across symlinks, bind mounts,
	// firmlinks, and case-insensitive APFS without false-matching distinct
	// directories on case-sensitive volumes.
	if eb == rb {
		same, err := sameOrAncestorIdentity(ea, eb)
		if err != nil {
			return true, err
		}
		if same {
			return true, nil
		}
	}
	if ea == ra {
		same, err := sameOrAncestorIdentity(eb, ea)
		if err != nil {
			return true, err
		}
		if same {
			return true, nil
		}
	}
	return false, nil
}

// pathsOverlap reports whether two cleaned absolute paths are equal or one
// lies below the other, as written, by canonical disk spelling, or by directory
// identity. Unresolvable paths fail closed (return true).
func pathsOverlap(a, b string) bool {
	overlap, err := pathsOverlapCheck(a, b)
	return err != nil || overlap
}

// Git root precheck error codes. They are stable machine-readable tokens and
// deliberately carry no host paths: validation output must never reveal the
// operator's real absolute directory layout to L1 or logs that leave the host.
const (
	RepoRefNotDirectory = "REPO_REF_NOT_DIRECTORY"
	RepoRefNotGitRepo   = "REPO_REF_NOT_GIT_REPO"
	RepoRefContainerDir = "REPO_REF_CONTAINER_DIR"
	RepoRefGitRootCheck = "REPO_REF_GIT_ROOT_CHECK_FAILED"
)

// RepoRefGitRootIssue is one invalid repo_ref git-root handle. It carries only
// the logical handle and a stable code — never the host absolute path.
type RepoRefGitRootIssue struct {
	Handle string `json:"handle"`
	Code   string `json:"code"`
}

// Error renders the same sanitized, handle/code-only sentence used by
// validate-config and doctor.
func (i RepoRefGitRootIssue) Error() string {
	switch i.Code {
	case RepoRefNotDirectory:
		return fmt.Sprintf("domains.repo_refs.%s invalid (%s): configured path is not an accessible directory", i.Handle, i.Code)
	case RepoRefNotGitRepo:
		return fmt.Sprintf("domains.repo_refs.%s invalid (%s): configured path is not backed by a git repository", i.Handle, i.Code)
	case RepoRefContainerDir:
		return fmt.Sprintf("domains.repo_refs.%s invalid (%s): handle points at a nested/container directory whose git root is an ancestor; point the ref at the specific git worktree root", i.Handle, i.Code)
	default:
		return fmt.Sprintf("domains.repo_refs.%s invalid (%s): configured directory does not match its git worktree root", i.Handle, RepoRefGitRootCheck)
	}
}

// RepoRefGitRootError wraps one issue as an error so errors.Is/As and
// errors.Join keep the typed handle/code available.
type RepoRefGitRootError struct {
	Issue RepoRefGitRootIssue
}

func (e *RepoRefGitRootError) Error() string { return e.Issue.Error() }

// RepoRefGitRootIssues checks EVERY registered repo_ref and returns all
// invalid handles (sorted by handle). Callers that need per-handle diagnostics
// (doctor) use this instead of the first-error Validate helper.
func (d DomainsConfig) RepoRefGitRootIssues() []RepoRefGitRootIssue {
	var issues []RepoRefGitRootIssue
	for _, err := range d.repoRefGitRootErrors() {
		issues = append(issues, err.Issue)
	}
	return issues
}

func (d DomainsConfig) repoRefGitRootErrors() []*RepoRefGitRootError {
	names := make([]string, 0, len(d.RepoRefs))
	for name := range d.RepoRefs {
		names = append(names, name)
	}
	slices.Sort(names)
	var errs []*RepoRefGitRootError
	for _, name := range names {
		raw := strings.TrimSpace(d.RepoRefs[name])
		clean := filepath.Clean(expandHome(raw))
		if issue := validateOneRepoRefGitRoot(name, clean); issue != nil {
			errs = append(errs, &RepoRefGitRootError{Issue: *issue})
		}
	}
	return errs
}

// ValidateRepoRefGitRoots performs a READ-ONLY git root check for every
// registered repo_ref (the map covers both writable handles and handles listed
// in read_only_refs, since every read-only repo handle must name a repo_ref).
//
// A repo_ref must itself be the git top-level (a real repository or linked
// worktree root). A handle pointing at a container directory whose git top
// level is an ancestor (for example a parent folder holding many task
// worktrees) is rejected, because the kernel would authorize and publish into
// the wrong tree. Error text names only the logical handle and a stable code;
// it never includes the host absolute path. All invalid handles are joined so
// validate-config reports every startup blocker in one pass.
func (d DomainsConfig) ValidateRepoRefGitRoots() error {
	errs := make([]error, 0)
	for _, e := range d.repoRefGitRootErrors() {
		errs = append(errs, e)
	}
	return errors.Join(errs...)
}

func validateOneRepoRefGitRoot(name, dir string) *RepoRefGitRootIssue {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return &RepoRefGitRootIssue{Handle: name, Code: RepoRefNotDirectory}
	}
	top, err := gitShowToplevel(dir)
	if err != nil {
		return &RepoRefGitRootIssue{Handle: name, Code: RepoRefNotGitRepo}
	}
	if sameConfigPath(dir, top) {
		return nil
	}
	// The git top level is an ancestor of the configured directory: the handle
	// points inside a larger tree (a container of worktrees), not at a root.
	if hasPathPrefix(dir, top) {
		return &RepoRefGitRootIssue{Handle: name, Code: RepoRefContainerDir}
	}
	return &RepoRefGitRootIssue{Handle: name, Code: RepoRefGitRootCheck}
}

// gitShowToplevel runs a read-only `git rev-parse --show-toplevel`. It never
// surfaces git's stderr (which may embed absolute paths) in the returned error.
func gitShowToplevel(dir string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, gitBin, "-C", dir, "-c", "core.fsmonitor=false", "rev-parse", "--show-toplevel")
	cmd.Env = []string{
		"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func sameConfigPath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && filepath.Clean(ra) == filepath.Clean(rb)
}

func hasCleanPathPrefix(target, prefix string) bool {
	t := filepath.Clean(target)
	p := filepath.Clean(prefix)
	if t == p {
		return true
	}
	if p == string(filepath.Separator) {
		return strings.HasPrefix(t, p)
	}
	return strings.HasPrefix(t, p+string(filepath.Separator))
}

func hasPathPrefix(target, prefix string) bool {
	if hasCleanPathPrefix(target, prefix) {
		return true
	}
	rt, errT := filepath.EvalSymlinks(target)
	rp, errP := filepath.EvalSymlinks(prefix)
	return errT == nil && errP == nil && hasCleanPathPrefix(rt, rp)
}

// RefOverlap describes two registered repo handles whose roots overlap.
type RefOverlap struct {
	FirstHandle  string `json:"first_handle"`
	SecondHandle string `json:"second_handle"`
	FirstPath    string `json:"first_path"`
	SecondPath   string `json:"second_path"`
	// Kind is "writable_readonly" (must fix), "writable_writable" or
	// "readonly_readonly" (nested handles are usually harmless).
	Kind string `json:"kind"`
}

// RefOverlaps returns every overlapping pair of registered repo_refs. It is
// used by the read-only doctor command so the operator sees both logical
// handles and the two roots even when strict validation rejects the config.
func (d DomainsConfig) RefOverlaps() []RefOverlap {
	names := make([]string, 0, len(d.RepoRefs))
	for name := range d.RepoRefs {
		names = append(names, name)
	}
	slices.Sort(names)
	readOnly := func(name string) bool { return slices.Contains(d.ReadOnlyRefs, name) }
	var out []RefOverlap
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			a, b := names[i], names[j]
			pa, pb := d.RepoRefs[a], d.RepoRefs[b]
			if !pathsOverlap(pa, pb) {
				continue
			}
			kind := "writable_writable"
			switch {
			case !readOnly(a) && readOnly(b):
				kind = "writable_readonly"
			case readOnly(a) && !readOnly(b):
				kind = "writable_readonly"
				a, b = b, a
				pa, pb = pb, pa
			case readOnly(a) && readOnly(b):
				kind = "readonly_readonly"
			}
			out = append(out, RefOverlap{
				FirstHandle: a, SecondHandle: b, FirstPath: pa, SecondPath: pb, Kind: kind,
			})
		}
	}
	return out
}
