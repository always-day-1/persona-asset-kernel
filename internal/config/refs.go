package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Logical handles are the only asset identifiers the L1 transport accepts or
// receives. A repo_ref names a registered root and may add a relative
// structural path below it; a doc_ref names one controlled document.
var (
	refName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	refPath = regexp.MustCompile(`^\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*(?:/\.?[A-Za-z0-9_][A-Za-z0-9_.@+-]*)*$`)
	host    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}\.)+[a-z]{2,63}$`)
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

// RepoPath resolves "<ref>" or "<ref>/<relative/path>" to an absolute path.
func (d DomainsConfig) RepoPath(ref string) (string, bool) {
	name, rel, nested := strings.Cut(ref, "/")
	rel = strings.TrimSuffix(rel, "/")
	root, ok := d.RepoRefs[name]
	if !ok || !refName.MatchString(name) || nested && !refPath.MatchString(rel) {
		return "", false
	}
	if !nested {
		return root, true
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.EqualFold(part, ".git") {
			return "", false
		}
	}
	return filepath.Join(root, filepath.FromSlash(rel)), true
}

// DocID resolves a doc_ref to its controlled document ID.
func (d DomainsConfig) DocID(ref string) (string, bool) {
	id, ok := d.DocRefs[ref]
	return id, ok && refName.MatchString(ref)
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
