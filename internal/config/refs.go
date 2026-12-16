package config

import (
	"fmt"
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
			return clean == p || strings.HasPrefix(clean, p+string(filepath.Separator))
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
			if roRoot := d.RepoRefs[ro]; roRoot != "" && pathsOverlap(root, roRoot) {
				return fmt.Errorf("domains.repo_refs.%s overlaps read-only handle %s", name, ro)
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
	return (d.RepoRefs[name] != "" || d.DocRefs[name] != "") && !slices.Contains(d.ReadOnlyRefs, name)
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

// pathsOverlap reports whether two cleaned absolute paths are equal or one
// lies below the other, as written or after resolving symlinks.
func pathsOverlap(a, b string) bool {
	sep := string(filepath.Separator)
	within := func(x, y string) bool {
		return x == y || strings.HasPrefix(x, y+sep) || strings.HasPrefix(y, x+sep)
	}
	if within(a, b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && within(ra, rb)
}
