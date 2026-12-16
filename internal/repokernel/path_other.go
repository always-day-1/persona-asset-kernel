//go:build !darwin

package repokernel

import "path/filepath"

func canonicalPath(p string) (string, error) {
	return filepath.EvalSymlinks(p)
}
