//go:build !darwin

package llm

import "path/filepath"

func canonicalPath(p string) (string, error) {
	return filepath.EvalSymlinks(p)
}
