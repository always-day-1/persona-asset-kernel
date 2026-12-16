//go:build !darwin

package config

import "path/filepath"

func canonicalPath(p string) (string, error) {
	return filepath.EvalSymlinks(p)
}
