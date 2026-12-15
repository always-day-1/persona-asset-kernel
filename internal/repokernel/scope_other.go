//go:build !linux && !darwin

package repokernel

import (
	"errors"
	"os"
)

var errUnsupportedOS = errors.New("SANDBOX_FAILED: pinned repository access requires Linux or macOS")

func verifyPinnedParent(_ *os.File, _ string) error {
	return errUnsupportedOS
}

func pinParent(_, _ string, _ *[]string) (*os.File, string, error) {
	return nil, "", errUnsupportedOS
}

func readLinkObject(_, _ string) (string, error) {
	return "", errUnsupportedOS
}

func readObject(_, _ string, _ int64) (fileState, error) {
	return fileState{}, errUnsupportedOS
}
