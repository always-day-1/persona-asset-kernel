//go:build !linux && !darwin

package repokernel

import (
	"errors"
	"os"
)

var errUnsupportedPlatform = errors.New("PLATFORM_UNSUPPORTED: pinned repository access requires linux or darwin")

func verifyPinnedParent(_ string, _ *os.File, _ string) error { return errUnsupportedPlatform }

func pinParent(_, _ string, _ *[]createdDir) (*os.File, string, error) {
	return nil, "", errUnsupportedPlatform
}

func pinParentChecked(_, _ string, _ *[]createdDir, _ map[string]createdDir) (*os.File, string, error) {
	return nil, "", errUnsupportedPlatform
}

func pinDir(_, _ string, _ *[]createdDir) (*os.File, error) {
	return nil, errUnsupportedPlatform
}

func pinDirChecked(_, _ string, _ *[]createdDir, _ map[string]createdDir) (*os.File, error) {
	return nil, errUnsupportedPlatform
}

func createTempInPinned(_ *os.File, _ string, _ os.FileMode, _ []byte) (string, func(), error) {
	return "", nil, errUnsupportedPlatform
}

func statRegularInPinned(_ *os.File, _ string) error { return errUnsupportedPlatform }

func readStateInPinned(_ *os.File, _ string) (fileState, error) {
	return fileState{}, errUnsupportedPlatform
}

func removeInPinned(_ *os.File, _ string) error { return errUnsupportedPlatform }

func renameInPinned(_ *os.File, _, _ string) error { return errUnsupportedPlatform }

func removeDirInPinned(_ *os.File, _ string, _ createdDir) error { return errUnsupportedPlatform }

func readLinkObject(_, _ string) (string, error) {
	return "", errUnsupportedPlatform
}

func readObject(_, _ string, _ int64) (fileState, error) {
	return fileState{}, errUnsupportedPlatform
}
