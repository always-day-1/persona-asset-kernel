package repokernel

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/procenv"
)

// maxGitNameOutput bounds the captured stdout of name-only git queries
// (ls-files / ls-tree / diff --name-only). The kernel already caps the number
// of snapshot files; this additionally prevents a huge repository's listing
// from being fully materialised in memory before parsing.
const maxGitNameOutput = 64 << 20 // 64 MiB

// gitOutputCapped runs a read-only git command and returns its stdout only
// when it stays within cap. Output past the cap is drained (so the child is
// not killed by a broken pipe) and an explicit REPO_GIT_OUTPUT_TOO_LARGE error
// is returned instead of silently truncating a listing.
func (k *Kernel) gitOutputCapped(ctx context.Context, dir string, cap int, args ...string) ([]byte, error) {
	if cap <= 0 {
		cap = maxGitNameOutput
	}
	cmd := k.gitCommand(ctx, dir, args...)
	stdout := procenv.LimitedBuffer{Max: cap}
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if stdout.Exceeded() {
		return nil, fmt.Errorf("REPO_GIT_OUTPUT_TOO_LARGE: %s", strings.Join(args, " "))
	}
	return stdout.Bytes(), nil
}
