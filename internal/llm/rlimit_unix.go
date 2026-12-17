//go:build (linux || darwin) && (amd64 || arm64)

package llm

import (
	"fmt"
	"syscall"
)

type rlimitSpec struct {
	name     string
	resource int
	limit    uint64
}

var sandboxResourceLimits = []rlimitSpec{
	{name: "RLIMIT_CORE", resource: syscall.RLIMIT_CORE, limit: 0},
	{name: "RLIMIT_FSIZE", resource: syscall.RLIMIT_FSIZE, limit: 1 << 30}, // 1 GiB, matches Linux prlimit gateFileSizeLimit
	{name: "RLIMIT_NOFILE", resource: syscall.RLIMIT_NOFILE, limit: 4096},  // matches Linux prlimit gateOpenFilesLimit
}

// ApplySandboxResourceLimits caps core dumps, single-file writes, and open file
// descriptors (both soft and hard limits) inside the sandboxed agent-relay
// subprocess, propagates any syscall failure, and verifies effective hard
// limits before the child process is started. Stricter inherited soft or hard
// limits are always preserved (never raised).
func ApplySandboxResourceLimits() error {
	return applySandboxResourceLimitsWith(syscall.Getrlimit, syscall.Setrlimit)
}

func applySandboxResourceLimitsWith(
	getrlimit func(int, *syscall.Rlimit) error,
	setrlimit func(int, *syscall.Rlimit) error,
) error {
	for _, spec := range sandboxResourceLimits {
		var inherited syscall.Rlimit
		if err := getrlimit(spec.resource, &inherited); err != nil {
			return fmt.Errorf("SANDBOX_FAILED: getrlimit %s: %w", spec.name, err)
		}
		want := inherited
		if want.Max > spec.limit {
			want.Max = spec.limit
		}
		if want.Cur > want.Max {
			want.Cur = want.Max
		}
		if err := setrlimit(spec.resource, &want); err != nil {
			return fmt.Errorf("SANDBOX_FAILED: setrlimit %s: %w", spec.name, err)
		}
		var effective syscall.Rlimit
		if err := getrlimit(spec.resource, &effective); err != nil {
			return fmt.Errorf("SANDBOX_FAILED: verify getrlimit %s: %w", spec.name, err)
		}
		if effective.Max > want.Max || effective.Max > spec.limit || effective.Cur > effective.Max || effective.Cur > want.Cur {
			return fmt.Errorf("SANDBOX_FAILED: %s hard limit not enforced (got cur=%d max=%d, want <= %d/%d)",
				spec.name, effective.Cur, effective.Max, want.Cur, want.Max)
		}
	}
	return nil
}
