//go:build (linux || darwin) && (amd64 || arm64)

package llm

import "syscall"

// ApplySandboxResourceLimits caps core dumps, single-file writes, and open file
// descriptors (both soft and hard limits) inside the sandboxed agent-relay
// subprocess so macOS matches Linux prlimit bounds without mutating in-process
// test hosts.
func ApplySandboxResourceLimits() {
	const (
		maxFileSize  = uint64(1 << 30) // 1 GiB, matches Linux prlimit gateFileSizeLimit
		maxOpenFiles = uint64(4096)    // matches Linux prlimit gateOpenFilesLimit
	)
	lowerLimit := func(resource int, limit uint64) {
		var rlim syscall.Rlimit
		if syscall.Getrlimit(resource, &rlim) != nil {
			return
		}
		if rlim.Max > limit {
			rlim.Max = limit
		}
		if rlim.Cur > rlim.Max {
			rlim.Cur = rlim.Max
		}
		_ = syscall.Setrlimit(resource, &rlim)
	}
	lowerLimit(syscall.RLIMIT_CORE, 0)
	lowerLimit(syscall.RLIMIT_FSIZE, maxFileSize)
	lowerLimit(syscall.RLIMIT_NOFILE, maxOpenFiles)
}
