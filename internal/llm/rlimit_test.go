//go:build (linux || darwin) && (amd64 || arm64)

package llm

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

func TestApplySandboxResourceLimitsErrorsAndStricterInherited(t *testing.T) {
	// 1. Standard case: high inherited limits get capped to target bounds and verified.
	state := map[int]syscall.Rlimit{
		syscall.RLIMIT_CORE:   {Cur: 1024, Max: 4096},
		syscall.RLIMIT_FSIZE:  {Cur: 4 << 30, Max: 8 << 30},
		syscall.RLIMIT_NOFILE: {Cur: 10240, Max: 65536},
	}
	get := func(res int, out *syscall.Rlimit) error {
		*out = state[res]
		return nil
	}
	set := func(res int, in *syscall.Rlimit) error {
		state[res] = *in
		return nil
	}
	if err := applySandboxResourceLimitsWith(get, set); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state[syscall.RLIMIT_CORE].Max != 0 || state[syscall.RLIMIT_CORE].Cur != 0 {
		t.Fatalf("RLIMIT_CORE not zeroed: %+v", state[syscall.RLIMIT_CORE])
	}
	if state[syscall.RLIMIT_FSIZE].Max != 1<<30 || state[syscall.RLIMIT_FSIZE].Cur != 1<<30 {
		t.Fatalf("RLIMIT_FSIZE not capped: %+v", state[syscall.RLIMIT_FSIZE])
	}
	if state[syscall.RLIMIT_NOFILE].Max != 4096 || state[syscall.RLIMIT_NOFILE].Cur != 4096 {
		t.Fatalf("RLIMIT_NOFILE not capped: %+v", state[syscall.RLIMIT_NOFILE])
	}

	// 2. Stricter inherited soft & hard limits MUST be preserved (never raised).
	strict := map[int]syscall.Rlimit{
		syscall.RLIMIT_CORE:   {Cur: 0, Max: 0},
		syscall.RLIMIT_FSIZE:  {Cur: 16 << 20, Max: 64 << 20},
		syscall.RLIMIT_NOFILE: {Cur: 256, Max: 512},
	}
	strictSet := func(res int, in *syscall.Rlimit) error {
		if in.Max > strict[res].Max || in.Cur > strict[res].Cur {
			return errors.New("attempted to raise stricter inherited limit")
		}
		strict[res] = *in
		return nil
	}
	if err := applySandboxResourceLimitsWith(func(res int, out *syscall.Rlimit) error { *out = strict[res]; return nil }, strictSet); err != nil {
		t.Fatalf("stricter inherited limits failed: %v", err)
	}
	if strict[syscall.RLIMIT_NOFILE].Cur != 256 || strict[syscall.RLIMIT_NOFILE].Max != 512 {
		t.Fatalf("stricter RLIMIT_NOFILE altered: %+v", strict[syscall.RLIMIT_NOFILE])
	}

	// 3. Getrlimit failure MUST propagate.
	if err := applySandboxResourceLimitsWith(
		func(int, *syscall.Rlimit) error { return errors.New("getrlimit boom") },
		set,
	); err == nil || !strings.Contains(err.Error(), "getrlimit") {
		t.Fatalf("expected getrlimit error propagation, got %v", err)
	}

	// 4. Setrlimit failure MUST propagate.
	if err := applySandboxResourceLimitsWith(
		get,
		func(int, *syscall.Rlimit) error { return errors.New("setrlimit EPERM") },
	); err == nil || !strings.Contains(err.Error(), "setrlimit") {
		t.Fatalf("expected setrlimit error propagation, got %v", err)
	}

	// 5. Silent kernel refusal (effective hard limit stays above cap after setrlimit) MUST fail closed.
	ignored := map[int]syscall.Rlimit{
		syscall.RLIMIT_CORE:   {Cur: 0, Max: 0},
		syscall.RLIMIT_FSIZE:  {Cur: 1 << 30, Max: 1 << 30},
		syscall.RLIMIT_NOFILE: {Cur: 8192, Max: 65536},
	}
	if err := applySandboxResourceLimitsWith(
		func(res int, out *syscall.Rlimit) error { *out = ignored[res]; return nil },
		func(int, *syscall.Rlimit) error { return nil }, // no-op setrlimit
	); err == nil || !strings.Contains(err.Error(), "hard limit not enforced") {
		t.Fatalf("expected verification error when hard limit not lowered, got %v", err)
	}
}
