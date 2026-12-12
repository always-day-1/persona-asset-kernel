package repokernel

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

func (k *Kernel) recipe(name string, seconds int) ([]string, error) {
	if seconds < 0 || seconds > 180 {
		return nil, errors.New("GATE_POLICY_DENIED: expected a configured preset and timeout of 0..180 seconds")
	}
	return k.cfg.Gates.Recipe(name)
}

func (k *Kernel) validateRecipes(gates []packet.ExecutableGate) error {
	for _, gate := range gates {
		if _, err := k.recipe(gate.Command, gate.TimeoutSeconds); err != nil {
			return err
		}
	}
	return nil
}

type gateOutput []byte

func (out *gateOutput) Write(data []byte) (int, error) {
	const capBytes = 64 << 10
	*out = append(*out, data...)
	if len(*out) > capBytes {
		*out = (*out)[len(*out)-capBytes:]
	}
	return len(data), nil
}

func (snap *wtSnapshot) materialize(root string) error {
	for rel, state := range snap.files {
		full, err := safeJoin(root, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, state.data, state.mode); err != nil {
			return err
		}
		if err := os.Chmod(full, state.mode); err != nil {
			return err
		}
	}
	return nil
}

func (snap *wtSnapshot) inspectGate(root string, globs []string, result *VerifyGateResult) error {
	remaining := int64(maxTreeBytes)
	seen := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || !entry.Type().IsRegular() || len(seen) >= maxTreeFiles {
			return errScope
		}
		state, err := readObject(root, rel, remaining)
		if err != nil {
			return err
		}
		remaining -= int64(len(state.data))
		seen[rel] = true
		before := snap.files[rel]
		if !before.exists && matchesAnyGlob(globs, rel) {
			result.ByproductsCleaned++
		} else if !state.equal(before) {
			result.SideEffectsReverted++
		}
		return nil
	})
	if err != nil {
		return err
	}
	for rel := range snap.files {
		if !seen[rel] {
			result.SideEffectsReverted++
		}
	}
	if result.SideEffectsReverted != 0 {
		result.Passed = false
		result.RuleCodes = append(result.RuleCodes, packet.CodeGateSideEffect)
	}
	return nil
}

func (k *Kernel) runGate(ctx context.Context, run gateRun) (res VerifyGateResult, output string, err error) {
	res = VerifyGateResult{Gate: run.gate, ExitCode: 126, RuleCodes: []string{"GATE_COMMAND_DENIED"}}
	argv, err := k.recipe(run.gate, run.timeoutSeconds)
	if err != nil {
		return res, "", err
	}
	if run.timeoutSeconds == 0 {
		run.timeoutSeconds = 180
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(run.timeoutSeconds)*time.Second)
	defer cancel()
	res.RuleCodes = []string{"GATE_SNAPSHOT_FAILED"}
	if run.snapshot == nil {
		run.snapshot, err = k.takeSnapshot(runCtx, run.worktree)
		if err != nil {
			return res, "", err
		}
	}
	scratch, err := os.MkdirTemp("/tmp", "asset-kernel-gate-")
	if err != nil {
		return res, "", err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(scratch); cleanupErr != nil {
			res.Passed = false
			res.RuleCodes = []string{"GATE_CLEANUP_FAILED"}
			err = cleanupErr
		}
	}()
	if err := run.snapshot.materialize(scratch); err != nil {
		return res, "", err
	}
	cmd, err := k.gateCommand(runCtx, scratch, argv)
	if err != nil {
		res.RuleCodes = []string{"GATE_SANDBOX_FAILED"}
		return res, "", err
	}
	var stdout, stderr gateOutput
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	runErr := cmd.Run()
	res.DurationMs = time.Since(start).Milliseconds()
	output = string(stdout) + string(stderr)
	switch {
	case runCtx.Err() != nil:
		res.ExitCode, res.RuleCodes = 124, []string{"GATE_TIMEOUT"}
	case runErr != nil && (cmd.ProcessState == nil || strings.HasPrefix(string(stderr), "bwrap:")):
		res.RuleCodes = []string{"GATE_SANDBOX_FAILED"}
		return res, "", errors.New("GATE_SANDBOX_FAILED")
	case runErr != nil:
		res.ExitCode = cmd.ProcessState.ExitCode()
		res.RuleCodes = classifyGateFailureCodes(argv[0], res.ExitCode, output)
		res.DiagnosticExcerpt = gateDiagnostic(argv, run.snapshot, string(stderr), cmd.ProcessState.String())
	default:
		res.ExitCode, res.Passed, res.RuleCodes = 0, true, []string{"GATE_PASS"}
	}
	globs := append(slices.Clone(k.cfg.Gates.ByproductGlobs), run.byproducts...)
	if err := run.snapshot.inspectGate(scratch, globs, &res); err != nil {
		res.Passed = false
		res.RuleCodes = []string{"GATE_SIDE_EFFECT_UNVERIFIED"}
		return res, "", err
	}
	return res, output, nil
}
