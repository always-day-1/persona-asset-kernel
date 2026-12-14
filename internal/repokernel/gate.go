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
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

// gateBatch holds the writable Go build cache shared by the gates of one
// turn. reset drops it between turns so no turn's gates read a cache an
// earlier turn's code could have written.
type gateBatch struct {
	goCache string
}

func (batch *gateBatch) close() {
	batch.reset()
}

func (batch *gateBatch) reset() {
	if batch.goCache != "" {
		_ = forceRemoveAll(batch.goCache)
		batch.goCache = ""
	}
}

// forceRemoveAll restores owner access to every directory below root before
// removing it, so a gate that left read-only directories cannot pin its
// scratch tree on disk.
func forceRemoveAll(root string) error {
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else if err != nil && path != root {
			if info, statErr := os.Lstat(path); statErr == nil && info.IsDir() {
				_ = os.Chmod(path, 0o700)
				return nil
			}
		}
		return nil
	})
	return os.RemoveAll(root)
}

func (k *Kernel) contractGate(ctx context.Context, batch *gateBatch, cache gateCache, snap *wtSnapshot, gate packet.ExecutableGate) (VerifyGateResult, error) {
	if len(gate.ByproductGlobs) == 0 && gate.TimeoutSeconds == 0 {
		if result, ok := cache[gate.Command]; ok {
			return result, nil
		}
	}
	result, _, err := k.runGate(ctx, gateRun{
		gate: gate.Command, timeoutSeconds: gate.TimeoutSeconds, byproducts: gate.ByproductGlobs,
		snapshot: snap, batch: batch,
	})
	if err == nil {
		cache.keep(gate, result)
	}
	return result, err
}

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
	// Only links that resolve inside the copy are recreated; the copy is the
	// sandbox's whole view, so no link can reach the controlled tree.
	for rel, target := range snap.links {
		if !inTreeLink(rel, target) {
			continue
		}
		full, err := safeJoin(root, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.Symlink(target, full); err != nil {
			return err
		}
	}
	return nil
}

func (snap *wtSnapshot) inspectGate(root string, globs []string, result *VerifyGateResult) error {
	remaining := int64(maxTreeBytes)
	seen := make(map[string]bool)
	seenLinks := make(map[string]bool)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err == nil && entry.Type()&fs.ModeSymlink != 0 {
			seenLinks[rel] = true
			if target, readErr := os.Readlink(path); readErr != nil || target != snap.links[rel] || !inTreeLink(rel, target) {
				result.SideEffectsReverted++
			}
			return nil
		}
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
	for rel, target := range snap.links {
		if inTreeLink(rel, target) && !seenLinks[rel] {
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
		if cleanupErr := forceRemoveAll(scratch); cleanupErr != nil {
			res.Passed = false
			res.RuleCodes = []string{"GATE_CLEANUP_FAILED"}
			err = cleanupErr
		}
	}()
	if err := run.snapshot.materialize(scratch); err != nil {
		return res, "", err
	}
	workdir := k.cfg.Gates.PresetDirs[run.gate]
	if workdir != "" {
		if info, statErr := os.Lstat(filepath.Join(scratch, workdir)); statErr != nil || !info.IsDir() {
			res.RuleCodes = []string{"GATE_PRESET_DIR_MISSING"}
			return res, "", nil
		}
	}
	cache := ""
	if argv[0] == "go" && run.batch != nil {
		if run.batch.goCache == "" {
			run.batch.goCache, err = os.MkdirTemp("/tmp", "asset-kernel-gocache-")
			if err != nil {
				return res, "", err
			}
		}
		cache = run.batch.goCache
	}
	cmd, err := k.cachedGateCommand(runCtx, scratch, workdir, argv, cache)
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
		res.Diagnostic = &receipt.GateDiagnostic{Category: "EXIT", Gate: run.gate, RuleCode: "GATE_TIMEOUT"}
	case runErr != nil && (cmd.ProcessState == nil || sandboxStartFailed(string(stderr))):
		res.RuleCodes = []string{"GATE_SANDBOX_FAILED"}
		return res, "", errors.New("GATE_SANDBOX_FAILED")
	case runErr != nil:
		res.ExitCode = cmd.ProcessState.ExitCode()
		res.RuleCodes = classifyGateFailureCodes(argv[0], res.ExitCode, output)
		res.Diagnostic = gateDiagnostic(run.gate, argv, workdir, run.snapshot, string(stdout), string(stderr))
		if !receipt.ValidDiagnostic(res.Diagnostic) {
			res.Diagnostic = &receipt.GateDiagnostic{Category: "EXIT", Gate: run.gate, RuleCode: "GATE_EXIT_NONZERO"}
		}
	default:
		res.ExitCode, res.Passed, res.RuleCodes = 0, true, []string{"GATE_PASS"}
	}
	globs := append(slices.Clone(k.cfg.Gates.ByproductGlobs), run.byproducts...)
	if argv[0] == "cargo" {
		globs = append(globs, filepath.Join(workdir, "Cargo.lock"))
	}
	if err := run.snapshot.inspectGate(scratch, globs, &res); err != nil {
		res.Passed = false
		res.RuleCodes = []string{"GATE_SIDE_EFFECT_UNVERIFIED"}
		return res, "", err
	}
	return res, output, nil
}

func sandboxStartFailed(stderr string) bool {
	return strings.HasPrefix(stderr, "bwrap:") || strings.HasPrefix(stderr, "prlimit:")
}
