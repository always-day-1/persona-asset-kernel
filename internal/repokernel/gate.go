package repokernel

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

func parseSafeCommand(raw string, allowed []string) ([]string, error) {
	if !slices.Contains(allowed, "go") || (raw != "go test ./..." && raw != "go vet ./...") {
		return nil, errors.New("GATE_POLICY_DENIED: unsupported recipe")
	}
	return strings.Fields(raw), nil
}

func (k *Kernel) recipe(name string, seconds int) ([]string, error) {
	raw := k.cfg.Gates.Presets[name]
	if seconds < 0 || seconds > 180 || !(name == "go_test" && raw == "go test ./..." || name == "go_vet" && raw == "go vet ./...") {
		return nil, errors.New("GATE_POLICY_DENIED: expected a configured preset and timeout of 0..180 seconds")
	}
	return parseSafeCommand(raw, k.cfg.Gates.AllowedCommands)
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

func gateCommand(ctx context.Context, dir string, argv []string) *exec.Cmd {
	args := []string{
		"--die-with-parent", "--new-session", "--unshare-all", "--unshare-user", "--uid", "65534", "--gid", "65534",
		"--ro-bind", "/usr/local/go", "/usr/local/go", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--bind", dir, "/work", "--chdir", "/work", "--", "/usr/local/go/bin/go",
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", append(args, argv[1:]...)...)
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=/usr/local/go/bin", "HOME=/tmp", "TMPDIR=/tmp", "GOCACHE=/tmp/cache", "GOPATH=/tmp/gopath",
		"GOMAXPROCS=8", "GOTOOLCHAIN=local", "GOENV=off", "GOWORK=off", "GOPROXY=off",
		"GOFLAGS=-buildvcs=false -mod=readonly", "CGO_ENABLED=0", "GOTELEMETRY=off",
	}
	return cmd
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
		run.snapshot, err = takeSnapshot(runCtx, run.worktree)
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
	cmd := gateCommand(runCtx, scratch, argv)
	var combined gateOutput
	cmd.Stdout, cmd.Stderr = &combined, &combined
	start := time.Now()
	runErr := cmd.Run()
	res.DurationMs = time.Since(start).Milliseconds()
	output = string(combined)
	switch {
	case runCtx.Err() != nil:
		res.ExitCode, res.RuleCodes = 124, []string{"GATE_TIMEOUT"}
	case runErr != nil && (cmd.ProcessState == nil || strings.HasPrefix(output, "bwrap:")):
		res.RuleCodes = []string{"GATE_SANDBOX_FAILED"}
		return res, "", errors.New("GATE_SANDBOX_FAILED")
	case runErr != nil:
		res.ExitCode = cmd.ProcessState.ExitCode()
		res.RuleCodes = classifyGateFailureCodes(argv[0], res.ExitCode, output)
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
