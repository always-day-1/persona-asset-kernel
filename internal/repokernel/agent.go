package repokernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/packet"
)

// agentPacket reports whether a packet runs as a worktree agent session.
func (k *Kernel) agentPacket(pool string) bool {
	agents, ok := k.llm.(llm.AgentPools)
	return ok && agents.AgentPool(pool)
}

// agentLauncher builds the session sandbox: no network but loopback, no host
// home, no controlled tree; only the work copy is writable. The kernel gates
// re-run every check on the harvested delta afterwards.
func (k *Kernel) agentLauncher(work, workdir string) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
		launcher, err := k.executable("bwrap")
		if err != nil {
			return nil, err
		}
		limiter, err := trustedExecutable("prlimit")
		if err != nil {
			return nil, err
		}
		args := []string{
			"--fsize=" + gateFileSizeLimit + ":" + gateFileSizeLimit, "--nofile=" + gateOpenFilesLimit + ":" + gateOpenFilesLimit,
			"--core=0:0", "--", launcher,
			"--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--dev", "/dev", "--proc", "/proc",
		}
		if launcherSupports(launcher, "--size") {
			args = append(args, "--size", gateTmpfsBytes)
		}
		args = append(args, "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr")
		for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
			if target, err := os.Readlink(dir); err == nil {
				args = append(args, "--symlink", target, dir)
			} else if _, err := os.Stat(dir); err == nil {
				args = append(args, "--ro-bind", dir, dir)
			}
		}
		for _, file := range []string{"/etc/passwd", "/etc/group", "/etc/ld.so.cache", "/etc/localtime"} {
			if _, err := os.Stat(file); err == nil {
				args = append(args, "--ro-bind", file, file)
			}
		}
		for _, mount := range mounts {
			bind := "--ro-bind"
			if mount.Writable {
				bind = "--bind"
			}
			args = append(args, bind, mount.Source, mount.Target)
		}
		env = append(env, "PATH=/sdk/bin:/usr/local/bin:/usr/bin:/bin")
		if sdk, err := k.goSDK(work, workdir); err == nil && k.runtimeDir(sdk) == nil {
			args = append(args, "--ro-bind", sdk, "/sdk")
			env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOTOOLCHAIN=local",
				"GOENV=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GONOSUMDB=*", "GOTELEMETRY=off",
				"GOFLAGS=-buildvcs=false -mod=readonly")
			for _, candidate := range k.cfg.Gates.ModCacheDir {
				if k.runtimeDir(filepath.Join(candidate, "cache", "download")) == nil {
					args = append(args, "--ro-bind", candidate, "/modules")
					env = append(env, "GOMODCACHE=/modules")
					break
				}
			}
		}
		args = append(args, "--bind", work, "/work", "--chdir", "/work", "--")
		cmd := exec.CommandContext(ctx, limiter, append(args, argv...)...)
		cmd.Dir, cmd.Env = "/", env
		return cmd, nil
	}
}

// agentTurn is the harvested result of one session.
type agentTurn struct {
	next               *wtSnapshot
	reverted           int
	strippedByproducts int
}

// isDependencyDir reports whether dirName is a configured dependency/cache
// byproduct directory that is not explicitly permitted by allowed.
func isDependencyDir(relDir, dirName string, depDirs, allowed []string) bool {
	matched := false
	for _, d := range depDirs {
		if dirName == d {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	normDir := normalizeRelPath(relDir)
	for _, a := range allowed {
		cleanA := strings.TrimSuffix(normalizeRelPath(a), "/")
		if cleanA == "" {
			continue
		}
		if normDir == cleanA || strings.HasPrefix(normDir, cleanA+"/") || strings.HasPrefix(cleanA, normDir+"/") {
			return false
		}
	}
	return true
}

func (k *Kernel) effectiveDepDirs(override []string) []string {
	if len(override) > 0 {
		return override
	}
	if k != nil && k.cfg != nil && len(k.cfg.Sidecar.DependencyByproductDirs) > 0 {
		return k.cfg.Sidecar.DependencyByproductDirs
	}
	return config.DefaultDependencyByproductDirs
}

// harvestAgent reads the session copy back. Changes inside allowed paths
// become the packet delta; anything else, links, dependency byproducts and
// non-regular files are dropped and counted.
func (k *Kernel) harvestAgent(work string, base *wtSnapshot, allowed []string) (agentTurn, error) {
	return k.harvestAgentWithDeps(work, base, allowed, nil)
}

func (k *Kernel) harvestAgentWithDeps(work string, base *wtSnapshot, allowed, depDirsOverride []string) (agentTurn, error) {
	next := base.edit()
	turn := agentTurn{next: next}
	globs := k.cfg.Gates.ByproductGlobs
	depDirs := k.effectiveDepDirs(depDirsOverride)
	baseTrackedDirs := map[string]bool{}
	for rel := range base.files {
		for dir := filepath.Dir(rel); dir != "." && dir != "/"; dir = filepath.Dir(dir) {
			baseTrackedDirs[filepath.ToSlash(dir)] = true
		}
	}
	seen := map[string]bool{}
	remaining := int64(maxTreeBytes)
	err := filepath.WalkDir(work, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(work, full)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return fs.SkipDir
			}
			if isDependencyDir(rel, entry.Name(), depDirs, allowed) && !baseTrackedDirs[rel] {
				turn.strippedByproducts++
				return fs.SkipDir
			}
			return nil
		}
		if len(seen) >= maxTreeFiles {
			return errors.New("REPO_SNAPSHOT_TOO_LARGE")
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			if target, err := os.Readlink(full); err != nil || target != base.links[rel] {
				if isDependencyPath(rel, depDirs, allowed) {
					turn.strippedByproducts++
				} else {
					turn.reverted++
				}
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			turn.reverted++
			return nil
		}
		before := base.files[rel]
		if !before.exists && isDependencyPath(rel, depDirs, allowed) {
			turn.strippedByproducts++
			return nil
		}
		if !before.exists && matchesAnyGlob(globs, rel) {
			turn.strippedByproducts++
			return nil
		}
		state, err := readObject(work, rel, remaining)
		if err != nil {
			return err
		}
		remaining -= int64(len(state.data))
		seen[rel] = true
		state.mode = 0o644
		if before.exists && before.mode&0o111 != 0 {
			state.mode = before.mode
		}
		switch {
		case before.exists && string(before.data) == string(state.data):
		case len(allowed) == 0 || pathAllowed(rel, allowed):
			next.files[rel] = state
		default:
			turn.reverted++
		}
		return nil
	})
	if err != nil {
		return turn, err
	}
	for rel := range base.files {
		if seen[rel] {
			continue
		}
		if len(allowed) == 0 || pathAllowed(rel, allowed) {
			delete(next.files, rel)
		} else {
			turn.reverted++
		}
	}
	return turn, nil
}

// isDependencyPath reports whether any directory segment of rel belongs to
// depDirs without being explicitly covered by allowed.
func isDependencyPath(rel string, depDirs, allowed []string) bool {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	prefix := ""
	for i := 0; i < len(parts); i++ {
		if prefix == "" {
			prefix = parts[i]
		} else {
			prefix = prefix + "/" + parts[i]
		}
		if isDependencyDir(prefix, parts[i], depDirs, allowed) {
			return true
		}
	}
	return false
}

// agentGates describes the presets the session may reproduce locally.
func (k *Kernel) agentGates(gates []packet.ExecutableGate) []map[string]string {
	var out []map[string]string
	for _, gate := range gates {
		recipe, ok := k.cfg.Gates.Presets[gate.Command]
		if !ok {
			continue
		}
		out = append(out, map[string]string{"id": gate.ID, "command": recipe, "dir": k.cfg.Gates.PresetDirs[gate.Command]})
	}
	return out
}

const agentSystemPrompt = `You are the in-domain engineer of a code change packet. Work only inside /work, a private copy of the repository without network access.
Inspect the code with the file and search tools, make the change, then build and run the listed gate commands and focused tests with Bash, and repair every failure until they pass.
Rules: change files only under allowed_paths; edits elsewhere are discarded. Add or update tests when the intent asks for behaviour changes. Do not use git, network or package downloads.
The kernel re-runs every gate offline and checks the acceptance contract on your final files.
Finish with a short plain status line in Chinese without code, file contents, paths outside the repository or secrets.`

// agentPrompt is the session task: intent, scope, contract and the previous
// kernel verdict. File contents are read by the session itself.
func (k *Kernel) agentPrompt(req RepoExecPacketRequest, allowed []string, contract map[string]any, gates []packet.ExecutableGate, turn, maxTurns int, previous []string, feedback string) string {
	payload, _ := json.MarshalIndent(map[string]any{
		"intent":                 req.Intent,
		"spec_ref":               req.SpecRef,
		"allowed_paths":          allowed,
		"acceptance_contract":    contract,
		"gate_commands":          k.agentGates(gates),
		"kernel_turn":            fmt.Sprintf("%d/%d", turn, maxTurns),
		"previous_error_codes":   previous,
		"previous_gate_feedback": feedback,
	}, "", "  ")
	return "Packet:\n" + string(payload) + "\n" + strings.Repeat("-", 8) +
		"\nStart by locating the relevant code; when previous_gate_feedback is present, reproduce that failure first."
}

// agentEdit runs one session on a private copy of the current packet tree
// and harvests the in-scope delta. The copy is removed before returning.
func (k *Kernel) agentEdit(ctx context.Context, view repoSnapshotView, allowed []string, gates []packet.ExecutableGate, req llm.CompletionRequest) (agentTurn, llm.CompletionResponse, error) {
	work, err := os.MkdirTemp("", "asset-kernel-agent-work-")
	if err != nil {
		return agentTurn{}, llm.CompletionResponse{}, err
	}
	defer forceRemoveAll(work)
	if err := view.after.materialize(work); err != nil {
		return agentTurn{}, llm.CompletionResponse{}, err
	}
	workdir := ""
	for _, gate := range gates {
		if dir := k.cfg.Gates.PresetDirs[gate.Command]; dir != "" {
			workdir = dir
			break
		}
	}
	req.Agent = &llm.AgentSpec{Launch: k.agentLauncher(work, workdir)}
	resp, callErr := k.llm.Complete(ctx, req)
	if callErr != nil && (strings.HasPrefix(callErr.Error(), "POLICY_DENIED") || strings.HasPrefix(callErr.Error(), "AUDIT_")) {
		return agentTurn{}, resp, callErr
	}
	// A session that ran out of turns or time may still have left a useful
	// delta; the kernel gates decide on it.
	turn, err := k.harvestAgent(work, view.after, allowed)
	if err != nil {
		return turn, resp, err
	}
	return turn, resp, callErr
}
