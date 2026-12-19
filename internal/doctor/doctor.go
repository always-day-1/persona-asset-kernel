// Package doctor implements the read-only `persona-asset-kernel doctor`
// preflight: config legality, registered repo root existence, read-only /
// writable handle overlap, and provider/CLI executability. Output paths are
// masked so diagnostics never echo sensitive absolute locations.
package doctor

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/version"
)

// Status values for one check.
const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
)

// Check is one diagnostic line. Paths and details are already masked.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// Code is an optional stable machine code (for example a git-root issue
	// code). It never carries host paths.
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// Report is the full doctor result.
type Report struct {
	OK         bool     `json:"ok"`
	Version    string   `json:"version"`
	ConfigPath string   `json:"config_path"`
	Warnings   []string `json:"warnings,omitempty"`
	Checks     []Check  `json:"checks"`
	Failures   int      `json:"failures"`
	WarningsN  int      `json:"warnings_count"`
}

// Run executes every read-only check for the config resolved from explicit
// (or the default lookup). It never mutates config or the filesystem.
func Run(explicit string) (*Report, error) {
	rep := &Report{OK: true, Version: version.Version, Checks: []Check{}}
	cfg, path, warnings, loadErr := config.LoadDetailed(explicit)
	rep.ConfigPath = MaskPath(path)
	rep.Warnings = warnings

	if loadErr != nil {
		// A hard parse failure means cfg may be nil; report it and still
		// surface deprecation warnings collected before the failure.
		rep.add(Check{
			Name:   "config_valid",
			Status: StatusFail,
			Detail: MaskText(loadErr.Error()),
			Hint:   "fix the configuration field named above, or run `persona-asset-kernel validate-config --config <path>`",
		})
		rep.OK = false
		// Overlap/ref checks need a decoded config; if one exists (validation
		// error after decode) continue with the partially normalized cfg.
	} else {
		rep.add(Check{Name: "config_valid", Status: StatusPass, Detail: "configuration parsed and validated"})
	}

	if cfg != nil {
		checkRepoRoots(rep, cfg)
		checkOverlaps(rep, cfg)
		checkGitRoots(rep, cfg)
		checkExecutables(rep, cfg)
		checkSecurityLog(rep, cfg)
	} else {
		rep.add(Check{Name: "repo_refs", Status: StatusWarn, Detail: "config unavailable; skipping handle and executable checks"})
	}

	// Deprecation warnings collected during config load are real warnings and
	// must count in warnings_count even though they are not Checks. They are
	// not also emitted as checks, so there is no double count.
	rep.WarningsN = len(rep.Warnings)
	for _, c := range rep.Checks {
		switch c.Status {
		case StatusFail:
			rep.Failures++
			rep.OK = false
		case StatusWarn:
			rep.WarningsN++
		}
	}
	return rep, nil
}

func (r *Report) add(c Check) { r.Checks = append(r.Checks, c) }

func checkRepoRoots(rep *Report, cfg *config.Config) {
	names := make([]string, 0, len(cfg.Domains.RepoRefs))
	for name := range cfg.Domains.RepoRefs {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		rep.add(Check{Name: "repo_refs", Status: StatusWarn, Detail: "no domains.repo_refs registered"})
		return
	}
	for _, name := range names {
		root := cfg.Domains.RepoRefs[name]
		info, err := os.Stat(root)
		switch {
		case err != nil:
			rep.add(Check{
				Name:   "repo_root:" + name,
				Status: StatusFail,
				Detail: fmt.Sprintf("repo_ref %q root does not exist or is not accessible: %s", name, MaskPath(root)),
				Hint:   "create or mount the repository root, or correct domains.repo_refs." + name,
			})
		case !info.IsDir():
			rep.add(Check{
				Name:   "repo_root:" + name,
				Status: StatusFail,
				Detail: fmt.Sprintf("repo_ref %q root is not a directory: %s", name, MaskPath(root)),
				Hint:   "point domains.repo_refs." + name + " at the repository directory",
			})
		default:
			gitMark := filepath.Join(root, ".git")
			if _, err := os.Stat(gitMark); err != nil {
				rep.add(Check{
					Name:   "repo_root:" + name,
					Status: StatusWarn,
					Detail: fmt.Sprintf("repo_ref %q exists but has no .git metadata: %s", name, MaskPath(root)),
					Hint:   "harvest and scope checks assume a git worktree; verify the root is a repository",
				})
			} else {
				rep.add(Check{
					Name:   "repo_root:" + name,
					Status: StatusPass,
					Detail: fmt.Sprintf("repo_ref %q root present: %s", name, MaskPath(root)),
				})
			}
		}
	}
}

// checkGitRoots runs the read-only git top-level precheck shared with
// validate-config, so a handle pointing at a container of worktrees shows up
// here too. Every invalid handle gets its own repo_ref_git_root:<handle> FAIL
// so the operator sees the full set in one run instead of only the first. The
// issue text names only the handle and a stable code.
func checkGitRoots(rep *Report, cfg *config.Config) {
	if len(cfg.Domains.RepoRefs) == 0 {
		return
	}
	issues := cfg.Domains.RepoRefGitRootIssues()
	if len(issues) == 0 {
		rep.add(Check{Name: "repo_ref_git_root", Status: StatusPass, Detail: "every repo_ref is a git top-level"})
		return
	}
	for _, issue := range issues {
		rep.add(Check{
			Name:   "repo_ref_git_root:" + issue.Handle,
			Status: StatusFail,
			Code:   issue.Code,
			Detail: MaskText(issue.Error()),
			Hint:   "point this repo_ref at the specific git worktree root (worktrees/<repo>/<task>), not a parent folder",
		})
	}
}

func checkOverlaps(rep *Report, cfg *config.Config) {
	overlaps := cfg.Domains.RefOverlaps()
	if len(overlaps) == 0 {
		rep.add(Check{Name: "ref_path_overlap", Status: StatusPass, Detail: "no overlapping registered repo_ref roots"})
		return
	}
	for _, ov := range overlaps {
		detail := fmt.Sprintf("handles %q and %q resolve to overlapping trees: %s <-> %s",
			ov.FirstHandle, ov.SecondHandle, MaskPath(ov.FirstPath), MaskPath(ov.SecondPath))
		switch ov.Kind {
		case "writable_readonly":
			rep.add(Check{
				Name:   "ref_path_overlap:" + ov.FirstHandle + "/" + ov.SecondHandle,
				Status: StatusFail,
				Detail: detail,
				Hint: "a writable handle must not share a tree with a read_only_ref. " +
					"Register the writable worktree as a separate repo_ref pointing at its own worktree root, " +
					"or remove the overlapping handle from read_only_refs; do not delete read_only_refs to silence this.",
			})
		default:
			rep.add(Check{
				Name:   "ref_path_overlap:" + ov.FirstHandle + "/" + ov.SecondHandle,
				Status: StatusWarn,
				Detail: detail + " (nested handles are allowed but may double-report the same tree)",
			})
		}
	}
}

func checkExecutables(rep *Report, cfg *config.Config) {
	if cmd := strings.TrimSpace(cfg.Providers.Doc.Command); cmd != "" {
		if _, err := lookExecutable(cmd); err != nil {
			rep.add(Check{
				Name:   "provider:doc",
				Status: StatusFail,
				Detail: fmt.Sprintf("doc provider command is not executable: %s", MaskPath(cmd)),
				Hint:   "install the document provider or fix providers.doc.command",
			})
		} else {
			rep.add(Check{Name: "provider:doc", Status: StatusPass, Detail: "doc provider command resolves"})
		}
	} else {
		rep.add(Check{Name: "provider:doc", Status: StatusWarn, Detail: "providers.doc.command unset; doc mode unavailable"})
	}

	poolNames := make([]string, 0, len(cfg.InnerLLM.Pools))
	for name := range cfg.InnerLLM.Pools {
		poolNames = append(poolNames, name)
	}
	sort.Strings(poolNames)
	for _, name := range poolNames {
		pool := cfg.InnerLLM.Pools[name]
		switch pool.Mode {
		case "worktree_agent":
			if bin := strings.TrimSpace(pool.CLIBinary); bin != "" {
				if _, err := lookExecutable(bin); err != nil {
					rep.add(Check{Name: "pool_cli:" + name, Status: StatusFail, Detail: fmt.Sprintf("worktree_agent cli_binary not executable: %s", MaskPath(bin))})
				} else {
					rep.add(Check{Name: "pool_cli:" + name, Status: StatusPass, Detail: "worktree_agent CLI resolves"})
				}
			}
		default:
			if cmd := strings.TrimSpace(pool.Command); cmd != "" {
				if _, err := lookExecutable(cmd); err != nil {
					rep.add(Check{Name: "pool_command:" + name, Status: StatusFail, Detail: fmt.Sprintf("pool command not executable: %s", MaskPath(cmd))})
				} else {
					rep.add(Check{Name: "pool_command:" + name, Status: StatusPass, Detail: "pool command resolves"})
				}
			}
		}
	}

	// bwrap is the sandbox runtime for worktree_agent pools; warn (not fail)
	// when absent because HTTP pools do not need it.
	if _, err := exec.LookPath("bwrap"); err != nil {
		rep.add(Check{
			Name:   "runtime:bwrap",
			Status: StatusWarn,
			Detail: "bwrap not found on PATH; worktree_agent sandboxes require bubblewrap",
			Hint:   "install bubblewrap or use HTTP pools",
		})
	} else {
		rep.add(Check{Name: "runtime:bwrap", Status: StatusPass, Detail: "bwrap found on PATH"})
	}
}

func checkSecurityLog(rep *Report, cfg *config.Config) {
	logPath := strings.TrimSpace(cfg.Audit.SecurityLog)
	if logPath == "" {
		logPath = strings.TrimSpace(os.Getenv("ASSET_KERNEL_SECURITY_LOG"))
	}
	if logPath == "" {
		rep.add(Check{Name: "security_log", Status: StatusWarn, Detail: "audit.security_log unset; security events are discarded"})
		return
	}
	dir := filepath.Dir(logPath)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		rep.add(Check{
			Name:   "security_log",
			Status: StatusFail,
			Detail: fmt.Sprintf("security log parent directory missing: %s", MaskPath(dir)),
			Hint:   "create the log directory with mode 0700",
		})
		return
	}
	// Read-only doctor must not create or write the log target.
	if info.Mode().Perm()&0o200 == 0 {
		rep.add(Check{
			Name:   "security_log",
			Status: StatusWarn,
			Detail: fmt.Sprintf("security log directory may not be writable by the service user: %s", MaskPath(dir)),
		})
		return
	}
	rep.add(Check{Name: "security_log", Status: StatusPass, Detail: fmt.Sprintf("security log directory present: %s", MaskPath(dir))})
}

func lookExecutable(command string) (string, error) {
	if strings.Contains(command, string(os.PathSeparator)) {
		clean := filepath.Clean(command)
		info, err := os.Stat(clean)
		if err != nil {
			return "", err
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("not an executable file")
		}
		return clean, nil
	}
	return exec.LookPath(command)
}

// MaskPath hides the user home prefix and collapses long absolute paths to
// their trailing components while preserving enough tail to identify the
// location. Logical handles are never masked.
func MaskPath(p string) string {
	p = filepath.Clean(p)
	if p == "." || p == "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if p == home {
			return "~"
		}
		if strings.HasPrefix(p, home+string(os.PathSeparator)) {
			return "~" + strings.TrimPrefix(p, home)
		}
	}
	parts := strings.Split(p, string(os.PathSeparator))
	// Leading empty element for absolute paths. Collapse anything deeper than
	// a two-segment root so user/home and machine prefixes never appear.
	if len(parts) > 3 {
		return "…" + string(os.PathSeparator) + filepath.Join(parts[len(parts)-3:]...)
	}
	return p
}

var absolutePathRX = newAbsolutePathRX()

// MaskText replaces absolute path-like substrings in free-form error text with
// masked forms. It is a best-effort guard so validation errors cannot echo a
// full sensitive root into doctor output.
func MaskText(s string) string {
	return absolutePathRX.ReplaceAllStringFunc(s, func(match string) string {
		return MaskPath(match)
	})
}

// ErrUnhealthy is returned by the CLI when at least one fail check exists.
var ErrUnhealthy = errors.New("doctor: one or more checks failed")
