package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/sidecar"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		printHelp()
		return
	}

	switch os.Args[1] {
	case "version", "--version":
		fmt.Printf("%s %s\n", mcp.ServerName, mcp.ServerVersion)
	case "doctor":
		if err := runDoctor(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(doctorExitCode(err))
		}
	case "stats":
		if err := runStats(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "validate-config":
		if err := runValidateConfig(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case llm.AgentRelayCommand:
		// Runs only inside the worktree agent sandbox.
		if err := llm.ApplySandboxResourceLimits(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(llm.RelayMain(os.Args[2:]))
	case "harvest-scope":
		if err := runHarvestScope(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "doc-check":
		if err := runDocCheck(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "mcp-serve":
		if err := runMCPServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "mcp-bridge":
		if err := runMCPBridge(os.Args[2:], os.Getenv, os.Stdin, os.Stdout, os.Stderr); err != nil {
			var bridgeErr *mcp.BridgeError
			if errors.As(err, &bridgeErr) {
				fmt.Fprintf(os.Stderr, "asset-kernel bridge: %v\n", bridgeErr)
				os.Exit(bridgeErr.Code)
			}
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printHelp()
		os.Exit(2)
	}
}

func printHelp() {
	printHelpTo(os.Stdout)
}

func printHelpTo(w io.Writer) {
	fmt.Fprint(w, `persona-asset-kernel — 2-tool lightweight Sidecar + L2 native Worker MCP server

Usage:
  persona-asset-kernel mcp-serve [--config <path>] [--stdio-tier L1|L2]
  persona-asset-kernel mcp-serve [--config <path>] --l1-socket <path> [--l2-socket <path>]
  persona-asset-kernel mcp-serve [--config <path>] --runtime-dir <dir>   # <dir>/l1.sock + <dir>/l2.sock
  persona-asset-kernel mcp-serve [--config <path>] --dual-socket         # $RUNTIME_DIR/l1.sock + l2.sock
  persona-asset-kernel mcp-bridge [--socket <path> | --socket-env <ENV>] [--policy <token>]
  persona-asset-kernel harvest-scope --worktree <dir> [--base-commit <sha>] [--allowed <p1,p2>] [--dep-dirs <d1,d2>]
  persona-asset-kernel doc-check --dir <doc-workspace-dir> [--min-cards <n>] [--enforce-craft]
  persona-asset-kernel doctor [--config <path>] [--json]
  persona-asset-kernel stats --log <events.jsonl> [--since 24h] [--json]
  persona-asset-kernel validate-config [--config <path>]
  persona-asset-kernel version | --version

L1 MCP surface (exact 2 tools, bound to transport, never request arguments):
  list_assets       List registered asset_ref handles, safe aliases, allowed modes, and masked doc outline
  l2_worker_run     Dispatch research | doc | code tasks to isolated L2 native workers behind OutboundRedactionGate

Environment:
  ASSET_KERNEL_CONFIG             External YAML/JSON config path
                                  (default: ~/.config/persona-asset-kernel/config.yaml)
  RUNTIME_DIR                     Socket directory used by --dual-socket
  ASSET_KERNEL_L1_SOCKET          Resident L1 Unix socket path read by mcp-bridge
  ASSET_KERNEL_L1_POLICY          Optional salted-digest preflight policy read by mcp-bridge
  ASSET_KERNEL_LLM_TRACE_FILE     Optional JSONL audit trace of inner-model calls
  ASSET_KERNEL_AUDIT_WITNESS_DIR  Private directory for replayable input witnesses
  ASSET_KERNEL_SECURITY_LOG       Optional 0600 JSONL security/operations event log
`)
}

func runValidateConfig(args []string) error {
	fs := flag.NewFlagSet("validate-config", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config yaml/json")
	_ = fs.Parse(args)

	cfg, resolved, warnings, err := config.LoadDetailed(*cfgPath)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "persona-asset-kernel: warning: %s\n", warning)
	}
	// Read-only git root precheck for every repo_ref (writable and read-only
	// handles). Errors are sanitized: they name the handle and a stable code
	// but never the host absolute path.
	if err := cfg.Domains.ValidateRepoRefGitRoots(); err != nil {
		return err
	}
	summary := map[string]any{
		"ok":                          true,
		"config_path":                 resolved,
		"server_version":              mcp.ServerVersion,
		"l1_tools":                    mcp.SidecarL1Tools,
		"controlled_hosts":            len(cfg.Domains.ControlledHosts),
		"controlled_paths":            len(cfg.Domains.ControlledPaths),
		"repo_refs":                   len(cfg.Domains.RepoRefs),
		"repo_ref_git_root_check":     "ok",
		"doc_refs":                    len(cfg.Domains.DocRefs),
		"inner_llm_pools":             len(cfg.InnerLLM.Pools),
		"require_audit":               cfg.InnerLLM.RequireAudit,
		"doc_provider_set":            cfg.Providers.Doc.Command != "",
		"sidecar_max_worker_calls":    cfg.Sidecar.MaxWorkerCalls,
		"sidecar_rewrite_tokens":      cfg.Sidecar.RewriteMaxTokens,
		"sidecar_strict_legacy_slash": redaction.EffectiveStrictLegacySlash(cfg.Sidecar.StrictLegacySlash),
		"deprecation_warnings":        warnings,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

type serveFlags struct {
	socket     string
	l1Socket   string
	l2Socket   string
	runtimeDir string
	dualSocket bool
	stdioTier  string
}

type socketBinding struct {
	tier tier.Tier
	path string
}

// resolveBindings maps operator flags to tier-bound sockets. An empty result
// means stdio. lookupEnv is injected for tests.
func resolveBindings(f serveFlags, lookupEnv func(string) string) ([]socketBinding, error) {
	dir := strings.TrimSpace(f.runtimeDir)
	if f.dualSocket && dir == "" {
		dir = strings.TrimSpace(lookupEnv("RUNTIME_DIR"))
		if dir == "" {
			return nil, errors.New("--dual-socket requires --runtime-dir or $RUNTIME_DIR")
		}
	}
	l1, l2 := strings.TrimSpace(f.l1Socket), strings.TrimSpace(f.l2Socket)
	if f.socket != "" {
		if l1 != "" {
			return nil, errors.New("--socket is an alias of --l1-socket; pass only one")
		}
		l1 = strings.TrimSpace(f.socket)
	}
	if dir != "" {
		if l1 == "" {
			l1 = filepath.Join(dir, "l1.sock")
		}
		if l2 == "" {
			l2 = filepath.Join(dir, "l2.sock")
		}
	}
	var out []socketBinding
	if l1 != "" {
		out = append(out, socketBinding{tier: tier.L1, path: filepath.Clean(l1)})
	}
	if l2 != "" {
		out = append(out, socketBinding{tier: tier.L2, path: filepath.Clean(l2)})
	}
	if len(out) == 2 && out[0].path == out[1].path {
		return nil, errors.New("l1 and l2 sockets must be different paths")
	}
	return out, nil
}

// defaultMCPServeMemoryLimit is a Go heap soft limit for the resident MCP
// process. It does not cap RSS or force a hard allocation failure; it only
// makes the runtime GC more aggressively near the target. An operator-set
// GOMEMLIMIT (including "off") always wins.
const defaultMCPServeMemoryLimit int64 = 600 << 20

func applyMCPServeMemoryLimit(lookupEnv func(string) (string, bool), setLimit func(int64) int64) {
	if _, explicitlySet := lookupEnv("GOMEMLIMIT"); explicitlySet {
		return
	}
	setLimit(defaultMCPServeMemoryLimit)
}

// applyDefaultServeTempRoot defaults cfg.Sidecar.TempRoot inside the private
// 0700 socket directory (normalized to an absolute path so relative
// --runtime-dir flags work reliably) when neither sidecar.temp_root nor
// ASSET_KERNEL_L2_TEMP_ROOT is configured.
func applyDefaultServeTempRoot(bindings []socketBinding, cfg *config.Config, lookupEnv func(string) string) error {
	if len(bindings) == 0 || cfg == nil {
		return nil
	}
	if strings.TrimSpace(cfg.Sidecar.TempRoot) != "" || strings.TrimSpace(lookupEnv(config.EnvL2TempRoot)) != "" {
		return nil
	}
	absSock, err := filepath.Abs(bindings[0].path)
	if err != nil {
		return fmt.Errorf("resolve socket path %q: %w", bindings[0].path, err)
	}
	cfg.Sidecar.TempRoot = filepath.Join(filepath.Dir(absSock), "l2-tmp")
	return nil
}

func runMCPServe(args []string) error {
	applyMCPServeMemoryLimit(os.LookupEnv, debug.SetMemoryLimit)
	fs := flag.NewFlagSet("mcp-serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config yaml/json")
	var f serveFlags
	fs.StringVar(&f.l1Socket, "l1-socket", "", "Unix socket bound to the L1 control-plane tier (mode 0600)")
	fs.StringVar(&f.l2Socket, "l2-socket", "", "Unix socket bound to the L2 domain-reasoner tier (mode 0600)")
	fs.StringVar(&f.runtimeDir, "runtime-dir", "", "directory for l1.sock and l2.sock")
	fs.BoolVar(&f.dualSocket, "dual-socket", false, "serve $RUNTIME_DIR/l1.sock and $RUNTIME_DIR/l2.sock")
	fs.StringVar(&f.socket, "socket", "", "alias of --l1-socket")
	fs.StringVar(&f.stdioTier, "stdio-tier", "L1", "tier bound to stdio sessions (L1 or L2)")
	_ = fs.Parse(args)

	bindings, err := resolveBindings(f, os.Getenv)
	if err != nil {
		return err
	}
	stdioTier, err := tier.ParseOperatorFlag(f.stdioTier)
	if err != nil {
		return err
	}

	cfg, _, warnings, err := config.LoadDetailed(*cfgPath)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "persona-asset-kernel: warning: %s\n", warning)
	}
	if cfg.InnerLLM.RequireAudit {
		if err := llm.CheckAudit(); err != nil {
			return err
		}
	}
	if err := applyDefaultServeTempRoot(bindings, cfg, os.Getenv); err != nil {
		return err
	}

	securityPath := strings.TrimSpace(cfg.Audit.SecurityLog)
	if securityPath == "" {
		securityPath = strings.TrimSpace(os.Getenv("ASSET_KERNEL_SECURITY_LOG"))
	}
	securityLog, err := auditlog.New(securityPath)
	if err != nil {
		return fmt.Errorf("initialize security log %s: %w", securityPath, err)
	}

	llmRouter := llm.NewRouter(cfg.InnerLLM)
	docProvider := dockernel.NewCommandDocProvider(cfg.Providers.Doc)
	docK := dockernel.New(cfg, docProvider, llmRouter)
	repoK := repokernel.New(cfg, llmRouter)
	worker := sidecar.NewWorker(cfg, docK, repoK, llmRouter, nil)
	worker.Security = securityLog
	srv := mcp.NewServer(cfg, docK, repoK, worker)
	srv.SetSecurityLogger(securityLog)

	// F3 boundary statement: the worker-call guardrail is an in-process,
	// per-bridge-instance counter. It survives reconnects of one instance but
	// is intentionally not persisted and resets when this daemon restarts.
	fmt.Fprintf(os.Stderr, "persona-asset-kernel: worker_budget scope=%s (per bridge instance; reset on daemon restart)\n", mcp.BudgetScopeDaemonProcess)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Reclaim isolated code copies left behind by crashed/aborted sessions:
	// one startup sweep plus a periodic janitor, both TTL- and flock-gated.
	// Copies live in the private L2 temp root; os.TempDir() still holds copies
	// made before the temp root existed.
	sweepRoots := []string{os.TempDir()}
	if l2Root, rootErr := config.EnsureL2TempRoot(cfg.Sidecar.TempRoot, cfg.Domains.ControlledPaths); rootErr == nil && l2Root != filepath.Clean(os.TempDir()) {
		sweepRoots = append(sweepRoots, l2Root)
	}
	for _, root := range sweepRoots {
		if sweep, sweepErr := repokernel.SweepStaleCodeCopies(root, repokernel.DefaultCodeCopyTTL, time.Now()); sweepErr == nil {
			if n := len(sweep.RemovedDirs) + len(sweep.RemovedLocks); n > 0 {
				fmt.Fprintf(os.Stderr, "persona-asset-kernel: reclaimed %d expired stale code-copy entr(y/ies)\n", n)
			}
		}
	}
	go repokernel.RunCodeCopyJanitor(ctx, repokernel.DefaultCodeCopyTTL, repokernel.DefaultCodeCopySweepInterval, sweepRoots...)

	if len(bindings) == 0 {
		return srv.ServeStdio(ctx, stdioTier, os.Stdin, os.Stdout)
	}
	listeners, err := listenBindings(bindings)
	if err != nil {
		return err
	}
	for _, listener := range listeners {
		fmt.Fprintf(os.Stderr, "persona-asset-kernel: %s tier listening on %s\n", listener.Tier, listener.Path)
	}
	return srv.ServeListeners(ctx, listeners...)
}

func listenBindings(bindings []socketBinding) ([]*mcp.TierListener, error) {
	var listeners []*mcp.TierListener
	for _, binding := range bindings {
		listener, err := mcp.ListenUnix(binding.path, binding.tier)
		if err != nil {
			for _, opened := range listeners {
				err = errors.Join(err, opened.Close())
			}
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func printBridgeHelpTo(w io.Writer) {
	fmt.Fprint(w, `persona-asset-kernel mcp-bridge — stdio bridge to the resident asset-kernel L1 Unix socket

Usage:
  persona-asset-kernel mcp-bridge [--socket <path> | --socket-env <ENV>] [--policy <token>]

Flags:
  --socket <path>       Absolute path to the resident L1 Unix socket (mode 0600)
  --socket-env <ENV>    Environment variable containing the L1 Unix socket path
                        (default: ASSET_KERNEL_L1_SOCKET)
  --policy <token>      Optional salted-digest preflight policy token
                        (defaults to $ASSET_KERNEL_L1_POLICY)

Security:
  Validates absolute non-symlink 0600 socket ownership and ancestor directories,
  verifies server identity and the exact 2-tool L1 allowlist (list_assets, l2_worker_run),
  preflights inbound asset_ref/mode/raw-identifier arguments, and fails closed with
  exit code 69 when the resident daemon is unavailable (never falls back to mcp-serve).
`)
}

type bridgeFlags struct {
	socket    string
	socketEnv string
	policy    string
}

func resolveBridgeSocket(f bridgeFlags, lookupEnv func(string) string) (string, error) {
	if path := strings.TrimSpace(f.socket); path != "" {
		return path, nil
	}
	envName := strings.TrimSpace(f.socketEnv)
	if envName == "" {
		envName = mcp.DefaultBridgeSocketEnv
	}
	path := strings.TrimSpace(lookupEnv(envName))
	if path == "" {
		return "", &mcp.BridgeError{
			Code: mcp.ExitKernelUnavailable,
			Err:  fmt.Errorf("L1 socket path not configured (set %s or pass --socket)", envName),
		}
	}
	return path, nil
}

func runMCPBridge(args []string, lookupEnv func(string) string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mcp-bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var f bridgeFlags
	fs.StringVar(&f.socket, "socket", "", "absolute path to the resident L1 Unix socket (mode 0600)")
	fs.StringVar(&f.socketEnv, "socket-env", mcp.DefaultBridgeSocketEnv, "environment variable holding the L1 Unix socket path")
	fs.StringVar(&f.policy, "policy", "", "optional salted-digest preflight policy token")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printBridgeHelpTo(out)
			return nil
		}
		fmt.Fprintf(errOut, "error: %v\n\n", err)
		printBridgeHelpTo(errOut)
		return &mcp.BridgeError{Code: 2, Err: err}
	}
	if fs.NArg() > 0 {
		err := fmt.Errorf("unexpected positional arguments: %v", fs.Args())
		fmt.Fprintf(errOut, "error: %v\n\n", err)
		printBridgeHelpTo(errOut)
		return &mcp.BridgeError{Code: 2, Err: err}
	}

	socketPath, err := resolveBridgeSocket(f, lookupEnv)
	if err != nil {
		return err
	}
	policyToken := strings.TrimSpace(f.policy)
	if policyToken == "" {
		policyToken = strings.TrimSpace(lookupEnv(mcp.DefaultBridgePolicyEnv))
	}
	policy, err := mcp.ParsePreflightPolicy(policyToken)
	if err != nil {
		return &mcp.BridgeError{Code: mcp.ExitKernelUnavailable, Err: err}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return mcp.RunBridge(ctx, mcp.BridgeOptions{
		SocketPath: socketPath,
		Policy:     policy,
		Log:        errOut,
	}, in, out)
}

func runHarvestScope(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("harvest-scope", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	worktree := fs.String("worktree", "", "target git worktree directory")
	baseCommit := fs.String("base-commit", "", "base commit SHA (defaults to HEAD)")
	allowedCSV := fs.String("allowed", "", "comma-separated allowed relative path prefixes")
	depDirsCSV := fs.String("dep-dirs", "", "comma-separated dependency byproduct directory names")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*worktree) == "" {
		return errors.New("--worktree is required")
	}
	var allowed []string
	for _, p := range strings.Split(*allowedCSV, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			allowed = append(allowed, trimmed)
		}
	}
	var depDirs []string
	for _, d := range strings.Split(*depDirsCSV, ",") {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			depDirs = append(depDirs, trimmed)
		}
	}
	cfg := config.Default()
	repoK := repokernel.New(cfg, nil)
	res, err := repoK.HarvestWorktreeInPlace(context.Background(), *worktree, *baseCommit, allowed, depDirs)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func runDocCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doc-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", ".", "isolated doc workspace directory containing _doc_meta.json and sections/")
	minCards := fs.Int("min-cards", 0, "optional override for minimum required visual cards")
	enforceCraft := fs.Bool("enforce-craft", false, "treat doc-craft style findings as hard failures (default: advisory warnings only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := dockernel.CheckWorkspaceDir(*dir, *minCards, *enforceCraft)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}
