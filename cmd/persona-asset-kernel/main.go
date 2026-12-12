package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		printHelp()
		return
	}

	switch os.Args[1] {
	case "version":
		fmt.Printf("%s %s\n", mcp.ServerName, mcp.ServerVersion)
	case "validate-config":
		if err := runValidateConfig(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	case "mcp-serve":
		if err := runMCPServe(os.Args[2:]); err != nil {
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
	fmt.Print(`persona-asset-kernel — generic two-layer asset-kernel MCP server for Persona

Usage:
  persona-asset-kernel mcp-serve [--config <path>] [--stdio-tier L1|L2]
  persona-asset-kernel mcp-serve [--config <path>] --l1-socket <path> --l2-socket <path>
  persona-asset-kernel mcp-serve [--config <path>] --runtime-dir <dir>   # <dir>/l1.sock + <dir>/l2.sock
  persona-asset-kernel mcp-serve [--config <path>] --dual-socket         # $RUNTIME_DIR/l1.sock + l2.sock
  persona-asset-kernel validate-config [--config <path>]
  persona-asset-kernel version

Caller tiers are bound to the transport, never to request arguments:
  l1.sock (0600) serves the L1 control-plane tool set (no repo_slice);
  l2.sock (0600) additionally serves repo_slice and review_receipt.
  stdio sessions use --stdio-tier (default L1).

Environment:
  ASSET_KERNEL_CONFIG    External YAML/JSON config path
                         (default: ~/.config/persona-asset-kernel/config.yaml)
  RUNTIME_DIR            Socket directory used by --dual-socket
  ASSET_KERNEL_LLM_TRACE_FILE  Optional JSONL audit trace of inner-model calls
  ASSET_KERNEL_AUDIT_WITNESS_DIR  Private directory for replayable input witnesses
  Set both audit paths when inner_llm.require_audit is true.

Domains:
  Document Kernel : doc_outline, doc_meta, doc_move, doc_patch, doc_exec_packet
  Repository Kernel: repo_classify, repo_tree, repo_slice (L2), repo_verify_gate, repo_draft_pr,
                     repo_exec_packet, repo_bundle_close
  Review           : review_receipt (L2)
`)
}

func runValidateConfig(args []string) error {
	fs := flag.NewFlagSet("validate-config", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config yaml/json")
	_ = fs.Parse(args)

	cfg, resolved, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	summary := map[string]any{
		"ok":                 true,
		"config_path":        resolved,
		"control_plane_mode": cfg.ControlPlaneMode,
		"receipt_schema":     receipt.SchemaVersion,
		"controlled_hosts":   len(cfg.Domains.ControlledHosts),
		"controlled_paths":   len(cfg.Domains.ControlledPaths),
		"inner_llm_pools":    len(cfg.InnerLLM.Pools),
		"require_audit":      cfg.InnerLLM.RequireAudit,
		"doc_provider_set":   cfg.Providers.Doc.Command != "",
		"vcs_provider_set":   cfg.Providers.VCS.Command != "",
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

func runMCPServe(args []string) error {
	fs := flag.NewFlagSet("mcp-serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config yaml/json")
	var f serveFlags
	fs.StringVar(&f.l1Socket, "l1-socket", "", "Unix socket bound to the L1 control-plane tier (mode 0600)")
	fs.StringVar(&f.l2Socket, "l2-socket", "", "Unix socket bound to the L2 domain-reasoner tier (mode 0600)")
	fs.StringVar(&f.runtimeDir, "runtime-dir", "", "directory for l1.sock and l2.sock")
	fs.BoolVar(&f.dualSocket, "dual-socket", false, "serve $RUNTIME_DIR/l1.sock and $RUNTIME_DIR/l2.sock")
	fs.StringVar(&f.socket, "socket", "", "deprecated alias of --l1-socket")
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

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.InnerLLM.RequireAudit {
		if err := llm.CheckAudit(); err != nil {
			return err
		}
	}

	llmRouter := llm.NewRouter(cfg.InnerLLM)
	docProvider := dockernel.NewCommandDocProvider(cfg.Providers.Doc)
	vcsProvider := repokernel.NewCommandVCSProvider(cfg.Providers.VCS)

	docK := dockernel.New(cfg, docProvider, llmRouter)
	repoK := repokernel.New(cfg, vcsProvider, llmRouter)
	srv := mcp.NewServer(cfg, docK, repoK)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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
