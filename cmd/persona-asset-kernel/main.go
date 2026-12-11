package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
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
  persona-asset-kernel mcp-serve [--config <path>] [--socket <unix-socket>]
  persona-asset-kernel validate-config [--config <path>]
  persona-asset-kernel version

Environment:
  ASSET_KERNEL_CONFIG    External YAML/JSON config path
                         (default: ~/.config/persona-asset-kernel/config.yaml)

Domains:
  Document Kernel : doc_outline, doc_meta, doc_move, doc_patch, doc_exec_packet
  Repository Kernel: repo_classify, repo_tree, repo_slice, repo_verify_gate, repo_draft_pr, repo_exec_packet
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
		"controlled_hosts":   len(cfg.Domains.ControlledHosts),
		"controlled_paths":   len(cfg.Domains.ControlledPaths),
		"inner_llm_pools":    len(cfg.InnerLLM.Pools),
		"doc_provider_set":   cfg.Providers.Doc.Command != "",
		"vcs_provider_set":   cfg.Providers.VCS.Command != "",
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

func runMCPServe(args []string) error {
	fs := flag.NewFlagSet("mcp-serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to config yaml/json")
	socketPath := fs.String("socket", "", "optional Unix domain socket path (defaults to stdio)")
	_ = fs.Parse(args)

	cfg, _, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	llmRouter := llm.NewRouter(cfg.InnerLLM)
	docProvider := dockernel.NewCommandDocProvider(cfg.Providers.Doc)
	vcsProvider := repokernel.NewCommandVCSProvider(cfg.Providers.VCS)

	docK := dockernel.New(cfg, docProvider, llmRouter)
	repoK := repokernel.New(cfg, vcsProvider, llmRouter)
	srv := mcp.NewServer(cfg, docK, repoK)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *socketPath != "" {
		return srv.ServeUnixSocket(ctx, *socketPath)
	}
	return srv.ServeStdio(ctx, os.Stdin, os.Stdout)
}
