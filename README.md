# persona-asset-kernel

Generic two-layer Asset Kernel extension for Persona: **0-LLM deterministic primitives** + **bounded inner-model execution packets**, guarded by a strict **ControlPlaneReceipt v1** redaction boundary.

## Architecture Overview

`persona-asset-kernel` aligns tier numbering with asset-classification depth from outside in:

- **L1 Control Plane (Outermost Master Brain)**: Orchestrates goals, physically isolated from high-classification asset bodies, and consumes only structured `ControlPlaneReceipt.v1` receipts.
- **L2 Optional Domain Reasoner (Detachable Middle Layer)**: Authorized in-domain reasoning model engaged on demand for ambiguous or exploratory tasks. Routine bounded tasks support direct **`L1 -> L3`** two-layer execution without requiring L2.
- **L3 Asset Kernel (Innermost Layer — this plugin)**: Exposes deterministic 0-LLM primitives plus short-session bounded execution packets (`max_turns <= 3`) backed exclusively by whitelisted `inner_llm` pools and pluggable `doc_provider` / `vcs_provider` adapters.

## Language & Packaging Choice

Implemented in **Go 1.23 using only the Go standard library (zero third-party dependencies)**:

1. **Persona `contributes.mcp_servers` compliance**: Persona's extension manifest validator forbids shells and script interpreters (`sh`, `bash`, `python3`, `node`, etc.) as `mcp_servers[].command`. Compiling to a dedicated binary `persona-asset-kernel` satisfies Persona's native manifest contract directly.
2. **Low latency for 0-LLM primitives**: Deterministic git/tree/gate calls start in milliseconds without interpreter boot overhead.
3. **Zero dependency drift**: `go build` produces a self-contained binary with zero external module requirements.

## Decoupled External Configuration

This repository contains zero organization-specific hostnames, endpoints, providers, or credentials. Inject local providers and routing externally via:

- `ASSET_KERNEL_CONFIG=/path/to/config.yaml`, or
- default path `~/.config/persona-asset-kernel/config.yaml`.

See [`config.example.yaml`](config.example.yaml) for the complete schema covering:

- `domains.controlled_hosts`, `domains.controlled_paths`, `domains.open_hosts`
- `providers.doc` / `providers.vcs` external JSON CLI bridges
- `inner_llm.pools` whitelisted endpoints (`openai_compatible` or `command`)
- `gates.allowed_commands` and named `gates.presets`

## Exposed MCP Tools

| Domain | Layer | Tool | Behavior |
|---|---|---|---|
| Document | 0-LLM | `doc_outline` | Fetch heading tree and section IDs via `doc_provider` |
| Document | 0-LLM | `doc_meta` | Fetch canonical title, type, folder, revision, and URL |
| Document | 0-LLM | `doc_move` | Move a document to a target folder |
| Document | 0-LLM | `doc_patch` | Patch a single bounded section (`replace` or `append`) |
| Document | Bounded LLM | `doc_exec_packet` | Rewrite/organize explicit `allowed_sections` under char & turn caps; emits `ControlPlaneReceipt.v1` |
| Repository | 0-LLM | `repo_classify` | Classify worktree against `controlled_hosts` / `controlled_paths` via `git remote -v` + realpath |
| Repository | 0-LLM | `repo_tree` | Bounded directory listing (skipping `.git`) |
| Repository | 0-LLM | `repo_slice` | Structural file/line/symbol slice restricted to `caller_tier=L2` (optional domain reasoner); blocked in L1 control-plane mode |
| Repository | 0-LLM | `repo_verify_gate` | Run whitelisted test/lint/formal verification commands and populate raw `exit_code` & `rule_codes` directly |
| Repository | 0-LLM | `repo_draft_pr` | Open a draft PR/MR via `vcs_provider` |
| Repository | Bounded LLM | `repo_exec_packet` | Execute scoped edits (`allowed_paths[]`, `max_turns <= 3`), validate `git diff --name-only`, auto-revert out-of-bounds files (`OUT_OF_BOUNDS_REVERTED`), enforce `required_gates[]` before `OK`, and emit `ControlPlaneReceipt.v1` |

## ControlPlaneReceipt v1 Boundary

Every execution packet response is validated by `receipt.RedactForControlPlane()`:

```json
{
  "schema_version": "ControlPlaneReceipt.v1",
  "task_id": "task-001",
  "domain": "repo",
  "status": "OK",
  "gate_summary": "PASS(2/2)",
  "error_codes": [],
  "metrics": {
    "duration_ms": 42,
    "turns": 1,
    "diff_files_count": 1
  },
  "artifact_urls": [],
  "next_action_type": "REVIEW_DRAFT_PR"
}
```

Any attempt to smuggle multiline text, code fences, diff hunks (`@@`, `diff --git`), source code declarations, credentials, oversized free text (`>160` chars), or extra JSON keys is deterministically blocked and flagged with `CONTROL_PLANE_LEAK_BLOCKED`.

## Build, Install & Verify

```bash
# Build binary
make build

# Run unit + end-to-end integration tests
make test

# Run zero-internal-word & secret audit gate
./scripts/privacy-check.sh --initial

# Install binary to ~/bin/persona-asset-kernel for Persona contributes.mcp_servers
make install-local

# Validate external config
persona-asset-kernel validate-config --config ~/.config/persona-asset-kernel/config.yaml

# Run MCP server over stdio (default) or Unix socket
persona-asset-kernel mcp-serve
persona-asset-kernel mcp-serve --socket /tmp/persona-asset-kernel.sock
```

## Persona Extension Packaging

- Manifest: [`persona-extension.json`](persona-extension.json) (`manifest_version: 1`, `contributes.mcp_servers`, `contributes.prompts`, `contributes.skills`)
- Sandbox profile declaration: [`sandbox/profile.json`](sandbox/profile.json)
- Assistant instructions & skill: [`prompts/instructions.md`](prompts/instructions.md), [`skills/asset-kernel/SKILL.md`](skills/asset-kernel/SKILL.md)
