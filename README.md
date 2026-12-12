# persona-asset-kernel

**[Read the design and data boundary first](DESIGN.md)**. The external commander plans and coordinates. Only in-domain workers and tools operate on source files and document bodies.

## Architecture Overview

`persona-asset-kernel` aligns tier numbering with asset-classification depth from outside in:

- **L1 control plane** uses real titles, outlines, repository names, paths, abstract evidence, safe original errors and `ControlPlaneReceipt.v2` results.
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

- `domains.controlled_hosts`, `domains.controlled_paths`, `domains.open_hosts`, `domains.controlled_docs`, `domains.allowed_folders`
- `providers.doc` / `providers.vcs` external JSON CLI bridges
- `inner_llm.pools` whitelisted endpoints (`openai_compatible` or `command`)
- `gates.allowed_commands` and named `gates.presets`

## Transport-Bound Caller Tiers

The caller tier is **never** read from request arguments. It is bound to the transport a session arrives on:

| Transport | Tier | Tools routed |
|---|---|---|
| `$RUNTIME_DIR/l1.sock` (`--l1-socket`, mode `0600`) | L1 control plane | 8 tools |
| `$RUNTIME_DIR/l2.sock` (`--l2-socket`, mode `0600`) | L2 domain reasoner | all tools, including `repo_slice` |
| stdio | `--stdio-tier` (default `L1`) | as above for the chosen tier |

- `tools/list` on L1 does not list `repo_slice`; calling it returns JSON-RPC error `-32001` with `data.reason = "tier_method_forbidden"`.
- Any argument named `caller_tier` (or `tier`) is rejected with `-32002 tier_claim_forbidden`; all tool arguments are decoded strictly (unknown fields fail).
- Sockets are created in a `0700` runtime directory, chmod `0600`, and on Linux peers with a different uid are dropped (`SO_PEERCRED`).
- Give the L1 sandbox only `l1.sock`; mount `l2.sock` only into authorized in-domain sessions.
- Keep the private directory at `0700`. Leave the persistent lock files in place after shutdown.

## Exposed MCP Tools

| Domain | Layer | Tool | Tiers | Behavior |
|---|---|---|---|---|
| Document | 0-LLM | `doc_outline` / `doc_meta` | L1, L2 | Structure and metadata |
| Document | 0-LLM | `doc_move` / `doc_patch` | L2 | Scoped move or conditional patch |
| Document | Bounded LLM | `doc_exec_packet` | L1, L2 | Section-scoped rewrite under an acceptance contract; checked before the write and re-checked on the bytes read back by section id |
| Repository | 0-LLM | `repo_classify` / `repo_tree` | L1, L2 | Classification and bounded listing |
| Repository | 0-LLM | `repo_draft_pr` | L2 | Draft PR |
| Repository | 0-LLM | `repo_verify_gate` | L1, L2 | Whitelisted command, raw `exit_code` + `rule_codes`, byproducts cleaned |
| Repository | 0-LLM | `repo_slice` | L2 | `lines` / `symbol` / `const` / `callers` slices with audit fields |
| Repository | Bounded LLM | `repo_exec_packet` | L1, L2 | Scoped edits under an acceptance contract with auto-revert |
| Repository | 0-LLM | `repo_bundle_close` | L1, L2 | Cross-packet joint gates and invariants |
| Review | 0-LLM | `review_receipt` | L2 | Receipt whose severity counts derive from structured issues |

The default extension exposes all eight L1 tools over stdio, including `repo_exec_packet`, `doc_exec_packet` and `repo_bundle_close`. The [transport contract](DESIGN.md#two-capability-layers-and-two-caller-tiers) lists all five L2-only tools.

## Symbol and Call-Chain Slices (`repo_slice`)

| `mode` | Input | Returns |
|---|---|---|
| `lines` | `file`, `start_line`, `end_line` | the line range |
| `symbol` | `symbol` (`Func`, `Type.Method`, `Class.method`), optional `file` / `subpath` | the complete definition: Go func/method/type (with doc comment), Python `def`/`class` (with decorators), TLA+ operator; brace languages best-effort |
| `const` | `symbol` | Go `const`/`var` block, Python assignment (multi-line literals), TLA+ `CONSTANTS` declaration or nullary operator |
| `callers` | `symbol`, optional `subpath`, `max_results` (≤20) | the enclosing definition of every call site |

Every slice reports `resolved_path`, `start_line`, `end_line`, `truncated`, `next_start_line` (when truncated), `def_end_line`, and `slice_sha256` — the SHA-256 of the raw source lines `start_line..end_line`, each newline-terminated, so `sed -n 'START,ENDp' FILE | sha256sum` reproduces it. Slices always end on a line boundary; a definition larger than `max_symbol_slice_bytes` is returned with `truncated: true` and a continuation line instead of a silent cut. Without `file`, the definition is located across tracked files and other matches are listed in `candidates`.

## Acceptance Contracts (Execution Packets)

`repo_exec_packet` (and, without gates, `doc_exec_packet`) accept an acceptance contract:

```json
{
  "task_id": "d1-r4",
  "bundle_id": "dr-rewrite",
  "intent": "replace the git backup step with incremental snapshots",
  "worktree": "/srv/workspace/worktrees/managed/docs",
  "allowed_paths": ["runbook/backup.md"],
  "must_change": [{"id": "step", "path": "runbook/backup.md", "pattern": "incremental"}],
  "must_not": [{"id": "zero-creds", "pattern": "(?i)credential|token|\\.ssh"}],
  "invariants": [
    {"id": "totals", "paths": ["runbook/*.md"], "literal": "72=35/32/5"},
    {"id": "links", "paths": ["runbook/**"], "pattern": "\\]\\(https://", "mode": "non_decreasing"}
  ],
  "executable_gates": [
    {"id": "lint", "command": "go_vet"}
  ]
}
```

- The packet delta is measured against a snapshot taken when the packet starts, so earlier packets of a bundle and pre-existing local edits are never attributed to it.
- `must_not` is a hard deny over lines the packet **added** (or, with `path_glob` only, over touching matching paths); the whole delta is reverted.
- `invariants` count `literal` / `pattern` occurrences over `paths` before and after (`preserve`, `non_decreasing`, `exact`).
- `executable_gates` select a server-defined preset by name. Configure `go`, `pytest`, `npm` and `make` recipes in `gates.presets` and enable the required programs in `gates.allowed_commands`. Put test selectors in the recipe, never in the request. The Linux server resolves trusted executables from its own `PATH` and runs a private offline copy with a 180-second timeout ceiling. The snapshot limit is 50,000 files and 256 MiB.
- Default tool lookup uses system-owned directories. For a user installation, set absolute `gates.tool_paths.bwrap`, `gates.tool_paths.git` or `gates.tool_paths.go` values outside protected workspaces. Point Go at the SDK executable. Invalid explicit paths stop execution. Offline Python setups can specify `gates.python_home` and `gates.pytest_packages`.
- `OK` requires every gate, `must_change` and invariant to pass. Violations surface as error codes such as `MUST_NOT_HIT:ZERO_CREDS`, `INVARIANT_BROKEN:TOTALS`, `MUST_CHANGE_UNMET:STEP`.
- `repo_bundle_close {bundle_id, worktree, required_packets, joint_gates, invariants}` requires every listed packet to have finished `OK`, then runs the joint gates and checks invariants against the bundle baseline.

## ControlPlaneReceipt v2 Boundary

An optional `diagnostic_excerpt` carries up to 2,048 UTF-8 bytes of original diagnostic text. Newlines and names such as `func`, `class` and `def` survive. Credentials are removed. Keep raw source, document content and full command output inside the domain.

```json
{
  "schema_version": "ControlPlaneReceipt.v2",
  "task_id": "R1-r2",
  "domain": "review",
  "status": "OK",
  "title_alias": "review R1",
  "gate_summary": "REVIEW_DONE(issues=3)",
  "error_codes": [],
  "issues": [{"issue_id": "SharedLoadLock", "severity": "P0"}, {"issue_id": "EditDelete", "severity": "P1"}],
  "severity_counts": {"p0": 1, "p1": 1, "p2": 0, "p3": 0},
  "metrics": {"duration_ms": 42, "turns": 1, "diff_files_count": 0},
  "artifact_urls": [],
  "next_action_type": "FIX_GATE"
}
```

- `severity_counts` is derived from `issues[]`. Identical findings count once. Conflicting levels block acceptance with `ISSUE_SEVERITY_CONFLICT`. Accepted packets include `checkpoint_sha256` for optional `checkpoints` comparison at bundle close.
- `gate_summary` must match `TOKEN` or `TOKEN(args)` (≤128 chars); `title_alias` is a short ASCII public alias.
- `artifact_urls` accept only `https` URLs without userinfo, query, fragment or percent-escapes, optionally restricted to `receipt.allowed_artifact_hosts`.
- Strict validation rejects unknown fields, duplicate JSON keys and `v1` receipts; any violation adds `CONTROL_PLANE_LEAK_BLOCKED` and prevents `OK`.
- Packet and bundle receipts carry an optional `audit` block (enums and counts only): `level` (`packet`/`bundle`), `attempts`/`attempts_ok`/`attempts_error`, `packet_status` or `bundle_status` (always equal to the receipt `status`), `artifact_binding` (`bound`/`disabled`/`failed`/`none`), and for bundles `packets_ok`/`packets_not_ok`/`packets_missing`/`packets_bound`. A failed bundle therefore still shows which packets completed with bound digests.

## Document Read-Back Gate

Configure exact document IDs and move destinations. Supply `expected_revision` for `doc_patch` and `doc_exec_packet`. Prefer atomic conditional writes. Providers explicitly advertising `revision_checked_write` can use a pinned block snapshot and revision checks before and after writing. That fallback cannot close the read/write race. Unsafe targets stay drafts or fail before writing. Set `ASSET_KERNEL_DOC_JOURNAL_DIR` to a private directory for snapshots and operation records. Reconcile `DOC_WRITE_UNCERTAIN` before retrying.

`doc_exec_packet` pins every allowed section (id, heading, level, outline position, full content) before prompting, re-reads the document right before writing (`DOC_BASE_CHANGED` if anything moved, nothing written), then reads the committed state back by the same section ids. `OK` requires every patched section to have changed (`DOC_READBACK_TARGET_UNCHANGED`), no new duplicate top-level or same-named sibling heading (`DOC_READBACK_DUPLICATE_HEADING`), an identical outline outside the allowed subtrees (`DOC_READBACK_BOUNDARY_CHANGED`), byte-identical protected sections (`DOC_READBACK_PROTECTED_CHANGED`), and the acceptance contract to hold on the committed bytes. `artifact_sha256` is computed from the read-back bytes, never from the proposed text.

## Inner-Model Audit Trace

The example enables `inner_llm.require_audit`. Set both trace and witness locations before running packets. Missing evidence or a write error prevents acceptance. With this option off, unconfigured sinks remain optional.

Set `ASSET_KERNEL_LLM_TRACE_FILE=/path/llm_trace.jsonl` to append one line per inner-model **attempt** with `ts` (RFC3339), `trace_tag` (`task_id/turn-N`), `attempt`, `pool`, `model`, `http_status`, `request_id` (gateway `x-request-id`), `upstream_id` (response `id`), `request_sha256`, `response_sha256` (exact bytes received), token usage, `content_sha256`, and per-call slice/artifact audit fields: `slice_audit` (`"attached"` or `"not_applicable"`), `slice_manifest_sha256`, `slice_count`, `any_truncated`, and `artifact_sha256` (bound automatically on accepted `repo_exec_packet` / `doc_exec_packet` runs, or via `review_receipt` `artifact_sha256` + `trace_tags`). Prompts, source slices, and completions are never written.

Input-manifest fields extend that contract without changing it: `raw_slice_manifest_sha256` (file versions and slices before budget trimming), `effective_slice_manifest_sha256` (exactly the bytes that reached the model, omitted inputs excluded), `truncation_reason` (`window`, `budget_trimmed`, `budget_exhausted`), `witness_sha256`, and `attempt_status` (`ok`/`error`).

With tracing on, a packet needs a successful trace binding. Strong audit checks the attempt IDs and input witnesses for the current run, including retries. Missing or unwritable sinks fail explicitly. Strong review receipts require both `trace_tags` and `artifact_sha256`.

Set `ASSET_KERNEL_AUDIT_WITNESS_DIR=/path/in-domain/witness` to record input versions, ranges and truncation before each attempt. Each `attempts/<tag>/attempt-<n>-<id>.json` has a random attempt ID. Private directories use `0700` and files use `0600`. The `blobs/` directory holds content-addressed inputs and prompts. The `records/` directory holds artifact read-back evidence. Keep both in-domain. A failed witness write stops the request.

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

# Run MCP server over stdio (L1 by default) or tier-bound Unix sockets
persona-asset-kernel mcp-serve --stdio-tier L1
persona-asset-kernel mcp-serve --runtime-dir "$RUNTIME_DIR"     # l1.sock + l2.sock
persona-asset-kernel mcp-serve --l1-socket /run/ak/l1.sock --l2-socket /run/ak/l2.sock
```

## Persona Extension Packaging

- Manifest: [`persona-extension.json`](persona-extension.json) (`manifest_version: 1`, `contributes.mcp_servers`, `contributes.prompts`, `contributes.skills`)
- Sandbox profile declaration: [`sandbox/profile.json`](sandbox/profile.json)
- Assistant instructions & skill: [`prompts/instructions.md`](prompts/instructions.md), [`skills/asset-kernel/SKILL.md`](skills/asset-kernel/SKILL.md)
