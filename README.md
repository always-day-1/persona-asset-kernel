# persona-asset-kernel

**[Read the design and data boundary first](DESIGN.md)**. The external commander plans and coordinates. Only in-domain workers and tools operate on source files and document bodies.

## Architecture Overview

`persona-asset-kernel` has two tiers. Every in-domain repository and internal document follows the same strict isolation:

- **L1 external commander** orchestrates through logical handles (`repo_ref`, `doc_ref`) and pre-registered assertions. It receives document skeletons, repository-relative structure, assertion and gate matrices, P0–P3 review grades, structured error codes and `ControlPlaneReceipt.v2` results.
- **L2 in-domain kernel (this plugin)** alone reads and writes repositories and cloud documents. It runs deterministic 0-LLM primitives, slices, gates, short bounded execution and review packets (`max_turns <= 3`) on whitelisted `inner_llm` pools, optional sandboxed worktree agent sessions for code changes, repair and acceptance through pluggable `doc_provider` / `vcs_provider` adapters.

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
- `inner_llm.pools` whitelisted endpoints (`openai_compatible`, `anthropic_messages` or `command`); `mode: worktree_agent` additionally runs `repo_exec_packet` as isolated multi-turn worktree sessions, as many as the 2,400 s transport budget holds up to three (default 900 s each, so two, see [DESIGN.md](DESIGN.md#worktree-agent-sessions)); the removed `claude_cli` mode is rejected
- `repo_review_packet` returns structured `facts` and graded issues; facts carry only paths, lines, verified symbols and short statements
- `gates.allowed_commands` and named `gates.presets`

## Transport-Bound Caller Tiers

The caller tier is **never** read from request arguments. It is bound to the transport a session arrives on:

| Transport | Tier | Tools routed |
|---|---|---|
| `$RUNTIME_DIR/l1.sock` (`--l1-socket`, mode `0600`) | L1 external commander | 10 tools |
| `$RUNTIME_DIR/l2.sock` (`--l2-socket`, mode `0600`) | L2 in-domain kernel | all 16 tools, including `repo_slice` and direct document operations |
| stdio | `--stdio-tier` (default `L1`) | as above for the chosen tier |

- `tools/list` on L1 does not list `repo_slice`; calling it returns JSON-RPC error `-32001` with `data.reason = "tier_method_forbidden"`.
- Any argument named `caller_tier` (or `tier`) is rejected with `-32002 tier_claim_forbidden`; all tool arguments are decoded strictly (unknown fields fail).
- Shared tools take `repo_ref` (`<ref>` or `<ref>/<relative path>`) and `doc_ref` registered in `domains.repo_refs` / `domains.doc_refs`. A raw `worktree` or `doc_id` returns `ASSET_RAW_IDENTIFIER_DENIED`; unknown or escaping handles return `ASSET_REF_UNKNOWN`.
- Every L1 response passes an outbound backstop: absolute paths, URLs of any scheme, SCP-style Git remotes, bare `domains.document_hosts` and `controlled_hosts` names, configured roots and document or folder tokens yield `CONTROL_PLANE_LEAK_BLOCKED`. L1 errors carry only their leading code.
- Sockets are created in a `0700` runtime directory, chmod `0600`, and on Linux peers with a different uid are dropped (`SO_PEERCRED`).
- Give the L1 sandbox only `l1.sock`; mount `l2.sock` only into authorized in-domain sessions.
- Keep the private directory at `0700`. Leave the persistent lock files in place after shutdown.

## Exposed MCP Tools

| Domain | Layer | Tool | Tiers | Behavior |
|---|---|---|---|---|
| Document | 0-LLM | `doc_outline` / `doc_meta` | L1, L2 | Skeleton (masked headings, `protected`, optional count `slots`) and masked metadata |
| Document | 0-LLM | `doc_move` / `doc_patch` | L2 | Scoped move or conditional patch |
| Document | Bounded LLM | `doc_exec_packet` | L1, L2 | Section-scoped rewrite under an acceptance contract; checked before the write and re-checked on the bytes read back by section id |
| Repository | 0-LLM | `repo_classify` | L2 | Controlled-path and host classification |
| Repository | 0-LLM | `repo_tree` | L1, L2 | Bounded repository-relative listing |
| Repository | 0-LLM | `repo_outline` | L1, L2 | Symbol names, kinds, line anchors; Go signatures and callee names; no bodies or values |
| Repository | 0-LLM | `repo_draft_pr` | L2 | Draft PR |
| Repository | 0-LLM | `repo_verify_gate` | L1, L2 | Server preset, `exit_code`, `rule_codes` and an abstract `diagnostic`, byproducts cleaned |
| Repository | 0-LLM | `repo_slice` | L2 | `lines` / `symbol` / `const` / `callers` slices with audit fields |
| Repository | Bounded LLM | `repo_exec_packet` | L1, L2 | Scoped edits under an acceptance contract with auto-revert |
| Repository | 0-LLM | `repo_bundle_close` | L1, L2 | Cross-packet joint gates, invariants and an optional plan |
| Repository | Bounded LLM | `repo_review_packet` | L1, L2 | Structured findings with grades, locations, rule codes, impact, symbol kinds, cross-file counts and verdict |
| Both | 0-LLM | `assertion_register` | L1, L2 | Append-only pre-registered assertions bound to a `plan_id` |
| Review | 0-LLM | `review_receipt` | L2 | Receipt whose severity counts derive from structured issues |

The default extension exposes all ten L1 tools over stdio, including `repo_exec_packet`, `doc_exec_packet`, `repo_bundle_close` and `repo_review_packet`. The [transport contract](DESIGN.md#two-capability-layers-and-two-caller-tiers) lists all six L2-only tools.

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
  "repo_ref": "managed/docs",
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
- `executable_gates` select a server-defined preset by name. Enable only required programs in `gates.allowed_commands`. The [sample](config.example.yaml) includes Go, Cargo, Python, pytest, Node, TypeScript, npm and Make. Keep selectors in the preset. A private offline copy runs with a 180-second timeout ceiling and snapshot limits of 50,000 files and 256 MiB.
- `gates.preset_dirs` runs a preset in a repository subdirectory, such as a nested Go module. Requests cannot choose the directory. A missing directory fails the gate with `GATE_PRESET_DIR_MISSING`.
- Tracked symbolic links are recorded by target and never followed. Gate copies recreate only links that resolve inside the copy. A link at or above an allowed path refuses the packet with `SNAPSHOT_SYMLINK_IN_SCOPE`.
- Default tool lookup uses system-owned directories. For a user installation, set absolute `gates.tool_paths.bwrap`, `gates.tool_paths.git` or `gates.tool_paths.go` values outside protected workspaces. Point Go at the SDK executable. Invalid explicit paths stop execution. Offline Python setups can specify `gates.python_home` and `gates.pytest_packages`.
- `OK` requires every gate, `must_change` and invariant to pass. Violations surface as error codes such as `MUST_NOT_HIT:ZERO_CREDS`, `INVARIANT_BROKEN:TOTALS`, `MUST_CHANGE_UNMET:STEP`.
- `repo_bundle_close {bundle_id, repo_ref, required_packets, joint_gates, invariants}` requires every listed packet to have finished `OK`, then runs the joint gates and checks invariants against the bundle baseline.

## Pre-Registered Assertions

L1 registers acceptance checks once, before execution. Later calls cannot weaken them:

```json
{
  "plan_id": "dr-rewrite-1",
  "domain": "repo",
  "repo_ref": "managed/docs",
  "pre_registered_assertions": [
    {"id": "keys", "kind": "literals_present", "units": ["runbook/*.md"], "literals": ["72=35/32/5"]},
    {"id": "scope", "kind": "scope_within", "units": ["runbook/backup.md"]},
    {"id": "frozen", "kind": "unit_untouched", "units": ["runbook/restore.md"]},
    {"id": "lint", "kind": "gate_pass", "gate": "go_vet"},
    {"id": "fn", "kind": "symbol_changed", "units": ["backup/plan.go"], "symbol": "Plan.Apply"}
  ]
}
```

- `assertion_register` returns `assertions_sha256`. Packets and bundle closes pass `plan_id`, optionally with that fingerprint. Packets may also register an unknown plan inline. A plan with assertions that differ, or bound to another target, is refused before any model call with `ASSERTION_TAMPERED` or `ASSERTION_PLAN_TARGET_MISMATCH`.
- Document plans use section IDs as `units` and may add `revision_advanced`. Repository plans may add `gate_pass` (a configured preset name) and `symbol_changed`. Unknown fields such as `command` are rejected. Set `"optional": true` for advisory rows.
- Receipts add `plan_id`, `assertions_sha256` and `assertion_matrix` rows (`assertion_id`, `kind`, `required`, `passed`, `witness_digest`, `diagnostic` such as `LITERALS_MISSING(1/2)`). Failed required rows add `ASSERTION_FAILED:<ID>` and are fed back to the worker. `OK` is impossible with a failed or missing required row.
- A required failure on committed document bytes halts that document (`ASSERTION_TARGET_HALTED`) until the marker is removed. Set `ASSET_KERNEL_ASSERTION_DIR` to a private directory; it defaults to `~/.local/state/persona-asset-kernel/assertions`.

## ControlPlaneReceipt v2 Boundary

Gate failures carry an optional structured `diagnostic`: `category` (`COMPILE`, `VET`, `TEST`, `BUILD`, `SCRIPT_MISSING`, `TARGET_MISSING`, `EXIT`), `gate`, `rule_code` such as `GO_UNDEFINED`, `failed_tests`, and a repository-relative `path`, `line` and `location_class` verified against the judged tree. Error text, echoed source lines, document content and full command output stay inside the domain; the retired `diagnostic_excerpt` field is rejected. Review issues may add a relative `path`, `line` and `rule_code`.

```json
{
  "schema_version": "ControlPlaneReceipt.v2",
  "task_id": "R1-r2",
  "domain": "review",
  "status": "GATE_FAILED",
  "title_alias": "review R1",
  "gate_summary": "REVIEW_BLOCKED(issues=2,dropped=0)",
  "error_codes": ["REVIEW_BLOCKING"],
  "issues": [{"issue_id": "SharedLoadLock", "severity": "P0", "path": "store/load.go", "line": 41, "rule_code": "LOCK_ORDER"}, {"issue_id": "EditDelete", "severity": "P1"}],
  "severity_counts": {"p0": 1, "p1": 1, "p2": 0, "p3": 0},
  "metrics": {"duration_ms": 42, "turns": 1, "diff_files_count": 0},
  "artifact_urls": [],
  "next_action_type": "FIX_GATE"
}
```

- `severity_counts` is derived from `issues[]`. Identical findings count once. Conflicting levels block acceptance with `ISSUE_SEVERITY_CONFLICT`. Accepted packets include `checkpoint_sha256` for optional `checkpoints` comparison at bundle close.
- `gate_summary` must match `TOKEN` or `TOKEN(args)` (≤128 chars); `title_alias` is a short ASCII public alias.
- `artifact_urls` are for L2 `review_receipt` only and accept only `https` URLs without userinfo, query, fragment or percent-escapes, optionally restricted to `receipt.allowed_artifact_hosts`.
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

# Run BotMux runtime plugin tests
node --test integrations/botmux/*.test.mjs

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

## Persona Extension & Host Integrations

- Manifest: [`persona-extension.json`](persona-extension.json) (`manifest_version: 1`, `contributes.mcp_servers`, `contributes.prompts`, `contributes.skills`)
- Sandbox profile declaration: [`sandbox/profile.json`](sandbox/profile.json)
- Assistant instructions & skill: [`prompts/instructions.md`](prompts/instructions.md), [`skills/asset-kernel/SKILL.md`](skills/asset-kernel/SKILL.md)
- BotMux runtime isolation plugin: [`integrations/botmux/`](integrations/botmux/README.md) (`BOTMUX_RUNTIME_PLUGIN` hook applying `L1 ⊂ L2` precision control: the CLI keeps network, `HOME`, hooks and arguments while configured controlled paths, credentials, env keys and `l2.sock` are masked and `l1.sock` is the only kernel entry; synced to the 10-tool L1 contract via `TestBotMuxPluginMatchesServerL1Tools`)

## Contributing

- Configure a GitHub noreply email (`users.noreply.github.com`) for all commits and keep code, messages, and metadata free of internal identifiers or secrets.
- Pull requests targeting `main` must pass `privacy-check` (`bash scripts/privacy-check.sh`), `go-test`, and `botmux-test` before merge.
