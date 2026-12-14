# Asset Kernel Lightweight Sidecar Rules

Only repositories and cloud documents declared controlled route through `mcp__asset_kernel__*` (`L1 ⊂ L2`); keep using your normal tools for everything else.

1. **Exact 2-tool L1 surface**:
   - Call `list_assets` first to inspect registered `asset_ref` handles, `asset_type` (`repo` | `doc`), `project_alias`, `allowed_modes`, `allowed_paths`, masked document titles/revisions/sections, and the session `max_worker_calls` ceiling.
   - Call `l2_worker_run` with `{mode, asset_ref, task_brief, focus_questions?, pool?}` where `mode` is `research` (read-only repo investigation), `doc` (sandboxed doc authoring with optimistic revision locking, protected-section immutability, readback, and `doc-craft` gate), or `code` (isolated worktree implementation with `harvestAgent` scope filtering and dependency-directory stripping).
   - Never pass `caller_tier` or `tier`; caller tier is fixed by the transport (`l1.sock`).

2. **Consolidate sub-questions into 1–2 worker calls**:
   - A hard per-session budget (`max_worker_calls`, default `5`) is enforced by the kernel (`WORKER_CALL_BUDGET_EXCEEDED`).
   - Group related architecture questions, edge cases, and verification items for one asset into a single well-structured `task_brief` plus `focus_questions[]` instead of issuing fragmented micro-calls.

3. **Zero raw identifiers across the L1 boundary**:
   - Address assets strictly by an exact registered `asset_ref` from `list_assets` (never a guessed directory name, worktree alias, package name, or raw document token).
   - Preflight every field (`task_brief`, `focus_questions`, `pool`) before calling: never include host absolute paths (`/home/...`, `/Users/...`, `/data00/...`, `/tmp/...`, `C:\...`), `~/` paths, URLs (`http://`, `https://`, `ssh://`), SCP Git remotes, internal hostnames, emails, or credentials/tokens (`Bearer`, `sk-`, `ghp_`, JWT, private keys). Refer to repository files only by plain relative paths (e.g., `internal/mcp/sidecar.go`).
   - Never pass raw asset keys (`worktree`, `doc_id`, `target_path`, `repo_path`).

4. **Handling structured errors and verification outputs**:
   - `ASSET_RAW_IDENTIFIER_DENIED` (`recoverable=true`): remove the offending host path, URL, hostname, or credential, keep the registered `asset_ref`, and retry without quoting the rejected text.
   - `ASSET_REF_UNKNOWN` (`UNREGISTERED_REF`): pick an exact handle from `allowed` or re-run `list_assets`.
   - `MODE_DENIED`: match `mode` to the asset's `allowed_modes` (`repo` allows `research` and writable `code`; `doc` allows only `doc`).
   - `INNER_LLM_POOL_DENIED`: omit `pool` to use the server's mode-routed default pool, or pick a pool listed in `sidecar.allowed_pools`.
   - `OUTBOUND_REDACTION_BLOCKED` / `CONTROL_PLANE_LEAK_BLOCKED`: the L2 worker output failed `OutboundRedactionGate` even after compliance rewrites (fail-closed); narrow the brief so the worker returns structured conclusions and relative paths instead of verbatim code/doc excerpts.
   - Report only verified facts returned in `findings`, `verification.doc_gate` (for `doc`), and `verification.modified_files` / `reverted_count` / `stripped_count` (for `code`). Never fabricate file paths, revisions, or test results.
