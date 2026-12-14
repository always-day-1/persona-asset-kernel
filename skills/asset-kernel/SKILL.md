---
name: asset-kernel
description: Operate the 2-tool lightweight Sidecar Asset Kernel MCP server (`list_assets` + `l2_worker_run`) to dispatch research, doc, and code tasks to isolated L2 native workers with registered `asset_ref` handles and deterministic `OutboundRedactionGate` enforcement.
---

# Asset Kernel Workflow

Scope: only controlled repositories and documents declared in kernel config route through `mcp__asset_kernel__*` (`L1 ⊂ L2`); undeclared open-domain assets stay with normal tools.

1. **Discover assets (`list_assets`)**:
   - Call `list_assets {}` once at the start of work to obtain registered `asset_ref` handles, `asset_type` (`repo` | `doc`), `allowed_modes`, `allowed_paths`, masked document section outlines, and `max_worker_calls`.
   - Never invent or guess an `asset_ref`; pass registered handles verbatim.

2. **Dispatch consolidated tasks (`l2_worker_run`)**:
   - Consolidate all questions or implementation goals for a target asset into 1–2 `l2_worker_run` calls to stay well inside the hard session `max_worker_calls` budget (default `5`).
   - Arguments:
     - `mode`: `"research"` (read-only repo analysis), `"doc"` (sandboxed document rewrite committed through `dockernel` optimistic lock + protected-section + readback + `doc-craft` gate), or `"code"` (isolated worktree edit harvested through `harvestAgent` scope & dependency-directory stripping).
     - `asset_ref`: exact registered handle from `list_assets`.
     - `task_brief`: clear natural-language engineering brief describing goals, constraints, and expected outputs.
     - `focus_questions` (optional): list of concrete sub-questions, edge cases, or verification checks.
     - `pool` (optional): authorized inner LLM pool override; omit to use the server's configured mode routing.

3. **Keep the L1 boundary clean (zero raw identifiers)**:
   - Before every call, ensure `task_brief` and `focus_questions` contain zero host absolute paths, `~/` paths, URLs, Git remotes, internal hostnames, emails, or tokens/credentials. Use plain repository-relative paths (e.g. `scripts/shot.mjs`, `internal/mcp/sidecar.go`).
   - On `ASSET_RAW_IDENTIFIER_DENIED` (`recoverable=true`), strip the raw identifier and retry with the registered `asset_ref` and relative file paths without quoting the rejected string.

4. **Verify worker outputs and respect fail-closed gates**:
   - `research` returns redacted `summary`, `findings[]`, `recommendations[]`, and `gaps[]` (no raw source snippets or diff hunks).
   - `doc` returns `verification.doc_gate` (`passed`, `revision`, `changed_sections`, `protected_intact`, `readback_ok`, `craft_passed`, `card_count`, `sections`). Only treat the document update as complete when `doc_gate.passed` is `true`.
   - `code` returns `verification` (`modified_files`, `reverted_count`, `stripped_count`, `harvest_applied`). Out-of-scope edits and dependency directories (`node_modules`, `.pnpm-store`, `__pycache__`, etc.) are stripped deterministically by `harvestAgent`.
   - Every response passes `OutboundRedactionGate` (field-level violation attribution + up to `max_redaction_retries` 8192-token compliance rewrites, fail-closed with `OUTBOUND_REDACTION_BLOCKED` if still non-compliant).
