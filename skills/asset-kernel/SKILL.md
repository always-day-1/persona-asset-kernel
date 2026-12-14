---
name: asset-kernel
description: Operate the 2-tool lightweight Sidecar Asset Kernel MCP server (`list_assets` + `l2_worker_run`) to dispatch research, doc, and code tasks to isolated L2 native workers with registered `asset_ref` handles and deterministic `OutboundRedactionGate` enforcement.
---

# Asset Kernel Workflow

Scope: only controlled repositories and documents declared in kernel config route through `mcp__asset_kernel__*` (`L1 ⊂ L2`); undeclared open-domain assets stay with normal tools.

1. **Discover assets and decompose the request (`list_assets`)**:
   - Call `list_assets {}` once at the start of work to obtain registered `asset_ref` handles, `asset_type` (`repo` | `doc`), `allowed_modes`, `allowed_paths`, masked document section outlines, and `max_worker_calls`.
   - Never invent or guess an `asset_ref`; pass registered handles verbatim.
   - Before dispatching workers, extract three checklists from the user's request: (a) all required deliverables and sub-questions (including operational routing and handoff context checklists when requested), (b) concrete edge states or acceptance conditions, and (c) explicit negative constraints (such as "diagnosis only, no fix proposals" or "do not fabricate contacts").

2. **Dispatch consolidated tasks with lossless cross-hop handoff (`l2_worker_run`)**:
   - Consolidate related questions or implementation goals for one asset into 1–2 `l2_worker_run` calls to stay well inside the hard session `max_worker_calls` budget (default `5`), covering every relevant registered asset on multi-asset tasks.
   - Arguments:
     - `mode`: `"research"` (read-only repo analysis), `"doc"` (sandboxed document rewrite committed through `dockernel` optimistic lock, protected-section check, readback, and `doc-craft` gate), or `"code"` (isolated worktree edit harvested through `harvestAgent` scope and dependency-directory stripping).
     - `asset_ref`: exact registered handle from `list_assets`.
     - `task_brief`: clear natural-language engineering brief describing goals, constraints, and expected outputs.
     - `focus_questions` (optional): concrete sub-questions, edge cases, caller entry points, or verification checks.
     - `pool` (optional): authorized inner LLM pool override; omit to use the server's configured mode routing. Per-mode whitelists (`sidecar.mode_allowed_pools`) are strict, so an override outside the mode's list returns `INNER_LLM_POOL_DENIED`; omitting `pool` is always the safe default.
   - **`code` budget scheduling**: do not burn two or more calls on read-only `research` before a `code` task; the `code` worker investigates the repository itself. Combine investigation with the smallest working change in the first `code` call, and keep the final remaining call for the full regression run and scratch-file cleanup (when `worker_budget.remaining` is 1, send only that closure call).
   - **Lossless cross-hop handoff**: whenever `research` uncovers concrete edge states, state-machine or readiness conditions, multiple caller entry points, dependency constraints, or unresolved checks, carry every relevant constraint explicitly into the next `code`, `doc`, or follow-up `research` call's `task_brief` and `focus_questions` without dropping details.

3. **Keep the L1 boundary clean (zero raw identifiers and slash hygiene)**:
   - Before every call, ensure `task_brief` and `focus_questions` contain zero host absolute paths, `~/` paths, URLs, Git remotes, internal hostnames, IPv4 addresses, emails, or tokens and credentials.
   - Use `/` only inside plain repository-relative file paths (for example, `scripts/shot.mjs`, `internal/mcp/sidecar.go`). Do not use leading slashes for route names or join ordinary prose concepts with `/` (use commas, `、`, or `and`).
   - Never place a leading-slash Unix path (such as `/internal/mcp/`, `/api/v1/orders`) in any `l2_worker_run` argument: `task_brief`, each `focus_questions[]` item, or `pool`. The kernel refuses it with `PLAN_A_ABS_PATH_DENIED` (`reason=LEADING_SLASH_PATH`, `recoverable=true`, `field` names the argument); rewrite only that field as a repository-relative path or a plain route name and retry with the same `asset_ref`.
   - On `ASSET_RAW_IDENTIFIER_DENIED` (`recoverable=true`), strip the raw identifier and retry with the registered `asset_ref` and relative file paths without quoting the rejected string.

4. **Close the verification loop and reconcile before final delivery**:
   - `research`: verify relative paths, line numbers, symbols, branches, and counterexamples. If the worker returns `status=PARTIAL` or `verification.synthesized=true` with core gaps and `worker_budget.remaining > 0`, dispatch one targeted follow-up call narrowed to the missing checks.
   - `doc`: require `verification.doc_gate.passed == true` (`revision`, `changed_sections`, `protected_intact`, `readback_ok`, `craft_passed`, `card_count`). Follow up if metrics or gates remain incomplete and budget allows.
   - `code`: require both targeted edge-case tests and any available repository full or end-to-end test scripts to run with exact commands, exit codes, and pass, fail, and skip counts, verifying all affected entry points instead of inferring end-to-end safety from one local test. Reconcile your summary against deterministic `verification` fields (`modified_files`, `reverted_count`, `stripped_count`, `harvest_applied`, `diff_stat`, `test_run_summary`, `stripped_artifacts`). `test_run_summary` gives the category, status, exit code and pass, fail and skip counts of the last test or build command even when the session timed out; if it is missing or not `passed` and budget remains, run one closure call.
   - **Pre-delivery gate**: check every user deliverable (including escalation routing and required handoff context such as scenario, region, and redacted request identifiers where applicable), enforce every explicit negative constraint above default templates (deleting any out-of-scope suggestions), and keep verified facts, inferences, and unverified gaps strictly separated.
   - Every response passes `OutboundRedactionGate` (field-level violation attribution plus up to `max_redaction_retries` 8192-token compliance rewrites, fail-closed with `OUTBOUND_REDACTION_BLOCKED` if still non-compliant). When `sidecar.mode_fallback_pools` names a fallback for the mode, the server re-runs the request once on that pool through the same gate before failing; `pool_routing` (`pool`, `fallback_from_pool`) reports which pool produced the result, and the retry does not consume another worker call.
