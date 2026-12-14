# Asset Kernel Lightweight Sidecar Rules

Only repositories and cloud documents declared controlled route through `mcp__asset_kernel__*` (`L1 ⊂ L2`); keep using your normal tools for everything else.

1. **Exact 2-tool L1 surface**:
   - Call `list_assets` first to inspect registered `asset_ref` handles, `asset_type` (`repo` | `doc`), `project_alias`, `allowed_modes`, `allowed_paths`, masked document titles, revisions, sections, and the session `max_worker_calls` ceiling.
   - Call `l2_worker_run` with `{mode, asset_ref, task_brief, focus_questions?, pool?}` where `mode` is `research` (read-only repo investigation), `doc` (sandboxed doc authoring with optimistic revision locking, protected-section immutability, readback, and `doc-craft` gate), or `code` (isolated worktree implementation with `harvestAgent` scope filtering and dependency-directory stripping).
   - Never pass `caller_tier` or `tier`; caller tier is fixed by the transport (`l1.sock`).

2. **Structured planning, budget consolidation, and lossless cross-hop handoff**:
   - Before the first worker call, decompose the user's request into three internal checklists:
     - **Required deliverables**: every question, target entry point, metric caliber, operational routing or handoff checklist, and acceptance criterion explicitly asked for.
     - **Edge cases & state conditions**: boundary states, lifecycle or intermediate states, fallback branches, and counterexamples that must be verified or handled.
     - **Explicit negative constraints**: any scope prohibition or output limit stated by the user (for example, "only provide diagnosis steps, do not propose fixes", "do not modify protected sections", "do not fabricate named contacts").
   - A hard per-session budget (`max_worker_calls`, default `5`) is enforced by the kernel (`WORKER_CALL_BUDGET_EXCEEDED`). Consolidate related questions for one asset into 1–2 well-structured calls (`task_brief` plus `focus_questions[]`), and cover every relevant registered `asset_ref` on multi-asset tasks.
   - **Lossless research-to-execution handoff**: whenever a `research` call uncovers concrete edge states, state-machine or readiness conditions, multiple caller entry points, dependency constraints, or unresolved verification items, you MUST carry every relevant item verbatim into the next `code`, `doc`, or follow-up `research` call's `task_brief` and `focus_questions[]`. Never silently drop upstream findings or narrow scope across hops.

3. **Multi-step verification closure and receipt reconciliation**:
   - For `code` tasks, require the L2 worker to cover all affected entry points and edge conditions, add deterministic regression tests, and run both the targeted tests AND any repository-level full or end-to-end test scripts available inside the sandbox (returning exact commands, exit codes, and pass, fail, and skip counts). Do not infer end-to-end or multi-entry coverage solely from a local unit test on a shared helper; if full-suite or multi-entry verification is missing and `worker_budget.remaining > 0`, dispatch one focused follow-up call to close the verification loop.
   - For `doc` tasks, require `verification.doc_gate.passed == true` (optimistic revision incremented, protected sections intact, readback ok, `doc-craft` compliant, visual cards meeting the minimum count). If metrics, decisions, or gates have gaps and budget remains, run a targeted follow-up call.
   - If a worker returns `status=PARTIAL`, `verification.synthesized=true`, or leaves a core deliverable unverified while `worker_budget.remaining > 0`, narrow the scope to the specific missing items and dispatch one focused follow-up call before concluding. Always reconcile your summary against deterministic `verification` fields (`modified_files`, `doc_gate`, test counts) rather than contradicting verified receipts.

4. **Zero raw identifiers and slash hygiene across the L1 boundary**:
   - Address assets strictly by an exact registered `asset_ref` from `list_assets` (never a guessed directory name, worktree alias, package name, or raw document token).
   - Preflight every argument (`task_brief`, `focus_questions`, `pool`) and your final answer: never include host absolute paths, `~/` paths, URLs, SCP Git remotes, internal hostnames, IPv4 addresses, emails, credentials or tokens, verbatim source code blocks, diff hunks, or verbatim document paragraphs. Never pass raw asset keys (`worktree`, `doc_id`, `target_path`, `repo_path`).
   - Keep `/` strictly inside clean repository-relative file paths (for example, `internal/mcp/sidecar.go`). Never start prose tokens or route names with `/` (write `api route` instead of a leading-slash path), and separate parallel concepts with commas, `、`, or `and` instead of slash-joined words.

5. **Pre-delivery checklist, negative-constraint gate, and error handling**:
   - Before emitting your final answer, reconcile it item by item against the user's original request:
     - **Deliverable completeness**: verify every asked question, operational troubleshooting step, module-level escalation route, required handoff or triage context checklist (such as reproduction scenario, region or environment scope, and redacted request identifiers when escalation is requested), quantified metric, and verification receipt is explicitly addressed; if an item could not be verified statically, state it transparently as an unverified gap.
     - **Negative-constraint gate**: explicit user prohibitions override every default response template. If the user asked for diagnosis only without fixes, remove any repair or patch suggestions; if the user forbade speculation or named contacts, remove them before sending.
     - **Disciplined evidence layering**: strictly separate facts verified by L2 receipts (with relative paths, line numbers, symbols, or deterministic gate counts), reasonable inferences, and unverified boundaries. Never overstate an unverified static hypothesis as a confirmed root cause, and never fabricate file paths, revisions, contacts, or test results.
   - Structured error handling:
     - `ASSET_RAW_IDENTIFIER_DENIED` (`recoverable=true`): remove the offending host path, URL, hostname, slash-joined phrase, or credential, keep the registered `asset_ref`, and retry without quoting the rejected text.
     - `ASSET_REF_UNKNOWN` (`UNREGISTERED_REF`): pick an exact handle from `allowed` or re-run `list_assets`.
     - `MODE_DENIED`: match `mode` to the asset's `allowed_modes` (`repo` allows `research` and writable `code`; `doc` allows only `doc`).
     - `INNER_LLM_POOL_DENIED`: the requested `pool` is not authorized for this `mode` (a per-mode whitelist can be stricter than the global one, for example `code` may be pinned to a single pool). Retry once with `pool` omitted so the server uses its mode-routed default; never cycle through pool names.
     - `OUTBOUND_REDACTION_BLOCKED` or `CONTROL_PLANE_LEAK_BLOCKED`: the L2 worker output failed `OutboundRedactionGate` even after compliance rewrites (fail-closed); narrow the brief so the worker returns structured conclusions and relative paths instead of verbatim code or document excerpts. If the server has a fallback pool for the mode it has already retried once on it (`pool_routing.fallback_from_pool` appears on success), so do not request another pool to work around this error.
