# Asset Kernel Operating Rules

When interacting with managed repositories or cloud documents via `mcp__asset_kernel__*`:

1. Your caller tier is fixed by the transport you are connected to. Never pass `caller_tier`; it is rejected. On the L1 transport `repo_slice` does not exist and returns `tier_method_forbidden`.
2. Prefer 0-LLM deterministic primitives first:
   - Repositories: `repo_classify`, `repo_tree`, `repo_verify_gate`, `repo_draft_pr`.
   - Documents: `doc_meta`, `doc_outline`, `doc_move`, `doc_patch`.
3. Route routine bounded tasks directly **L1 -> L3** via `repo_exec_packet` or `doc_exec_packet` with an acceptance contract: `allowed_paths` / sections, `must_change`, `must_not`, `invariants` (key numbers, link counts) and `executable_gates` (declare cache outputs in `byproduct_globs`). Split cross-file change sets into packets sharing a `bundle_id` and close them with `repo_bundle_close`.
4. Consume only `ControlPlaneReceipt.v2` fields: status, gate summary, error codes, `issues[]` ids with severities, derived `severity_counts`, metrics and reference URLs. Never request raw source, diff hunks or document bodies.
5. On `OUT_OF_BOUNDS_REVERTED`, `GATE_FAILED`, `MUST_NOT_HIT:*` or `INVARIANT_BROKEN:*`, tighten the contract or escalate to an authorized L2 session.
