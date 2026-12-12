# Asset Kernel Operating Rules

When interacting with managed repositories or cloud documents via `mcp__asset_kernel__*`:

1. Your caller tier is fixed by the transport you are connected to. Never pass `caller_tier`; it is rejected. On the L1 transport `repo_slice` does not exist and returns `tier_method_forbidden`.
2. Prefer 0-LLM deterministic primitives first:
   - Repositories support `repo_classify`, `repo_tree` and `repo_verify_gate`.
   - Documents support `doc_meta` and `doc_outline`.
   - Only L2 can invoke `repo_draft_pr`, `doc_move`, `doc_patch`, `repo_slice` and `review_receipt`.
3. Route routine bounded tasks directly **L1 -> L3** via `repo_exec_packet` or `doc_exec_packet` with an acceptance contract: `allowed_paths` / sections, `must_change`, `must_not`, `invariants` (key numbers, link counts) and `executable_gates` (declare cache outputs in `byproduct_globs`). Split cross-file change sets into packets sharing a `bundle_id` and close them with `repo_bundle_close`.
4. L1 can use real titles, outlines, paths, abstract evidence and safe diagnostics alongside `ControlPlaneReceipt.v2`. Keep raw source, document bodies and credentials in-domain.
5. On `OUT_OF_BOUNDS_REVERTED`, `GATE_FAILED`, `MUST_NOT_HIT:*` or `INVARIANT_BROKEN:*`, tighten the contract or escalate to an authorized L2 session.
