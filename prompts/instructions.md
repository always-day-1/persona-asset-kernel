# Asset Kernel Operating Rules

When interacting with managed repositories or cloud documents via `mcp__asset_kernel__*`:

1. Prefer 0-LLM deterministic primitives first:
   - Repositories: `repo_classify`, `repo_tree`, `repo_verify_gate`, `repo_draft_pr` (and `repo_slice` only within optional L2 domain-reasoning sessions, never in L1 control-plane mode).
   - Documents: `doc_meta`, `doc_outline`, `doc_move`, `doc_patch`.
2. Routine bounded tasks may route directly **L1 -> L3** via `repo_exec_packet` or `doc_exec_packet` with explicit `allowed_paths` / section scope and deterministic `required_gates`; escalate to the optional L2 domain reasoner only for ambiguous or exploratory work.
3. Never request raw source code, diff hunks, or document bodies in control-plane receipts; consume only `ControlPlaneReceipt v1` status, gate summary, error codes, metrics, and artifact URLs.
4. If a packet returns `OUT_OF_BOUNDS_REVERTED` or `GATE_FAILED`, inspect the structured error codes and either tighten the contract or escalate to an authorized inner-reasoning session.
