---
name: asset-kernel
description: Operate the generic two-layer Asset Kernel MCP server using 0-LLM deterministic primitives, contract-governed execution packets, transport-bound caller tiers, and ControlPlaneReceipt v2 verification.
---

# Asset Kernel Workflow

1. **Classify first**: Call `repo_classify` on a repository or worktree before deciding whether operations belong to a controlled asset domain or an open workspace.
2. **Stay deterministic whenever possible**:
   - Inspect structure with `repo_tree`, `doc_meta`, or `doc_outline` (zero LLM tokens).
   - Run verification gates directly with `repo_verify_gate`; cache byproducts are cleaned automatically.
   - Only L2 may apply `doc_patch`, move documents with `doc_move` or request `repo_draft_pr`.
3. **Run contract-governed packets**:
   - `repo_exec_packet {intent, worktree, allowed_paths, must_change, must_not, invariants, executable_gates, max_turns<=3, bundle_id?}`.
   - `doc_exec_packet {intent, doc_id, expected_revision, allowed_sections, must_change, must_not, invariants, max_output_chars}`. Reconcile uncertain writes before retrying.
   - Out-of-bounds edits are reverted (`OUT_OF_BOUNDS_REVERTED`); `must_not` hits revert the whole delta; failing gates, unmet `must_change` or broken invariants prevent `OK`.
   - Close multi-packet change sets with `repo_bundle_close {bundle_id, worktree, required_packets, joint_gates, invariants}`.
4. **L2 only** (`l2.sock`): `repo_slice` with `mode` `symbol` / `const` / `callers` returns complete definitions with `resolved_path`, line range, `truncated`, `next_start_line` and `slice_sha256`; continue from `next_start_line` when truncated. `review_receipt` turns structured `issues[]` into a receipt whose severity counts are derived, never estimated.
5. **Control-plane boundary**: every packet response is a strict `ControlPlaneReceipt.v2` without raw bodies, code snippets, diff hunks, URL queries or fragments.
