---
name: asset-kernel
description: Operate the generic two-layer Asset Kernel MCP server using 0-LLM deterministic primitives, bounded inner-model execution packets, and ControlPlaneReceipt v1 verification.
---

# Asset Kernel Workflow

1. **Classify first**: Call `repo_classify` on a repository or worktree before deciding whether operations belong to a controlled asset domain or an open workspace.
2. **Stay deterministic whenever possible**:
   - Inspect structure with `repo_tree`, `doc_meta`, or `doc_outline` (zero LLM tokens).
   - Run verification gates directly with `repo_verify_gate` so exit codes and rule codes bypass LLM summarization.
   - Apply targeted edits with `doc_patch` or move documents with `doc_move`.
3. **Run bounded execution packets**:
   - Call `repo_exec_packet` with `{intent, worktree, allowed_paths, spec_ref, required_gates, max_turns}` (`max_turns <= 3`).
   - Call `doc_exec_packet` with `{intent, doc_id, allowed_sections, max_output_chars, max_turns}`.
   - Any out-of-bounds file edit is automatically reverted with status `OUT_OF_BOUNDS_REVERTED`.
   - Any failing required gate prevents `OK` and returns `GATE_FAILED`.
4. **Control-plane boundary**:
   - Every packet response passes through `redact_for_control_plane()` to emit a strict `ControlPlaneReceipt v1` payload without raw bodies, code snippets, or diff hunks.
