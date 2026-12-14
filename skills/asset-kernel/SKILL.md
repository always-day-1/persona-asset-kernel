---
name: asset-kernel
description: Operate the two-tier Asset Kernel MCP server (L1 commander, L2 in-domain kernel) through logical repo_ref/doc_ref handles, 0-LLM primitives, contract-governed execution and review packets, pre-registered assertions and ControlPlaneReceipt v2 verification.
---

# Asset Kernel Workflow

Scope: only repositories and documents declared controlled route through these tools (`L1 ⊂ L2`); undeclared assets stay with the normal tools.

1. **Use handles**: Address repositories as `repo_ref` (`<ref>` or `<ref>/<relative path>`) and documents as `doc_ref`. Raw paths, Git URLs, document links and tokens are refused on shared tools and never returned to L1.
   - Before sending any L1 request, scan all arguments, including `intent`, `spec_ref`, nested literals and patterns. Remove absolute host paths (also when glued to other text), `~/` paths, `://`, HTTP(S) links, Git remotes and controlled host names. Keep file names repository-relative. Slash-separated prose, API routes and dotted file names are valid.
   - `ASSET_RAW_IDENTIFIER_DENIED` with `recoverable=true` means dispatch stopped. Rewrite the text using only `repo_ref` or `doc_ref` and retry the same request. Never repeat the rejected value.
2. **Stay deterministic whenever possible**:
   - Inspect structure with `repo_tree`, `repo_outline`, `doc_meta`, or `doc_outline` (skeleton, `protected` markers, optional `slots`; zero LLM tokens).
   - Use `repo_verify_gate` for a baseline. Batch related edits and named verification presets in one packet. The kernel shares build caches within that packet. Use the returned diagnostic to address failures before running the same gate again.
   - Only L2 may apply `doc_patch`, move documents with `doc_move`, request `repo_draft_pr` or call `repo_classify`.
3. **Pre-register acceptance**: `assertion_register {plan_id, domain, repo_ref|doc_ref, pre_registered_assertions}` binds immutable checks to one target and returns `assertions_sha256`. Use `repo_outline` for symbol names. Pass `plan_id` on packets or bundle closes and require a fully passing `assertion_matrix`.
4. **Run contract-governed packets**:
   - `repo_exec_packet {intent, repo_ref, allowed_paths, must_change, must_not, invariants, executable_gates, max_turns<=3, bundle_id?}`. A gate entry is `{"id":"unit","command":"<preset>"}`; gate argument errors return a valid `example`.
   - `doc_exec_packet {intent, doc_ref, expected_revision, allowed_sections, must_change, must_not, invariants, max_output_chars}`. Check `doc_outline(slots=true)` for cards, tables, rows and UTF-8 bytes. Keep protected subtrees untouched. Reconcile uncertain writes before retrying.
   - Out-of-bounds edits are reverted (`OUT_OF_BOUNDS_REVERTED`); `must_not` hits revert the whole delta; failing gates, unmet `must_change` or broken invariants prevent `OK`.
   - Close multi-packet change sets with `repo_bundle_close {bundle_id, repo_ref, required_packets, joint_gates, invariants}`.
   - Review with `repo_review_packet {repo_ref, intent, paths<=32}`; any P0 or P1 returns `GATE_FAILED` with `REVIEW_BLOCKING`.
5. **L2 only** (`l2.sock`): `repo_slice` with `mode` `symbol` / `const` / `callers` returns complete definitions with `resolved_path`, line range, `truncated`, `next_start_line` and `slice_sha256`; continue from `next_start_line` when truncated. `review_receipt` turns structured `issues[]` into a receipt whose severity counts are derived, never estimated.
6. **Timeouts**: gate `timeout_seconds` <= 180; HTTP pool calls 600 s; a `worktree_agent` packet runs 900 s sessions by default, as many as a 2,400 s packet budget holds and at most three; the BotMux L1 bridge waits 660 s per call (`call_timeout_seconds` raises it).
7. **Control-plane boundary**. Every packet response is a strict `ControlPlaneReceipt.v2` without raw bodies, code snippets, diff hunks, raw error text, absolute paths or links. Gate failures carry a structured `diagnostic`. L1 preflight refusals include a fixed recovery hint.
