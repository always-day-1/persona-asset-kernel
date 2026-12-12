# Asset Kernel design

## Four design red lines · 2026-12-12

1. **North Star — physical separation of responsibilities.** The user's strongest external model (L1) commands the work, designs the solution and coordinates tasks. Only in-domain models and their tools (L2/L3) operate on source code and document bodies. All applicable access policies remain in force. Information-theoretic zero knowledge and prevention of inference are outside this design.
2. **Allowlist.** Preserve real task and document titles, headings, directories, repository names, paths, symbol signatures, abstract call and dependency edges, structured evidence, credential-scrubbed original errors, task status and approval progress.
3. **Denylist.** Keep source implementations and snippets, complete diffs, document paragraphs, raw attachments, credentials, tokens, SSH secrets, private keys and full in-domain transcripts inside the domain. This rule takes precedence in mixed fields.
4. **Prevent overengineering.** No 20-bit budgets, fixed time slots, anonymized `task:xxxx` or `S001` slots, or single-language gate implementations. Keep both production and test line deltas in the host Assistant root package at or below zero. Business integrations belong in plugins. The next iteration plans `repo_outline`, `doc_create` and an HTML/SVG diagram rendering pipeline. None is an active tool today.

## Responsibilities

```mermaid
flowchart LR
    A[L1 external commander] -->|Intent and acceptance criteria| K[L3 kernel]
    A -->|Complex question| B[L2 in-domain reasoner]
    B -->|Scoped operation| K
    K -->|Bounded work| W[In-domain worker]
    K -->|Checked access| D[Repository or document]
    K -->|Metadata and receipts| A
    B -->|Abstract evidence| A
```

Routine requests can skip L2. L3 owns the providers, model routes, validation and recovery. L1 has no shell or file access to those resources.

## Data boundary

| Information | L1 may receive | Keep in L2/L3 |
|---|---|---|
| Task and document | Real titles, outline, headings, revision | Body, paragraphs, embedded objects |
| Repository | Name, directory tree, file paths | Source fragments, diffs, file attachments |
| Reasoning | Signatures, call chains, dependency abstractions | Implementations, raw traces and prompts |
| Verification | Structured evidence matrix, counts, fingerprints | Witness blobs, block snapshots, operation journals |
| Diagnostics | Original error text and locations | Echoed source lines, body excerpts, secrets |
| Identity | Public artifact references | Credentials, access tokens, private keys |

Providers must return structural headings and safe diagnostics. Keep compiler source echoes and test stdout in-domain. The optional `diagnostic_excerpt` field preserves multiline error text up to 2,048 UTF-8 bytes after credential removal. It is independent of the machine-readable `gate_summary`.

### Non-goals

The planner does not need a checkout, a document provider or worker credentials. Test both the useful information that survives and the raw content that stays inside.

## Two capability layers and two caller tiers

The first layer runs deterministic primitives without a model. The second delegates bounded execution packets to an in-domain model. Caller tiers are independent of those layers. [MCP registration](internal/mcp/server.go) exposes 8 tools to L1 and all 13 to L2. The [extension manifest](persona-extension.json) exposes exactly the L1 set over stdio.

| Capability | Tools | Transport | Manifest |
|---|---|---|---|
| Document structure | `doc_outline`, `doc_meta` | L1 and L2 | Yes |
| Repository structure | `repo_classify`, `repo_tree` | L1 and L2 | Yes |
| Verification recipe | `repo_verify_gate` | L1 and L2 | Yes |
| Execution packets | `repo_exec_packet`, `doc_exec_packet` | L1 and L2 | Yes |
| Joint verification | `repo_bundle_close` | L1 and L2 | Yes |
| Direct document operations | `doc_move`, `doc_patch` | L2 | No |
| Source access and draft publication | `repo_slice`, `repo_draft_pr` | L2 | No |
| Structured findings | `review_receipt` | L2 | No |

Only the execution-packet row invokes a model. A packet conveys intent and a bounded scope. The worker produces the edits. `repo_slice` returns source even in symbol mode and must stay on L2.

## Operation safety and object authorization

| Enforcement point | Required condition | Refusal or recovery |
|---|---|---|
| Host | Isolate L1 from protected paths, providers and L2 socket | Refuse unsupported execution |
| Transport | Server binds tier, private socket directory, exclusive lock | Reject claims and unsafe replacements |
| Model | Server-configured worker pool, optional L2 reasoner | Reject other pools and HTTP redirects |
| Repository | Pinned `controlled_paths` root and safe relative objects | Deny escapes and changed identities |
| Gate | Validated server preset on a disposable Linux copy | No caller commands or inherited environment |
| Publication | Same baseline, verified write and restoration | Quarantine `REPO_STATE_UNCERTAIN` |
| Document | Listed `controlled_docs` ID, stable block IDs, complete snapshots | Reject drift and truncation |
| Document change | `expected_revision`, pinned blocks, saved operation | Conditional or revision-checked write |
| Side effects | L2, allowed move folder or derived repository and branch | Reject before provider call |

The host must control socket visibility. A same-user check alone cannot separate two workloads. Keep the server, its configuration and its provider credentials outside the planner's sandbox. Enable only approved endpoints. The host must apply the same routing policy to auxiliary model calls and avoid automatic body or attachment forwarding.

Prefer a provider with atomic conditional writes. A provider that explicitly supports revision-checked writes can instead snapshot and recheck the target blocks and revision immediately before the operation, then verify the revision and actual blocks afterward. This leaves a concurrency window between the last read and the write. Keep a draft when the target cannot be verified safely. Stop at the first write failure and reconcile uncertain outcomes against the journal before retrying.

An uncertain repository requires manual reconciliation before restarting the kernel because its quarantine is process-local.

## Deterministic verification and future handoffs

`OK` requires the declared checks and verified artifact. Conflicting severities for one issue ID yield `ISSUE_SEVERITY_CONFLICT`. Only unambiguous findings contribute to counts. With `inner_llm.require_audit` enabled, missing attempts, witness failures or failed trace binding block success.

Each accepted packet returns `checkpoint_sha256` over the plan, execution settings, input baseline and artifact. A caller can supply `checkpoints` keyed by required task ID on bundle close. A mismatch blocks closure. The ledger is in memory. A fingerprint alone cannot authorize a retry or prove a finding true.

For complex changes, evolve toward a frozen package plan with explicit dependency edges and joint invariants. Recompute only invalidated packages after checking their inputs. For deep review, bind each finding to a typed claim, preconditions, production evidence and counterexamples inside the domain. Send L1 the evidence matrix and unresolved questions. Keep human or independent domain review for claims without a deterministic check.

Run `go test -race -count=1 ./...` and `bash scripts/privacy-check.sh` before changing the public contract. `TestTransportContractMatchesManifestAndDesign` checks both tool sets and the default integration.
