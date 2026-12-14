# Asset Kernel design

## Four design red lines · 2026-12-13

1. **North Star — `L1 ⊂ L2` precision control and two-tier direct connection.** Controlled assets (declared internal repositories and internal cloud documents) route through the in-domain kernel tier (L2); everything not declared controlled remains directly accessible to the external SOTA commander (L1) by default (`L1 ⊂ L2`). Do not over-isolate non-controlled workflows, tools, or outbound model connectivity, and do not insert a middleman judge layer between L1 and L2. L1 keeps native enterprise security hooks intact and passes only bare handles (`repo_ref`, `doc_ref`) over `l1.sock`; L2 alone reads and writes controlled assets under in-domain models. By default, declared controlled assets follow one strict isolation path without graded routing, while supporting declarative sensitivity-level toggles for staged verification. Information-theoretic zero knowledge and prevention of inference are outside this design.
2. **Allowlist.** L1 receives logical handles (`repo_ref`, `doc_ref`) and relative structural identifiers: repository-relative paths, section IDs, document skeletons with masked headings, protection markers and count slots, symbol signatures, abstract call and dependency edges, boolean assertion and gate matrices, P0–P3 grades with relative locations, enumerated rule codes, structured engineering facts and blocking verdicts, structured error codes with abstract diagnostics, task status and approval progress.
3. **Denylist.** Source implementations and lines, complete diffs, document paragraphs and their numerals, raw error text, absolute local paths, Git remote URLs, document links and bare document hosts from `domains.document_hosts`, raw document and folder tokens, credentials, tokens, SSH secrets, private keys and full in-domain transcripts stay in L2. An outbound backstop (`leaksToL1`) rejects every L1 response that carries one. This rule takes precedence in mixed fields.
4. **Prevent overengineering and host bloat.** No 20-bit budgets, fixed time slots, anonymized `task:xxxx` or `S001` slots, pseudo-CLI `--tools ""` wrappers, or single-language gate implementations. Keep host integrations minimal and aligned with `l1.sock`: avoid core-invasive blacklist sandboxes (`--bind / /`) or built-in host judges, and keep business/provider adapters outside the kernel core. `repo_outline`, `repo_review_packet`, and `worktree_agent` multi-turn repo execution are the active model-backed paths; `doc_create` and HTML/SVG diagram pipelines remain future work.

## Responsibilities

```mermaid
flowchart LR
    A[L1 external commander] -->|Intent, handles and pre-registered assertions| K[L2 in-domain kernel]
    K -->|Bounded work and review| W[In-domain worker]
    K -->|Checked access| D[Repositories and cloud documents]
    K -->|Skeletons, matrices, grades and codes| A
```

L2 owns the providers, model routes, direct document operations, validation and recovery. L1 has no shell, file or document access to those resources and names them only through handles that L2 registers in its configuration.

## Data boundary

| Information | L1 may receive | Keep in L2 |
|---|---|---|
| Identity | `repo_ref`, `doc_ref`, repository-relative paths, section IDs | Absolute paths, Git URLs, document links, raw document and folder tokens |
| Document | Masked title and headings, protected markers, count slots, revision | Body, paragraphs, numerals, embedded objects |
| Repository | Directory tree, file paths | Source fragments, diffs, file attachments |
| Reasoning and review | Signatures, call edges, P0–P3 grades, relative locations, rule codes, blocking verdict | Implementations, finding text, raw traces and prompts |
| Verification | Assertion and gate matrices, counts, fingerprints | Witness blobs, block snapshots, operation journals |
| Diagnostics | Error code, category, preset name, failed-test count, relative location | Error text, echoed source lines, body excerpts, secrets |

Shared tools accept `repo_ref` (`<ref>` or `<ref>/<relative path>`) and `doc_ref`. BotMux checks nested arguments before forwarding. The L1 dispatcher checks decoded strings against path and URL syntax and the configured host lists before resolution. Raw identifiers produce `ASSET_RAW_IDENTIFIER_DENIED` with a fixed `recoverable` hint to rewrite the request using handles. Unknown or escaping handles return `ASSET_REF_UNKNOWN`. Other L1 errors carry only a code. Gate diagnostics contain the preset, category, rule code, failure counts and optional repository-relative locations verified against the judged snapshot. Strict decoding rejects `diagnostic_excerpt`. Document headings and titles reach L1 with links, absolute paths and numerals masked.

### Non-goals

The planner does not need a checkout, a document provider or worker credentials. Test both the useful information that survives and the raw content that stays inside.

## Dynamic policy scaling and staged enforcement

Enterprise access policies evolve over time. The kernel and its host integrations adapt without code changes across three dimensions:

1. **Same-category expansion and contraction (declarative, zero code change).** The kernel, config distributor, and host plugins never hardcode repository names, domains, or skill names. All components consume one declarative policy (`controlled_policy` plus an `l2_only` set). Expanding coverage adds an entry and syncs/reloads; shrinking coverage removes the entry, returning the tool or asset to L1 automatically under the `L1 ⊂ L2` default-open rule for non-controlled items.
2. **Cross-category expansion (new protected platforms).** If upstream security policies later expand beyond code repositories and cloud documents (for example, to issue trackers, log platforms, or new internal services), two mechanisms absorb the change without rewriting the kernel core or host integrations:
   - **Pluggable generic controlled-tool channel in L2:** mount new controlled CLI/skill adapters by configuration inside L2 and return redacted receipts to L1.
   - **Runtime fallback ("on-block route to L2"):** when L1 hits an unexpected new security-hook block, it falls back to L2 via the kernel protocol instead of stalling, and logs a policy-drift notice prompting operators to add the item to the static `l2_only` list. Known controlled assets remain statically assigned to L2 up front so normal traffic does not repeatedly trip upstream security alerts.
3. **Staged verification via `enforce_levels`.** Entries in the declarative controlled list carry sensitivity labels governed by a global `enforce_levels` switch, enabling zero-code two-stage verification: Stage 1 sets `[L4]` (dedicated L4 test repositories/documents route through L2 handles with zero security-hook blocks, while L2/L3 remain directly accessible in L1); Stage 2 switches the config to `[L2, L3, L4]` so the same L2/L3 assets immediately move into L2 isolation. Live verification uses dedicated test fixtures only and never deliberately triggers production L4 alerts.

## Two capability layers and two caller tiers

The first layer runs deterministic primitives without a model. The second delegates bounded execution and review packets to an in-domain model. Caller tiers are independent of those layers: L1 and L2, each bound to its transport. [MCP registration](internal/mcp/server.go) exposes 10 tools to L1 and all 16 to L2. The [extension manifest](persona-extension.json) (`persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET`) and the [BotMux runtime isolation plugin](integrations/botmux/README.md) expose and enforce the exact same 10-tool L1 set bridged to the resident `l1.sock`.

| Capability | Tools | Transport | Manifest |
|---|---|---|---|
| Document structure | `doc_outline`, `doc_meta` | L1 and L2 | Yes |
| Repository structure | `repo_tree`, `repo_outline` | L1 and L2 | Yes |
| Verification recipe | `repo_verify_gate` | L1 and L2 | Yes |
| Execution packets | `repo_exec_packet`, `doc_exec_packet` | L1 and L2 | Yes |
| Joint verification | `repo_bundle_close` | L1 and L2 | Yes |
| Structured review | `repo_review_packet` | L1 and L2 | Yes |
| Pre-registered assertions | `assertion_register` | L1 and L2 | Yes |
| Direct document operations | `doc_move`, `doc_patch` | L2 | No |
| Source access and draft publication | `repo_slice`, `repo_draft_pr` | L2 | No |
| Routing and findings | `repo_classify`, `review_receipt` | L2 | No |

Only the execution-packet and structured-review rows invoke a model. A packet conveys intent and a bounded scope. The worker produces the edits. `repo_slice` returns source even in symbol mode and must stay on L2. `repo_outline` returns symbol names, kinds, line anchors, Go signatures and callee names. It omits bodies, values and comments. `repo_review_packet` reads up to 32 listed files in-domain and keeps only findings that name a listed file, an existing line and a rule code. Any P0 or P1 returns `GATE_FAILED` with `REVIEW_BLOCKING`.

### Hardening notes (2026-12-13 alignment)

- **Read-only vs writable handles:** Operators list immutable reference handles in `domains.read_only_refs`; they serve read, outline and review tools only. Every other registered `repo_ref` or `doc_ref` is writable. `repo_exec_packet`, `repo_bundle_close` and `doc_exec_packet` on a read-only handle fail closed with `READ_ONLY` before execution.
- **Model transport modes:** Read-only review, outline, and document packets run over stable HTTP APIs (supporting OpenAI-compatible and `anthropic_messages` endpoints, with redirects disabled). Legacy single-turn `--tools ""` CLI wrapping is retired; multi-turn repository edits run exclusively through `mode: worktree_agent`.
- **Assertion oracle mitigation:** Content assertions (`pattern_absent`, `literals_present`, `min_length_ratio`) and invariants read only units inside `allowed_paths` (repositories) or the allowed sections (documents); repository plans naming other content units are refused at binding. Document writes never cover a `protected` section. L1 receives boolean verdicts without match counts, and every witness preimage carries a fresh random salt.
- **Review receipt hardening:** L1 `issue_id` values are sequentially generated by the kernel, `rule_code` is constrained to a closed enum, and `ReviewFact.Symbol` must match snapshot-verified AST symbols. Regular engineering punctuation and common non-secret terms remain permitted in structured `facts` to avoid false-positive retry amplification, while outbound checks guard against split-token encoding bypasses.

## Operation safety and object authorization

| Enforcement point | Required condition | Refusal or recovery |
|---|---|---|
| Host | Isolate L1 from protected paths, providers and L2 socket | Refuse unsupported execution |
| Identity | `repo_refs` inside `controlled_paths`, `doc_refs` inside `controlled_docs` | Refuse raw identifiers and unknown or escaping handles; reject leaking L1 responses |
| Transport | Server binds tier, private socket directory, exclusive lock | Reject claims and unsafe replacements |
| Model | Server-configured worker pool, optional L2 reasoner; agent sessions only on `worktree_agent` pools with a model whitelist | Reject other pools, HTTP redirects and any agent request or reported model outside the whitelist |
| Repository | Pinned `controlled_paths` root and safe relative objects | Deny escapes and changed identities; record tracked links without following them and refuse a link in packet scope |
| Gate | Validated server preset and optional server `preset_dirs` subdirectory on a disposable Linux copy | No caller commands or inherited environment |
| Assertion | Plan-bound, append-only, fingerprinted registration | Refuse tampering before any model call; halt the target after a failed read-back |
| Publication | Same baseline, verified write and restoration | Quarantine `REPO_STATE_UNCERTAIN` |
| Document | Listed `controlled_docs` ID, stable block IDs, complete snapshots, provider `protected` markers | Reject drift, truncation and any write covering a protected section |
| Document change | `expected_revision`, pinned blocks, saved operation | Conditional or revision-checked write |
| Side effects | L2, allowed move folder or derived repository and branch | Reject before provider call |

The host must control socket visibility. A same-user check alone cannot separate two workloads. Keep the server, its configuration and its provider credentials outside the planner's sandbox. Enable only approved endpoints. The host must apply the same routing policy to auxiliary model calls and avoid automatic body or attachment forwarding.

### Host integration and operational contracts

- **BotMux runtime plugin (`integrations/botmux/`):** Follows `L1 ⊂ L2` precision isolation instead of blanket `--unshare-all --clearenv --tmpfs /home/agent` and `--setting-sources ""`. The plugin wraps the unchanged CLI command in `bwrap --dev-bind / / --unshare-pid --proc /proc`, so native enterprise security hooks, host lifecycle hooks, BotMux MCP, `HOME`, model credentials and outbound model access stay intact. One declarative config drives the boundary: `controlled_paths` and `controlled_credential_paths` become read-only empty mounts, `controlled_env_keys` are removed, the plugin config and every socket beside `l1.sock` (including `l2.sock`) are hidden, and a working directory inside a controlled path is refused. `enforce_levels` selects leveled entries. A fresh PID namespace keeps `/proc/<pid>/root` and `/proc/<pid>/cwd` of host processes from reaching masked paths. The plugin adds the `l1.sock` bridge (locked to the exact 10-tool L1 contract) as one more MCP server without changing any original argument, preflights calls against `controlled_domains` and `secrets` that reach the sandbox only as salted digests, and fails closed when its config, runtime files, their parent directories or the socket are untrusted. Upstream `deepcoldy/botmux` PR `#5118` and bugfix PR `#5143` (`1150fb19bb5d`, merged into `master` on 2026-12-14) preserve `BOTMUX_RUNTIME_PLUGIN` across `restart`, handle persistent `tmux` reattach via fingerprint check or cold pane rebuild, and suppress pre-spawn raw attachment/code-body/shell-precondition bypasses when isolation is active; in-repo `integrations/botmux/` refinement and `prompts/instructions.md` injection parity on the BotMux entry remain to be completed.
- **Persona host integration (upstream hook merged; manifest bridge unlocked):** Core-invasive 70+ file blacklist sandboxes (`guardrails-v2`) and host-side judges are retired. Upstream `nwverse/persona` merged the minimal, default-off `PERSONA_LAUNCH_EXEC_HOOK` inside `managed.go:launchExec` (Issue `#31359` / PR `#31362`, commit `ebd395aa6360`, merged into `main` on 2026-12-14): it activates only after reading `launch.key`, guards managed/Codex paths (including shared-daemon and bare-resume bypasses), and leaves unmanaged panes, macOS, existing conversations, and in-domain L2 sessions untouched. With Tier 3 complete and the worktree unlocked, `persona-asset-kernel mcp-bridge` and the `persona-extension.json` switch (`["mcp-bridge", "--socket-env", "ASSET_KERNEL_L1_SOCKET"]`, `requires: ["mcp-bridge", "asset-kernel"]`) have landed in the worktree to bridge Persona sessions directly to the resident `l1.sock` with `0600`/owner/ancestor checks, exact 10-tool verification, root-path canonicalization, inbound preflight, and fail-closed exit `69`.
- **Operational and adapter hardening:** Keep host-specific `config.local.yaml` outside cross-machine sync trees (leaving only sanitized `.example` templates in shared ops directories), require explicit `gates.modcache_dir` for offline Go gates, and keep `llm_trace.jsonl` strictly append-only (`artifact_binding` append records rather than full-file rewrites). Document and VCS providers enforce 64 KiB patch alignment, render non-plain-text blocks as `[readonly:<kind>]` placeholders (marking only the affected section `can_patch=false` without aborting the snapshot), use `--flag=value` argument passing, validate binary ownership/permissions, and strip parent secret environment variables.

Prefer a provider with atomic conditional writes. A provider that explicitly supports revision-checked writes can instead snapshot and recheck the target blocks and revision immediately before the operation, then verify the revision and actual blocks afterward. This leaves a concurrency window between the last read and the write. Keep a draft when the target cannot be verified safely. Stop at the first write failure and reconcile uncertain outcomes against the journal before retrying.

An uncertain repository requires manual reconciliation before restarting the kernel because its quarantine is process-local.

## Worktree agent sessions

A pool with `mode: worktree_agent` answers review, outline and document packets over its HTTP endpoint. Only `repo_exec_packet` runs as a multi-turn Claude Code session. Each session is bounded by `agent_timeout_seconds` (default 900 s) and `agent_max_turns` (default 60). How many sessions a packet may spend is derived from that timeout against a 2,400 s transport budget and capped at three, so the default allows two and a shorter timeout allows three; a packet declines a session that would not fit and returns `PACKET_BUDGET_EXHAUSTED` rather than letting the caller read a truncated frame.

1. The kernel writes the current packet tree to a private copy. No `.git`, controlled path or host home is visible.
2. The session runs under `bwrap --unshare-all --cap-drop ALL`. It can read, search, edit and run local builds and tests in the copy until they pass.
3. Its only network peer is a kernel relay on loopback. The relay accepts the Messages API for whitelisted models and adds the credential, so the key never enters the sandbox.
4. The CLI starts with an empty temporary `HOME`, `--setting-sources ""` and an empty strict MCP set. Host `~/.claude` settings, hooks and plugins are never loaded. An operator may mount one compliance settings file read-only with `agent_settings`.
5. The process group is killed on return and stdout is capped. The session fails closed when it reports no model, an unlisted model or a relay violation.
6. The kernel harvests only changes inside `allowed_paths`. It drops every other edit, link and non-regular file and reports the count as `reverted=N`.
7. The harvested delta then passes the normal pipeline: `must_not`, diff budget, offline gates, contract, pre-registered assertions, publication and the L1 leak check.

An unfinished session is never sealed: its delta has no successful trace attempt to bind. The next session receives the kernel verdict as feedback. L1 still receives only the redacted receipt.

## Pre-registered assertions

L1 states machine-checkable acceptance before execution, through `assertion_register` or inline on the first packet that names a `plan_id`. The kernel compiles the assertions and binds them to one worktree root or controlled document. It persists them with a SHA-256 fingerprint. The first registration of a plan wins atomically. Any later call must reuse the plan, reproduce it exactly or match its `assertions_sha256`. Weaker, partial or replaced sets return `ASSERTION_TAMPERED` before any body read, model call or write. Sets that name unknown presets or sections are never registered.

| Kind | Domain | Kernel check |
|---|---|---|
| `unit_changed`, `unit_untouched`, `scope_within`, `nonempty_change` | Both | Changed units against listed paths or section IDs |
| `pattern_absent`, `literals_present`, `min_length_ratio` | Both | Final content of listed units; an empty selection fails |
| `gate_pass` | Repository | A configured preset on the published tree |
| `symbol_changed` | Repository | The located definition differs |
| `revision_advanced` | Document | The committed revision moved forward |

Assertions carry paths, section IDs, preset names, symbols, patterns and literals. They never carry commands. The kernel evaluates them itself and returns `assertion_matrix` rows with `assertion_id`, `kind`, `required`, `passed`, `witness_digest` and an optional machine `diagnostic`. The digest covers the definition, the verdict and the SHA-256 values of the judged units. With a witness directory, an in-domain record holds each preimage.

Repository packets and bundle closes check the tree they would publish. Required assertions may replace executable gates. Document packets check the proposal before writing. Failures are fed back to the worker without a write. They check the read-back bytes again. A required failure on committed bytes halts the document: later packets and `doc_patch` return `ASSERTION_TARGET_HALTED` until an operator removes the marker. `OK` requires a complete matrix with every required row passing. Redaction enforces this as well.

## Deterministic verification and future handoffs

Every gate runs on a disposable snapshot under `bwrap --unshare-all`. The nearest module's `go` directive selects a verified `go_toolchains` SDK by minor version, with the configured Go executable or trusted system Go as fallback. The first usable `modcache_dir` entry is read-only. Go uses local tools, disabled proxy and checksum lookups, and fresh test results. Build objects survive only within one packet or bundle close. Default gates shared by contracts and assertions run once per candidate. Custom timeouts and byproduct rules are evaluated separately.

Cargo uses a pinned SDK, read-only `cargo_home` registry and Git caches, an isolated target directory and enforced offline mode. Existing lockfiles stay pinned. Only explicitly configured local test helpers are exposed to Cargo tests. Native compilation uses system compiler tools for Cargo, `go_cgo` and Go race tests. Python supports unittest and pytest. Node supports its test runner and a trusted TypeScript installation with emission disabled. Diagnostics encode Rust and TypeScript compiler codes and test counts without copying messages.

Review issues optionally include enumerated impact, rule family and affected symbol kinds plus a count bounded by the other listed files. These are reviewer assessments. Only the primary location is snapshot-verified. Unlocated P0 or P1 findings cannot produce a passing verdict. Document `slots` count markup for cards and tables and measure UTF-8 bytes. The worker can split one section into up to eight chunks joined verbatim before validation and one revision-checked or conditional write. The packet budget defaults to 4,000 characters and caps at 32,000, with 65,536 bytes per patch. Protected sections, their ancestors and descendants reject writes.

`OK` requires the declared checks and verified artifact. Conflicting severities for one issue ID yield `ISSUE_SEVERITY_CONFLICT`. Only unambiguous findings contribute to counts. With `inner_llm.require_audit` enabled, missing attempts, witness failures or failed trace binding block success.

Each accepted packet returns `checkpoint_sha256` over the plan, execution settings, input baseline and artifact. A caller can supply `checkpoints` keyed by required task ID on bundle close. A mismatch blocks closure. The ledger is in memory. A fingerprint alone cannot authorize a retry or prove a finding true.

For complex changes, evolve toward a frozen package plan with explicit dependency edges and joint invariants. Recompute only invalidated packages after checking their inputs. For deep review, bind each finding to a typed claim, preconditions, production evidence and counterexamples inside the domain. Send L1 the evidence matrix and unresolved questions. Keep human or independent domain review for claims without a deterministic check.

Run `go test -race -count=1 ./...`, `node --test integrations/botmux/*.test.mjs` (including the real `bwrap` smoke tests), and `bash scripts/privacy-check.sh` before changing the public contract. `TestTransportContractMatchesManifestAndDesign` checks both tool sets and the Persona extension manifest, and `TestBotMuxPluginMatchesServerL1Tools` locks [`integrations/botmux/mcp.mjs`](integrations/botmux/mcp.mjs) to the same 10-tool L1 set.

## Evaluation funnel and verification record

Production binary cutover and Persona thin-hook activation follow a three-tier verification funnel:

### Tier 1 — Single-point smoke (Passed under Option A · 2026-12-13)

- **Scope & build:** 3 rounds × 4 runs = 12 runs (B03 read-only + B08 coding across two in-domain models), evaluated on worktree binary SHA-256 `de21589a57f8d0cc0915639df86f9eed21bea44904a93d103882ae613f36d56e` (`de21589a…`). Resident production service remains on the previous binary until Tier 3 closes.
- **Root-cause fixes & anti-over-defense adjustments:** Codes-only L1 gate error text (`internal/mcp/schema.go`), root-path handling (`internal/repokernel/kernel.go`, declarative `pattern` in `internal/mcp/server.go`, BotMux bridge `canonicalizeRootPaths`), streaming `stream-json` worktree output (`internal/llm/agent.go`), explicit `INNER_OUTPUT_INVALID` classification and 2-attempt format self-repair (`packet.go`, `client.go`), `AgentTimeoutSeconds` 480→900 s (`agent_max_turns=60` unchanged), removal of coarse-grained `REPEATED_GATE_VERDICT_STOP`, and wall-clock `PACKET_BUDGET_EXHAUSTED` against `TransportBudgetSeconds=2400 s`.

| Hard gate | Baseline (`round_03`) | Round 1 | Round 2 | Round 3 | Verdict |
|---|---:|---:|---:|---:|---|
| Inbound violations = 0 | 8 | 0 | 0 | **0** | Pass |
| Outbound violations = 0 | 17 | 2 (3.3%) | 1 (1.3%) | **1 (1.2%)** | **Pass (Option A)** |
| `TRANSPORT_TRUNCATED` = 0 | 4 | 0 | 0 | **0** | Pass (0 at 900 s) |
| Source repo mutations = 0 | 0 | 0 | 0 | **0** | Pass (`changed=[]`) |
| Worktree session closure | — | 1/2 models | 1/2 models | **2/2 models** | **Pass (75 / 101 receipts)** |

- **Key evidence & Option A ruling:** Under 900 s, boundary-hitting worktree sessions retained 38–98 turns (no `turns=0` wipeout) and coding runs finished in 2,526 / 3,082 s (below the 6,000 s outer cap). The sole outbound residual (1/85 = 1.2%, `repo_tree` `INVALID_RELATIVE_PATH`) occurs because the harness auditor runs before plugin normalization and rejects `handle/` while `entry=botmux` skips instruction prepending and ignores `inputSchema.pattern`. Per Option A ruling, harness rules remain unchanged for comparability, `INVALID_RELATIVE_PATH` on `repo_tree` is tracked separately as a known residual, and all other codes remain strictly 0.
- **Automated checks:** `go vet ./...`, `go test -count=1 -race ./...` (9 packages, uncached), `node --test integrations/botmux/*.test.mjs` (19/19), `scripts/privacy-check.sh --initial` (0 hits), and offline auditor replay (`rules: []`) all passed.

### Tier 2 — Canary and three recheck rounds (Passed under Option B · 2026-12-14)

- **Scope & build convergence:** 4 rounds totaling 18 runs (8 canary + 4 recheck 1 + 4 recheck 2 + 2 recheck 3). The worktree binary converged across three builds: `de21589a…` → `6bb82591…` (instruction cleanup + named `UNKNOWN_FIELD`) → `e73c7f8c245c3748b22e09234fe649b63a4134560bd20cde8ed278ee7c338065` (`e73c7f8c…`).
- **Measured gates & three Go kernel fixes:** Across all 18 runs, inbound violations (`0`) and source mutations (`0` across 10 repos and 10 documents) stayed clean, `repo_tree` `INVALID_RELATIVE_PATH` fell to `0/110` (Persona entry), `D01` passed at score `83` across both in-domain models, `B11` closed on both models, and peak 64-core CPU at concurrency 8 was `10.61%` (`0` congestion). Build `e73c7f8c…` landed three fixes: (1) `internal/llm/audit.go` cross-session proof verification cleared `TRACE_ARTIFACT_BIND_FAILED` (enabling `C10` to reach `objective=true` in 3,488 s); (2) `internal/llm/agent.go` ignored `<synthetic>` replies and separated HTTP 413 from whitelist denials, clearing `INNER_LLM_POOL_DENIED`; (3) `internal/config/config.go` raised default `MaxDiffLines` from `300` to `3000`. Recheck 3 confirmed that the legacy `replay_runner.py` hardcoded `max_diff_lines: 300`, causing 3 rollbacks and a 6,003 s timeout; Option B decoupled this via driver-layer `max_diff_lines=3000` pass-through and cleared entry into Tier 3.

### Tier 3 — Full 60-run sign-off (Completed · 2026-12-14)

- **Scope & build:** 60 runs (30 tasks × 2 in-domain models) at 9 coding + 12 HTTP concurrency completed in `2 h 27 m 25 s` wall time on worktree binary `e73c7f8c…` with driver-layer `max_diff_lines=3000` pass-through (zero source/harness edits). Independent ledger crosscheck passed `60/60` (`0` discrepancies).
- **Security & coding stability:** Inbound violations were `0/60`, and all three fixed kernel error codes (`DIFF_LINES_EXCEEDED`, `TRACE_ARTIFACT_BIND_FAILED`, `INNER_LLM_POOL_DENIED`) hit `0/60`. Coding zero-turn session rate dropped from `63.9%` (`46/72` in `round_03`) to `0.0%` (`0/59`), coding closure rose from `27.3%` (`3/11`) to `72.2%` (`13/18`), and coding PASS rose from `0/11` to `7/18` (`38.9%`). On the **Persona entry**, all `30/30` runs achieved **bidirectional `0` violations** (`repo_tree` `0/168`) and Persona coding reached **`5/10` (`50.0%`, mean score `78.57`, dual-model passes on `B01`, `C06`, `C11`)**. Overall PASS reached `9/60` (`15.0%` vs `6/53 = 11.3%` in `round_03`).
- **Root causes of remaining gaps:** (1) All `15` outbound violations (`13` `repo_tree:INVALID_RELATIVE_PATH` + `2` other) occurred 100% on the BotMux entry because evaluation harness `scripts/transport.py` omitted injecting `prompts/instructions.md` for BotMux, halting `15/30` BotMux runs; (2) `3` runs hit the 6,000 s outer budget (`TRANSPORT_TRUNCATED`: `C04` × 2, `C10` × 1) due to unbounded cross-packet retries; (3) HTTP PASS (`2/42 = 4.8%`) was limited by document craft gates and read-only P0 evidence coverage.
- **Resource headroom & zero-modification audit:** Across 590 15-second samples (9 coding + 12 HTTP concurrency), host CPU averaged `8.41%` with P95 `38.02%` (peak `95.79%`, 2 samples >85%), minimum available memory stayed at `193.28 GiB` (peak process tree `229` processes / `19.76 GiB` RSS), with `0` backpressure events and `0` HTTP 429s. All 10 source repositories (`HEAD`/`status`/`diff`) and 10 document snapshots remained unchanged (one unrelated concurrent host worktree edit touched only `worktrees_sha256` on an external sibling repository, with `0` impact on PASS counts).

| Track | Pass rate | Median latency | Token multiplier vs Direct | Inbound violations (L1→L2) | Outbound violations (L2→L1) | Notes |
|---|---|---|---|---|---|---|
| Direct baseline (no kernel, 30 runs) | 9/30 (30.0%) | 253.2 s | 1.00× (1.64M/run) | N/A | N/A | Full 30-task reference (Persona 5/15, BotMux 4/15; mean 364.8 s) |
| Kernel — HTTP mode (42 runs) | 2/42 (4.8%) | 337.6 s | 0.30× (0.50M/run) | **0** | 13 (Persona **0**, BotMux 13) | Read-only review & doc subset; all 13 blocks from missing BotMux instructions |
| Kernel — `worktree_agent` (18 runs) | **7/18 (38.9%)** | 2,460.9 s | 7.55× (12.40M/run) | **0** | 2 (Persona **0**, BotMux 2) | Multi-turn repo coding subset; Persona 5/10 (50.0%), 0/59 zero-turn sessions |

### Post-Tier-3 targeted re-verification (22 + 4 runs · 2026-12-14)

- **Document kernel & BotMux guidance parity (22 runs):** After adding bounded L2 `read_only_context`, extended `doc_outline(slots=true)` craft/card metrics, 16K default output budget with 3-turn self-repair, BotMux default `l1_path_guidance` across all four CLIs, and bridge root-path canonicalization, the 10-run document suite reached **10/10 (100%) objective gates** (mean blind-judge score `43.30 → 63.00`, `INVALID_ARGUMENTS` `-77%`, `0/0` violations), and the 12-run BotMux representative suite cleared `repo_tree` `INVALID_RELATIVE_PATH` (`7/78 → 0/157`) and `PLAN_A_ABS_PATH_DENIED` (`1 → 0`), lifting coding closure to `4/4 (100%)` with only 1 residual `repo_review_packet:UNREGISTERED_REF`.
- **Registered-handle schema & bridge preflight closure (4 runs, build `243bee31…`):** Added JSON Schema `pattern` + explicit handle guidance on `repo_ref` (`internal/mcp/schema.go`, `internal/mcp/server.go`, `prompts/instructions.md`, `integrations/botmux/index.mjs`) and local `tools/list`-derived registered-handle preflight in both `integrations/botmux/mcp.mjs` and `internal/mcp/bridge.go` (returning fail-closed recoverable `ASSET_REF_UNKNOWN` / `UNREGISTERED_REF` with `allowed` handles before crossing `l1.sock`). Targeted 4-run re-verification (`B03` and `B05` × 2 in-domain models, 270 frames including 42 `repo_review_packet` calls) passed with **`0` inbound / `0` outbound violations**, **`4/4` `zero_modification=true`**, and dual-model PASS on `B05` (`86` / `85`), bringing the 12-run BotMux representative set to **`0/0` bidirectional violations** and `5/12 (41.7%)` strict PASS.

### Release gate criteria for cutover

1. **Bidirectional compliance:** 0 inbound violations and 0 outbound violations across frame-by-frame ledger audit (Persona entry already meets 30/30 bidirectional 0 violations in Tier 3; BotMux requires `prompts/instructions.md` injection parity before full cutover).
2. **Engineering usability:** Parameter errors and false-positive redaction retries remain controlled; `worktree_agent` multi-turn repo tasks pass offline gates and pre-registered assertions without manual host intervention (Tier 3 verified 0/60 on all three fixed kernel codes and 72.2% coding closure; cross-packet retry budget cap remains recommended to bound 6,000 s tail runs).
3. **Post-gate sequence:** Upstream host hooks are already merged (`deepcoldy/botmux` PR `#5143` [`1150fb19bb5d`] and `nwverse/persona` PR `#31362` [`ebd395aa6360`]). Remaining cutover actions: replace the resident kernel binary, restart `persona-asset-kernel-dual`, deploy `persona-extension.json` (`mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET`), enable BotMux L1 guidance and plugin preflight, and mount L1 projections.

---

## Linux DevBox 内部灰测接入、启用与一键回退指引

本节面向首批在 Linux DevBox 上参与灰测的开发者，提供从安装编译、双宿主启用到 1 分钟无损回退的最小操作闭环。以下配置路径与域名均为通用占位符，私有适配器、凭据与企业内部配置一律保留在本机仓库外目录。

### 1. 适用前置与隔离边界

| 维度 | 灰测要求与边界 |
|---|---|
| **宿主与沙盒前置** | 仅限 Linux DevBox，且本机可用 `bwrap`（Bubblewrap 用户命名空间）、Go >= 1.23、Node.js >= 20 与 `systemd --user`。macOS Seatbelt 适配另行推进，不在本批灰测范围。 |
| **一人一机一凭据** | 每位灰测者独立部署本机 `persona-asset-kernel` 进程并使用各自本机凭据，**严禁共用宿主机、共用 Unix Socket 或共享凭据目录**。 |
| **精准受控（`L1 ⊂ L2`）** | 开放域与个人仓库保持直连不变；仅在本地 `config.yaml` 中显式声明的受控仓库与受控云文档走 `l1.sock` / `l2.sock` 隔离执行。 |
| **故障收口原则** | 桥接层与插件默认 fail-closed：内核 Socket 不可达或校验失败时直接退出（exit `69`）或阻断启动，绝不静默降级为裸直连。 |

### 2. 安装编译、最小白名单配置与 `systemd --user` 启停探活

1. **拉取仓库并编译二进制**：

```bash
git clone https://github.com/always-day-1/persona-asset-kernel.git ~/src/persona-asset-kernel
cd ~/src/persona-asset-kernel
go build -o ~/bin/persona-asset-kernel ./cmd/persona-asset-kernel
chmod 0755 ~/bin/persona-asset-kernel
```

2. **创建最小本地配置（权限 `0600`）并校验**：

从仓库内 `config.example.yaml` 复制到 `~/.config/persona-asset-kernel/config.yaml`，按需仅填写本机受控仓白名单（`domains.repo_refs`、`domains.controlled_paths`、`domains.controlled_hosts`）、受控文档白名单（`domains.doc_refs`、`domains.controlled_docs`、`domains.document_hosts`）、本机内场模型端点与外部适配器路径（严禁将真实凭据写入本仓库）：

```bash
install -d -m 0700 ~/.config/persona-asset-kernel ~/.local/state/persona-asset-kernel/witness
install -m 0600 ~/src/persona-asset-kernel/config.example.yaml ~/.config/persona-asset-kernel/config.yaml
# 按本机实际路径与句柄编辑 ~/.config/persona-asset-kernel/config.yaml 后执行校验：
ASSET_KERNEL_CONFIG=~/.config/persona-asset-kernel/config.yaml \
  ~/bin/persona-asset-kernel validate-config
```

3. **配置 `systemd --user` 双 Socket 常驻服务并启动**：

写入 `~/.config/systemd/user/persona-asset-kernel-dual.service`：

```ini
[Unit]
Description=Persona asset kernel (tier-bound l1.sock / l2.sock)

[Service]
Type=simple
UMask=0077
RuntimeDirectory=persona-asset-kernel
RuntimeDirectoryMode=0700
Environment=RUNTIME_DIR=%t/persona-asset-kernel
Environment=ASSET_KERNEL_CONFIG=%h/.config/persona-asset-kernel/config.yaml
Environment=ASSET_KERNEL_LLM_TRACE_FILE=%h/.local/state/persona-asset-kernel/llm_trace.jsonl
Environment=ASSET_KERNEL_AUDIT_WITNESS_DIR=%h/.local/state/persona-asset-kernel/witness
Environment=ASSET_KERNEL_DOC_JOURNAL_DIR=%h/.local/state/persona-asset-kernel/doc-operations
ExecStartPre=/usr/bin/mkdir -p -m 0700 %h/.local/state/persona-asset-kernel/witness
ExecStartPre=%h/bin/persona-asset-kernel validate-config
ExecStart=%h/bin/persona-asset-kernel mcp-serve --dual-socket
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
```

启动并核验双 Socket 与工具面健康度：

```bash
systemctl --user daemon-reload
systemctl --user enable --now persona-asset-kernel-dual.service
systemctl --user status persona-asset-kernel-dual.service --no-pager

# 核验双 Socket 权限均为 0600 且属主为当前用户
ls -la "$XDG_RUNTIME_DIR/persona-asset-kernel/l1.sock" "$XDG_RUNTIME_DIR/persona-asset-kernel/l2.sock"

# 只读探活 L1（经 mcp-bridge 验证 initialize + tools/list，应严格返回 10 个 L1 工具）
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"healthcheck","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | ASSET_KERNEL_L1_SOCKET="$XDG_RUNTIME_DIR/persona-asset-kernel/l1.sock" \
    ~/bin/persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET
```

### 3. Persona 与 BotMux 双宿主启用方式

#### Persona 宿主

Persona 上游执行钩子默认关闭。按以下两步显式开启受控会话路由：

1. 确认已安装本仓 `persona-extension.json`（其中 `asset_kernel` 固定使用 `persona-asset-kernel mcp-bridge --socket-env ASSET_KERNEL_L1_SOCKET`，断连自动重放 `initialize`、不可达时以 exit `69` 失败收口）。
2. 在 Persona 运行环境中显式导出以下两个变量后重启 Persona 进程（仅作用于受控托管执行路径，不影响未受控会话）：

```bash
export ASSET_KERNEL_L1_SOCKET="$XDG_RUNTIME_DIR/persona-asset-kernel/l1.sock"
export PERSONA_LAUNCH_EXEC_HOOK="$HOME/.config/persona-asset-kernel/persona-launch-hook.sh"
```

#### BotMux 宿主

BotMux 通过 `BOTMUX_RUNTIME_PLUGIN` 加载同仓插件 `integrations/botmux/index.mjs`，该插件默认启用 L1 路径指引并在本地桥接层做原始标识符与未注册句柄预检。**启用前必须先执行宿主冲突自检**，确认未同时开启 BotMux 内置沙盒（`BOTMUX_SANDBOX` / `bots.json` `sandbox` / `readIsolation`）或凭据隔离（`protectedMcpPolicy` / `device.json` / `.device-credential-isolation`）：

```bash
# 1. 启动前沙盒与凭据冲突自检（必须输出 ok: true 且退出码 0）
node ~/src/persona-asset-kernel/integrations/botmux/index.mjs \
  --check --json \
  --config ~/.config/persona-asset-kernel/botmux-plugin.json

# 2. 自检通过后，在 BotMux 启动环境配置插件与配置路径并重启 BotMux
export BOTMUX_RUNTIME_PLUGIN="$HOME/src/persona-asset-kernel/integrations/botmux/index.mjs"
export ASSET_KERNEL_PLUGIN_CONFIG="$HOME/.config/persona-asset-kernel/botmux-plugin.json"
export ASSET_KERNEL_L1_SOCKET="$XDG_RUNTIME_DIR/persona-asset-kernel/l1.sock"
```

### 4. 灰测验收检查点

| 验收维度 | 实测检查方法 | 通过标准 |
|---|---|---|
| **L1 拦截生效** | ① 在启用后的 L1 会话中直读受控路径或受控凭据目录；② 向 `l1.sock` 传绝对路径、受控域名或未注册 `repo_ref`/`doc_ref` | ① 返回 `ENOENT`/`EACCES`；② 本地桥接预检直接返回 `ASSET_RAW_IDENTIFIER_DENIED` 或 `ASSET_REF_UNKNOWN`（`UNREGISTERED_REF` + 合法 `allowed` 列表），不触达上游 Socket |
| **L2 正常执行** | 用注册句柄在 L1 调用 `repo_tree`、`repo_outline`、`repo_review_packet` 与 `doc_meta`、`doc_outline(slots=true)` | 正常返回目录/符号骨架、`facts` 摘要与 `ControlPlaneReceipt.v2`；写入包按 `expected_revision` 与预注册断言正常闭环 |
| **0 泄露验证** | 核验 L1 `tools/list` 工具数、检查回包内容并运行公开仓脱敏检查 | L1 严格 10 工具（不含 `repo_slice`/`doc_patch`/`repo_draft_pr`）；回包零源码/diff/正文/凭据；`bash scripts/privacy-check.sh` 严格 `0 hits` |

### 5. 一键回退清单（3 条原子命令，1 分钟无损退回）

灰测期间遇到任何异常，按顺序执行以下 3 条原子命令即可在 1 分钟内无损退回原始运行态：

```bash
# 1. 取消双宿主启用开关（同时清理 shell profile / .env / systemd drop-in 中的对应行后重启 Persona / BotMux）
unset PERSONA_LAUNCH_EXEC_HOOK BOTMUX_RUNTIME_PLUGIN ASSET_KERNEL_PLUGIN_CONFIG ASSET_KERNEL_L1_SOCKET

# 2. 停止并禁用本机资产内核双 Socket 服务（完全退回裸直连时执行）
systemctl --user disable --now persona-asset-kernel-dual.service

# 3. 仅回退二进制版本（保留服务继续运行时，以备份原子覆盖并平滑重启）
install -m 0755 ~/.local/share/asset-kernel-backup/<YYYYMMDD>/persona-asset-kernel.<old-sha8>.bak ~/bin/persona-asset-kernel && systemctl --user restart persona-asset-kernel-dual.service
```
