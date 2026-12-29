# External Cloud Document Provider Contract (`CommandDocProvider`)

> **Vendor-Neutral Boundary**: Platform-specific cloud document adapters live **strictly out-of-tree**. This repository maintains only this protocol contract, the kernel invariants in `internal/dockernel`, and the tiered black-box conformance test harness (`internal/dockernel/conformance_test.go`) backed by a deterministic local fixture in `internal/dockernel/testdata/fixtureprovider/`.

---

## 1. Repository Boundary & Certification Tiers

An external CLI adapter integrates with `persona-asset-kernel` via `providers.doc` (`type: "command"`). Conformance certification is tiered so read-only and single-section adapters do not have to implement optional capabilities:

| Tier | Required? | Actions | Acceptance Criteria |
|---|---|---|---|
| **`core-read`** | **Required** | `doc_meta`, `doc_outline`, `doc_read_section` | Complete, untruncated metadata, outline, and per-section snapshots passing `validSnapshot`, revision pinning (`DOC_BASE_CHANGED`), and fail-closed rejection of truncation/`<excerpt>` placeholders. |
| **`write`** | Capability-gated (`conditional_write: true`) | `doc_patch` | Atomic `expected_revision` CAS (supports opaque revisions), protected-section & `can_patch: false` enforcement, 64 KiB payload cap, persistent opaque `operation_id` idempotent replay, `DOC_OPERATION_CONFLICT`, and read-only `DOC_WRITE_DISABLED`. |
| **`batch-read`** | Optional | `doc_read_snapshot` | Single-call pinned snapshot of all sections; unsupported adapters return `UNSUPPORTED_ACTION` or `UNSUPPORTED_OP` once for permanent negative caching and automatic per-section fallback. |

### Out-of-Interface Extension: `doc_move`

- `doc_move` is **not** part of the `dockernel.DocProvider` Go interface and has **no kernel call site**.
- External adapters may implement `doc_move` as an optional out-of-tree extension, but it is **never** a conformance requirement and is not invoked by the kernel.

---

## 2. Transport & Process Contract

`CommandDocProvider` (`internal/dockernel/provider.go`) spawns the configured executable per action call:

1. **Request (`stdin`)**: One JSON object:
   ```json
   {
     "action": "doc_read_section",
     "params": {
       "doc_id": "example-doc",
       "section_id": "sec_01",
       "expected_revision": "rev-opaque-0001"
     }
   }
   ```
2. **Response (`stdout`)**: One JSON envelope:
   - Success: `{"ok": true, "data": { ... }}`
   - Failure: `{"ok": false, "error_code": "DOC_BASE_CHANGED", "error": "optional operator diagnostic"}`
   - Raw `error` prose and `stderr` **never** cross to L1. Only allowlisted machine codes, exit code, and `stderr_sha256` may appear in sanitized L1 error envelopes.
3. **Process & Resource Limits**:
   - Environment is scrubbed via `procenv.Scrubbed(os.Environ())` (inner-LLM credentials are stripped before exec).
   - Each call runs in its own process group and is terminated on `providers.doc.timeout_seconds` (default `60` s) or caller cancellation.
   - Output caps: `stdout` hard limit `64 MiB`; `stderr` hard limit `1 MiB`. Exceeding `stdout` fails closed with `procenv.ErrOutputLimit`.

---

## 3. Action Schemas & Protocol Invariants

### 3.1 `doc_meta` (`core-read`)

**Params**: `{"doc_id": "<doc_id>"}`

**Data**:
```json
{
  "doc_id": "example-doc",
  "title": "Document Title",
  "doc_type": "doc",
  "folder_id": "optional-folder-id",
  "revision": "rev-opaque-0001",
  "conditional_write": true,
  "revision_checked_write": false,
  "url": "optional-in-domain-url"
}
```

**Invariants**:
- `doc_id` MUST match the requested document ID and `revision` MUST be non-empty (otherwise `ExportWorkspace` and pre-write checks reject with `DOC_BASE_CHANGED`).

**Capability Semantics (`conditional_write` vs `revision_checked_write`)**:

- **`conditional_write: true`** is **mandatory** for Sidecar multi-section workspace commits (`CommitWorkspaceUpdates`). The kernel rechecks `conditional_write` before every patch attempt (including after revision rebases) to avoid check-then-write races.
- **CAS vs `operation_id` replay**: Optimistic concurrency control (`expected_revision` CAS) and idempotent `operation_id` deduplication are distinct guarantees. Without introducing a separate mandatory capability bit, `conditional_write: true` write certification requires **both**:
  1. Atomic `expected_revision` CAS (works with arbitrary opaque revision tokens, e.g., `rev-opaque-0001`); and
  2. Persistent `operation_id` idempotent replay (Section 3.5).
- **`revision_checked_write: true` alone** is **refused** by Sidecar `CommitWorkspaceUpdates` with `failure_stage: "conditional_write_required"` and zero writes. Note that `conditional_write: false` does not imply every kernel code path is read-only: the legacy single-section `Kernel.Patch` path retains a `revision_checked` branch that requires positive integer revisions incrementing by exactly `+1` (`nextRevision`) and explicit `can_patch: true`, which is unsuitable for opaque cloud-document revisions.
- **Read-only adapters** MUST report `conditional_write: false` and `revision_checked_write: false`. Because the kernel may stop at preflight (`conditional_write_required`), callers and adapters must not assume every write attempt on a read-only adapter reaches `doc_patch`.

### 3.2 `doc_outline` (`core-read`)

**Params**: `{"doc_id": "<doc_id>", "expected_revision": "<revision-or-empty>"}`

**Data**:
```json
{
  "doc_id": "example-doc",
  "revision": "rev-opaque-0001",
  "complete": true,
  "truncated": false,
  "outline": [
    {
      "section_id": "sec_01",
      "level": 1,
      "heading": "Summary",
      "anchor": "summary",
      "protected": false
    }
  ]
}
```

**Invariants**:
- If `expected_revision` is non-empty and differs from the live revision, return `DOC_BASE_CHANGED`.
- `doc_id` must match the requested document ID.
- `complete` MUST be `true` and `truncated` MUST be `false`. Returning `complete: true, truncated: true`, `has_more: true`, non-empty `next_page_token` / `page_token`, or `<excerpt>` / pagination placeholder tags in any heading or section ID fails closed with `DOC_SNAPSHOT_INCOMPLETE`.
- Every `outline[]` node MUST have a non-empty, unique `section_id` and `level >= 1`.

### 3.3 `doc_read_section` (`core-read`)

**Params**: `{"doc_id": "<doc_id>", "section_id": "<section_id>", "expected_revision": "<revision-or-empty>"}`

**Data**:
```json
{
  "doc_id": "example-doc",
  "section_id": "sec_01",
  "revision": "rev-opaque-0001",
  "content": "# Summary\nBody text.",
  "blocks": [
    {"block_id": "sec_01", "kind": "heading"},
    {"block_id": "sec_01_body", "kind": "paragraph"}
  ],
  "complete": true,
  "truncated": false,
  "source_bytes": 20,
  "can_patch": true
}
```

**Invariants (`validSnapshot`)**:
- `doc_id` and `section_id` must match the request; if `expected_revision` is non-empty, `revision` must match (`DOC_BASE_CHANGED` otherwise).
- `complete == true`, `truncated == false`, `has_more == false` (or omitted), and `next_page_token` / `page_token` must be empty/omitted.
- `content` must not contain `<excerpt>`, `</excerpt>`, `<truncated>`, `<page_truncated>`, or `<next_page_token>` placeholders.
- `source_bytes` is required and MUST equal `len(content)` (UTF-8 byte length).
- `blocks` MUST be a non-empty JSON array of objects with non-empty, unique `block_id` strings, and `blocks[0].block_id == section_id`.
- Unknown `section_id` returns `DOC_SECTION_NOT_FOUND` (or `DOC_BLOCK_IDENTITY_INVALID`).

**Tri-State `can_patch` Semantics**:

| Wire Value | Kernel Representation | Workspace Export / Preview / Commit Behavior |
|---|---|---|
| Omitted / `null` | `nil` (unknown) | Backward-compatible with legacy adapters: treated as writable unless protected; provider remains final authority on `doc_patch`. |
| `true` | `*true` | Explicitly patchable; still rechecked before first write and enforced by provider on `doc_patch`. |
| `false` | `*false` | Propagated to `WorkspaceSection.CanPatch`; mounted read-only in doc agent workspace; rejected with `DOC_BLOCK_UNSUPPORTED` in `validateUpdates` / `PreviewWorkspaceUpdates` and during the pre-first-write live refresh in `CommitWorkspaceUpdates`. |

- **No subtree inheritance for `can_patch`**: `can_patch: false` applies **only** to that section. Descendant sections under a `can_patch: false` heading remain editable unless they themselves are `can_patch: false` or `protected`. Subtree inheritance applies strictly to `protected`.
- **Pre-first-write refresh**: In `CommitWorkspaceUpdates`, before sending the first `doc_patch`, the kernel refreshes every target section at the live revision and rechecks both content and tri-state `can_patch`. The provider remains the final authority if a block becomes non-patchable at `doc_patch` time.

### 3.4 `doc_read_snapshot` (`batch-read`, Optional)

**Params**: `{"doc_id": "<doc_id>", "expected_revision": "<revision>"}`

**Data**:
```json
{
  "doc_id": "example-doc",
  "revision": "rev-opaque-0001",
  "complete": true,
  "truncated": false,
  "sections": [
    {
      "doc_id": "example-doc",
      "section_id": "sec_01",
      "revision": "rev-opaque-0001",
      "content": "# Summary\nBody text.",
      "blocks": [{"block_id": "sec_01"}],
      "complete": true,
      "truncated": false,
      "source_bytes": 20,
      "can_patch": true
    }
  ]
}
```

**Invariants & Fallback Rules**:
- Both `readPinned` (`ExportWorkspace` / post-commit readback) and `docReads` (`captureBaseline` / `readBack`) attempt `doc_read_snapshot` first when `revision != ""`.
- Outer `complete == true`, `truncated == false`, `has_more == false`, and empty page tokens are enforced fail-closed (`complete: true, truncated: true` is rejected with `DOC_SNAPSHOT_INCOMPLETE`).
- Every entry in `sections[]` must independently satisfy `validSnapshot` and have a unique `section_id`.
- **No half-baked batch reuse**: If the batch fails validation, is truncated, or omits any expected section, **all** sections in the batch are discarded and the kernel falls back to per-section `doc_read_section`, where every section must independently pass `validSnapshot`.
- **Permanent negative caching**: Only `UNSUPPORTED_ACTION` and `UNSUPPORTED_OP` permanently disable batch reads for that `CommandDocProvider` instance (`noBatch = true`). Transient errors, revision conflicts, or incomplete batches do **not** disable future batch reads.
- **Unified read accounting**: `Kernel.ProviderReadCalls()` counts every dispatched `doc_read_snapshot` (`+1`) and `doc_read_section` (`+1`) uniformly across `readPinned` and `docReads`.

### 3.5 `doc_patch` (`write`, Capability-Gated)

**Params**:
```json
{
  "doc_id": "example-doc",
  "section_id": "sec_01",
  "expected_revision": "rev-opaque-0001",
  "operation_id": "0123456789abcdef0123456789abcdef-1",
  "mode": "replace",
  "content": "# Summary\nUpdated body."
}
```
(`before_blocks` is additionally sent only on the legacy `revision_checked` path.)

**Data (Acknowledged Write)**:
```json
{
  "doc_id": "example-doc",
  "section_id": "sec_01",
  "revision": "rev-opaque-0002",
  "applied": true,
  "operation_id": "0123456789abcdef0123456789abcdef-1"
}
```

**Data (Deterministic Rejection with `ok: true`)**:
```json
{
  "doc_id": "example-doc",
  "section_id": "sec_01",
  "operation_id": "0123456789abcdef0123456789abcdef-1",
  "applied": false,
  "uncertain": false,
  "error_code": "DOC_BASE_CHANGED"
}
```

**Invariants**:
- **Opaque `operation_id`**: Generated by the kernel (`<32hex>-1` on workspace commits; random `<32hex>-<N>` in `executeWrites`). Adapters MUST treat `operation_id` as an **opaque string key** and MUST NOT derive or validate it against a single hash formula. Every `ok: true` `PatchResult` MUST echo `operation_id` verbatim (`DOC_OPERATION_MISMATCH` otherwise).
- **Idempotent replay**: Replaying the same `operation_id` with identical `(doc_id, section_id, expected_revision, mode, content)` MUST return the originally acknowledged `PatchResult` (same `revision`, `applied: true`, `operation_id`) without applying a second write or advancing the revision again.
- **`DOC_OPERATION_CONFLICT`**: Reusing an `operation_id` with a different payload may return `DOC_OPERATION_CONFLICT` (via envelope or `PatchResult`). **The kernel never treats `DOC_OPERATION_CONFLICT` as `uncertain: false`**: unless the provider also returns a verifiable terminal state for the original operation (not supported in the current schema), the kernel fails closed with `DocCommitError{Code: DOC_WRITE_UNCERTAIN, Uncertain: true, NonRecoverable: true, ProviderCode: DOC_OPERATION_CONFLICT}` and Sidecar's `verification.doc_gate` receipt sets `write_unknown: true`, `reconcile_required: true`, `commit_code: DOC_WRITE_UNCERTAIN`, `provider_code: DOC_OPERATION_CONFLICT`, and `retryable: false`, blocking automatic retries and pool fallback.
- **Partial writes & `applied_count`**: Multi-section commits do not perform cross-section rollback. `applied_count` counts **only** sections whose write was acknowledged; unknown or failed writes are never counted.
- **Size limit**: Payloads exceeding `65536` bytes (`64 KiB`, `HardMaxDocPatchBytes`) are rejected (`DOC_PATCH_TOO_LARGE`).

---

## 4. Protected Sections Ownership (Provider ∪ Kernel Config)

Protected-section enforcement uses the union of two sources:

1. **Provider-reported `outline[].protected`**: Native platform locks, heading-prefix conventions, and adapter-local policies are evaluated by the external provider and reported via `outline[].protected = true`.
2. **Kernel configuration (`domains.doc_protected_sections`)**: Narrow per-document explicit section ID deny list in `config.yaml`:
   ```yaml
   domains:
     controlled_docs: ["example-doc"]
     doc_protected_sections:
       example-doc:
         - "sec_audit_anchor"
   ```
   - Keys MUST be explicit document IDs listed in `domains.controlled_docs`.
   - Values MUST be explicit, unique section IDs matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` (no title-prefix matching, no wildcards/globs).
   - There is **no allowlist** in kernel config; kernel configuration can only add protection and can never clear provider-reported `protected: true`.
   - **Fail-closed on missing ID**: If any section ID configured in `domains.doc_protected_sections[doc_id]` is absent from the document outline, `Outline`, `ExportWorkspace`, `PreviewWorkspaceUpdates`, `CommitWorkspaceUpdates`, and `Patch` fail closed with `DOC_PROTECTED_SECTION_MISSING` rather than silently degrading protection.
   - **Subtree inheritance**: Any descendant section under a `protected: true` heading (whether from provider or kernel config) automatically inherits protection via `WithEffectiveProtection` / `outlineScopes`, is mounted read-only in L2 doc workspaces, is refused on edit (`DOC_PROTECTED_SECTION_DENIED` / `DOC_SECTION_PROTECTED`), and is hash-verified on readback.

---

## 5. Error Code Table

| Error Code | Origin | Zero-Write Certainty | `reconcile_required` | L1 Whitelist (`KnownL1Code`) | Semantics & Kernel Handling |
|---|---|---|---|---|---|
| `DOC_BASE_CHANGED` | Provider / Kernel | Yes (on preflight or explicit lock rejection with 0 acked) | Only if `applied_count > 0` | Yes | Revision moved or optimistic-lock rejection. Permits bounded rebase (up to 2 refreshes) if targets & protected sections are unchanged; otherwise returns `current_revision` and `conflict_sections` when zero-write, or `DOC_PARTIAL_COMMIT` when `applied_count > 0`. |
| `DOC_REVISION_CONFLICT` / `DOC_REVISION_MISMATCH` / `REVISION_CONFLICT` / `REVISION_MISMATCH` | Provider | Yes (when `ok: true`, `uncertain: false`, echoed `operation_id`) | Only if `applied_count > 0` | `DOC_REVISION_*` Yes | Recognized as optimistic-lock rejection in `isRevisionConflict`; same bounded rebase behavior as `DOC_BASE_CHANGED`. |
| `DOC_WRITE_DISABLED` | Provider | **Yes (deterministic zero-write)** | **No** (when `applied_count == 0`); Yes (`DOC_PARTIAL_COMMIT`, `write_unknown: false`) if policy flipped mid-commit | **Yes** | Adapter policy disables writes (distinct from lacking upstream CAS). Preserved verbatim to L1; never rewritten to `DOC_WRITE_UNCERTAIN` or `DOC_PATCH_REJECTED`. |
| `DOC_OPERATION_CONFLICT` | Provider | **No (`write_unknown: true` forced)** | **Always Yes** | **Yes** | Same opaque `operation_id` sent with a different payload. Kernel ignores `uncertain: false` and fails closed with `DOC_WRITE_UNCERTAIN`, `write_unknown: true`, `reconcile_required: true`, `provider_code: DOC_OPERATION_CONFLICT`, `retryable: false`. |
| `DOC_BLOCK_UNSUPPORTED` | Provider / Kernel | Yes (for target section) | Only if `applied_count > 0` (`DOC_PARTIAL_COMMIT`, `write_unknown: false`) | Yes | Explicit `can_patch: false` or provider-rejected non-patchable rich block. |
| `DOC_PROTECTED_SECTION_DENIED` / `DOC_SECTION_PROTECTED` | Kernel / Provider | Yes (preflight via `doc_outline`) | No (preflight) | Yes | Attempt to modify a protected section or any descendant of a protected section. Providers MUST advertise protection in `doc_outline` for zero-write preflight enforcement. |
| `DOC_PROTECTED_SECTION_MISSING` | Kernel | **Yes (fail-closed)** | Only if disappeared mid-commit after `applied_count > 0` | **Yes** | Section ID listed in `domains.doc_protected_sections` is absent from the outline; fails closed rather than silently dropping protection. |
| `DOC_SNAPSHOT_INCOMPLETE` | Provider / Kernel | Yes (read path) | N/A | Yes | Missing `complete: true`, `truncated: true`, `has_more: true`, page token, `<excerpt>`/truncation placeholder, `source_bytes != len(content)`, or invalid/duplicate `blocks`. |
| `DOC_SECTION_NOT_FOUND` / `DOC_BLOCK_IDENTITY_INVALID` | Provider / Kernel | Yes | No (preflight) | Yes | Unknown, empty, or duplicate `section_id`, or `level < 1`. |
| `DOC_PATCH_TOO_LARGE` | Kernel / Provider | Yes | No (preflight) | **Yes** | Section update exceeds `65536` bytes (`HardMaxDocPatchBytes`). |
| `DOC_OPERATION_REQUIRED` / `DOC_OPERATION_MISMATCH` | Provider / Kernel | Yes (required) / **No (mismatch -> `write_unknown: true`)** | Yes on mismatch | Yes | Missing `expected_revision`/`operation_id`, or response `operation_id` did not match request. |
| `DOC_PARTIAL_COMMIT` | Kernel | Partial (`applied_count >= 1`, `write_unknown: false`) | **Yes** | Yes | At least one section landed and a later section failed deterministically; reconcile before continuing. |
| `DOC_WRITE_UNCERTAIN` | Kernel | **No (`write_unknown: true`)** | **Yes** | Yes | Transport error, exit error, malformed ack, `uncertain: true`, `DOC_OPERATION_CONFLICT`, or timeout/cancel after write attempt; never replay or switch pools. |
| `DOC_COMMIT_TIMEOUT` / `REQUEST_CANCELLED` | Kernel | No if write started | Yes if write started | Yes | Per-call/commit deadline or caller cancellation; interrupts write loop and stops post-write reads. |
| `DOC_WRITE_BUSY` | Kernel | Yes | No | Yes | Another in-flight local write holds the document slot. |
| `UNSUPPORTED_ACTION` / `UNSUPPORTED_OP` | Provider | Yes | No | Provider-only | Only these two codes permanently disable `doc_read_snapshot` (`noBatch`) and fall back to per-section reads. |

---

## 6. Running the Black-Box Conformance Test Harness

### 6.1 Built-in Deterministic Fixture (Runs Automatically in `go test ./...`)

```bash
go test -v -race -count=1 -run TestDocProviderConformance ./internal/dockernel
```

This builds `internal/dockernel/testdata/fixtureprovider` into a temporary directory and certifies:
- `tier_core_read` (`doc_meta`, `doc_outline`, `doc_read_section`, `ExportWorkspace`)
- `tier_batch_read` (`doc_read_snapshot` + unified `ProviderReadCalls`)
- `tier_write` (`conditional_write`, stale revision, 64 KiB limit, protected section, `can_patch: false`, opaque `operation_id` write + idempotent replay + `DOC_OPERATION_CONFLICT`, full `CommitWorkspaceUpdates` readback)
- `readonly_write_disabled` (`conditional_write: false`, `revision_checked_write: false`, `conditional_write_required` preflight, direct `DOC_WRITE_DISABLED`)
- `negative_fail_closed_fixture` (`<excerpt>`, `complete: true, truncated: true`, `has_more`, `source_bytes` mismatch, `block_id` mismatch, duplicate block/section IDs, batch fallback & negative caching, omitted `can_patch` compatibility, no `can_patch` subtree inheritance, `DOC_OPERATION_CONFLICT(uncertain: false)` forced to `write_unknown: true`, `domains.doc_protected_sections` union & missing-ID fail-closed)

### 6.2 Certifying an Out-of-Tree External CLI Adapter

Point `DOC_CONFORMANCE_CMD` at any external executable implementing the `CommandDocProvider` protocol:

```bash
# 1) Required read-only certification (core-read + optional batch-read)
DOC_CONFORMANCE_CMD=/path/to/external-doc-provider \
DOC_CONFORMANCE_ARGS="--profile sandbox" \
DOC_CONFORMANCE_DOC_ID=example-doc-id \
DOC_CONFORMANCE_PROFILES=core-read,batch-read \
go test -v -count=1 -run TestDocProviderConformance ./internal/dockernel

# 2) Full read + write certification (including read-only DOC_WRITE_DISABLED verification)
DOC_CONFORMANCE_CMD=/path/to/external-doc-provider \
DOC_CONFORMANCE_ARGS='["--mode","read-write"]' \
DOC_CONFORMANCE_DOC_ID=example-doc-id \
DOC_CONFORMANCE_PROFILES=core-read,batch-read,write \
DOC_CONFORMANCE_EDITABLE_SECTION=sec_editable \
DOC_CONFORMANCE_PROTECTED_SECTION=sec_protected \
DOC_CONFORMANCE_NONPATCHABLE_SECTION=sec_rich \
DOC_CONFORMANCE_READONLY_CMD=/path/to/external-doc-provider \
DOC_CONFORMANCE_READONLY_ARGS='["--mode","read-only"]' \
go test -v -count=1 -run TestDocProviderConformance ./internal/dockernel
```

| Environment Variable | Required | Description |
|---|---|---|
| `DOC_CONFORMANCE_CMD` | For external SUT | Absolute path or executable name of the external CLI adapter. When unset, runs against `testdata/fixtureprovider`. |
| `DOC_CONFORMANCE_ARGS` | No | Optional CLI arguments (JSON string array `["--flag","val"]` or whitespace-separated). |
| `DOC_CONFORMANCE_DOC_ID` | With `CMD` | Target document ID on the external test document. |
| `DOC_CONFORMANCE_PROFILES` | No | Comma-separated tiers: `core-read`, `batch-read`, `write`, or `all` (default `core-read` for external SUT, `all` for built-in fixture). |
| `DOC_CONFORMANCE_EDITABLE_SECTION` | Recommended for `write` | Non-protected, patchable section ID to exercise (auto-selected if omitted; original content is restored after the test). |
| `DOC_CONFORMANCE_PROTECTED_SECTION` | No | Provider-protected section ID to verify rejection. |
| `DOC_CONFORMANCE_NONPATCHABLE_SECTION` | No | Explicit `can_patch: false` section ID to verify `DOC_BLOCK_UNSUPPORTED`. |
| `DOC_CONFORMANCE_READONLY_CMD` | No | Read-only adapter command to verify `conditional_write: false`, `revision_checked_write: false`, and `DOC_WRITE_DISABLED`. |
| `DOC_CONFORMANCE_READONLY_ARGS` | No | Optional arguments for `DOC_CONFORMANCE_READONLY_CMD`. |
| `DOC_CONFORMANCE_TIMEOUT_SECONDS` | No | Per-call timeout in seconds (default `30`). |
