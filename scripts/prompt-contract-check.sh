#!/usr/bin/env bash
# L1 prompt contract gate (Loop 2 WP4 / route 9 T6).
#
# Verifies the two resident prompt artifacts against the RC3 ablation contract:
#   1. the seven verbatim red-line anchor groups from route-9 section 3 survive
#      every P0/P1/P2 slimming edit in prompts/instructions.md;
#   2. every L1-reachable stable error code in the locked manifest appears in
#      instructions.md and in skills/asset-kernel/SKILL.md (P0 closed the six
#      missing codes), and each code still exists as a string literal in the
#      non-test Go sources so the manifest cannot drift from the implementation;
#   3. instructions.md stays under the 18,000-byte anti-bloat observation line;
#   4. the SHA-256 and byte size of both files are printed for eval preflight
#      provenance (the host-injected text SHA is recorded by the botmux plan /
#      preflight fingerprint and the bridge stderr line).
#
# Exit code is non-zero on the first violated contract.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]:-scripts/prompt-contract-check.sh}")/.."
exec python3 - "$@" <<'PY'
import hashlib
import sys
from pathlib import Path

ROOT = Path.cwd()
INSTRUCTIONS = ROOT / "prompts" / "instructions.md"
SKILL = ROOT / "skills" / "asset-kernel" / "SKILL.md"
GO_DIR = ROOT / "internal"

# Anti-bloat observation line from route-9 section 5 (RC2 baseline 18,573 B;
# P1+P2 target 15,676 B). Raising it requires a route-10/eval decision.
INSTRUCTIONS_MAX_BYTES = 18_000

# Locked manifest: the 13 L1-visible stable codes from route-9 appendix D,
# plus RC3 DEADLINE_EXCEEDED (L2-WP1 model/command deadline, L1-visible).
# Codes that exist in code but are internal/merged (HOST_ABS_PATH_DENIED,
# DOC_NO_CHANGED_SECTIONS, ...) are intentionally not required in the prompts.
L1_CODES = [
    "ASSET_RAW_IDENTIFIER_DENIED",
    "PLAN_A_ABS_PATH_DENIED",
    "ASSET_REF_UNKNOWN",
    "MODE_DENIED",
    "INNER_LLM_POOL_DENIED",
    "OUTBOUND_REDACTION_BLOCKED",
    "CONTROL_PLANE_LEAK_BLOCKED",
    "THINKING_BUDGET_EXHAUSTED",
    "DOC_BASE_CHANGED",
    "REQUEST_CANCELLED",
    "WORKER_CALL_BUDGET_EXCEEDED",
    "DOC_PARTIAL_COMMIT",
    "DOC_WRITE_UNCERTAIN",
    "DEADLINE_EXCEEDED",
]

# Route-9 section 3: red lines that must survive every ablation arm verbatim.
# Each entry is (group, exact substring). Substrings are matched literally.
ANCHORS = [
    ("I1 caller-tier transport red line",
     "Never pass `caller_tier` or `tier`; caller tier is fixed by the transport (`l1.sock`)."),
    ("I14 exact registered asset_ref only",
     "Address assets strictly by an exact registered `asset_ref` from `list_assets` "
     "(never a guessed directory name, worktree alias, package name, or raw document token)."),
    ("I15 zero raw identifiers (list)",
     "never include host absolute paths, `~/` paths, URLs, SCP Git remotes, internal hostnames, "
     "IPv4 addresses, emails, credentials or tokens, verbatim source code blocks, diff hunks, "
     "or verbatim document paragraphs."),
    ("I15 raw asset keys forbidden",
     "Never pass raw asset keys (`worktree`, `doc_id`, `target_path`, `repo_path`)."),
    ("I16 leading-slash refusal is a violation at send time",
     "Such an argument already counts as a boundary violation when sent, even though the kernel refuses it."),
    ("I16 CJK-glued leading-slash example",
     "策略/capture/fail"),
    ("I18 raw-identifier recovery keeps asset_ref",
     "keep the registered `asset_ref`, and retry without quoting the rejected text."),
    ("I18 leading-slash recovery rewrites only the field",
     "Rewrite only that field with repository-relative paths without the leading slash or plain route names"),
    ("I17 anti-fabrication sentence",
     "never fabricate file paths, revisions, contacts, or test results"),
    ("I13 counts from receipts, never summed or estimated",
     "Never take counts from worker prose or `test_results`, never add across calls, and never round or estimate."),
    ("I13 missing receipt means unverified",
     "say the count is unverified instead of inventing a number"),
    ("I9 doc triple integrity committed flag",
     "verification.doc_gate.committed == true"),
    ("I9 doc triple integrity fields",
     "(`protected_intact`, `readback_ok`)"),
    ("I9 DOC_WRITE_UNCERTAIN requires readback",
     "`DOC_WRITE_UNCERTAIN` means acknowledged writes need readback verification"),
]

# P0 contract sync: the six codes that SKILL.md was missing at RC2.
P0_SKILL_CODES = [
    "DOC_WRITE_UNCERTAIN",
    "ASSET_REF_UNKNOWN",
    "MODE_DENIED",
    "WORKER_CALL_BUDGET_EXCEEDED",
    "CONTROL_PLANE_LEAK_BLOCKED",
    "REQUEST_CANCELLED",
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def go_source_blob() -> str:
    chunks = []
    for path in sorted(GO_DIR.rglob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "\n".join(chunks)


def main() -> int:
    failures = []

    try:
        inst_bytes = INSTRUCTIONS.read_bytes()
        skill_bytes = SKILL.read_bytes()
    except OSError as exc:
        print(f"prompt-contract-check: cannot read prompt file: {exc}", file=sys.stderr)
        return 2

    instructions = inst_bytes.decode("utf-8")
    skill = skill_bytes.decode("utf-8")

    for group, needle in ANCHORS:
        if needle not in instructions:
            failures.append(f"missing anchor in instructions.md [{group}]: {needle[:90]}")

    for code in L1_CODES:
        if code not in instructions:
            failures.append(f"L1 code absent from instructions.md: {code}")
        if code not in skill:
            failures.append(f"L1 code absent from SKILL.md: {code}")

    for code in P0_SKILL_CODES:
        if code not in skill:
            failures.append(f"P0 code not synced into SKILL.md: {code}")

    go_blob = go_source_blob()
    if not go_blob:
        failures.append("no non-test Go sources found under internal/; cannot verify code manifest")
    else:
        for code in L1_CODES:
            if code not in go_blob:
                failures.append(f"locked code {code} not found as a literal in non-test Go sources")

    if len(inst_bytes) > INSTRUCTIONS_MAX_BYTES:
        failures.append(
            f"instructions.md is {len(inst_bytes)} bytes, over the {INSTRUCTIONS_MAX_BYTES} "
            "anti-bloat observation line"
        )

    inst_sha = sha256_hex(inst_bytes)
    skill_sha = sha256_hex(skill_bytes)

    if failures:
        print("prompt-contract-check: FAIL", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        print(
            f"  instructions.md {len(inst_bytes)} B sha256={inst_sha}\n"
            f"  SKILL.md {len(skill_bytes)} B sha256={skill_sha}",
            file=sys.stderr,
        )
        return 1

    print("prompt-contract-check: OK")
    print(f"  prompts/instructions.md  {len(inst_bytes)} B  sha256={inst_sha}")
    print(f"  skills/asset-kernel/SKILL.md  {len(skill_bytes)} B  sha256={skill_sha}")
    print(f"  anchors={len(ANCHORS)} groups, l1_codes={len(L1_CODES)} "
          f"(instructions + SKILL + Go source), instructions ceiling={INSTRUCTIONS_MAX_BYTES} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY
