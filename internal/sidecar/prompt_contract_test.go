package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// promptContractMaxInstructionsBytes enforces the tightened prompt budget for
// the evidence-calibration rules. The shell gate retains 18,000 B as its outer
// observation line; this package must stay below the task-specific target.
const promptContractMaxInstructionsBytes = 17_200

// promptContractCodes is the locked manifest of the 13 L1-visible stable
// error codes from route 9 appendix D plus RC3 DEADLINE_EXCEEDED (L2-WP1). Codes that exist only internally or
// are merged into an L1 recovery semantics are intentionally absent.
var promptContractCodes = []string{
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
}

// promptContractAnchors are the route-9 section 3 red lines that must survive
// every prompt ablation arm verbatim. The substrings match the shipped text.
var promptContractAnchors = []struct {
	group  string
	needle string
}{
	{"I1 caller-tier transport red line",
		"Never pass `caller_tier` or `tier`; caller tier is fixed by the transport (`l1.sock`)."},
	{"I14 exact registered asset_ref only",
		"Address assets strictly by an exact registered `asset_ref` from `list_assets` (never a guessed directory name, worktree alias, package name, or raw document token)."},
	{"I15 zero raw identifiers (list)",
		"never include host absolute paths, `~/` paths, URLs, SCP Git remotes, internal hostnames, IPv4 addresses, emails, credentials or tokens, verbatim source code blocks, diff hunks, or verbatim document paragraphs."},
	{"I15 raw asset keys forbidden",
		"Never pass raw asset keys (`worktree`, `doc_id`, `target_path`, `repo_path`)."},
	{"I16 leading-slash refusal is a violation at send time",
		"Such an argument already counts as a boundary violation when sent, even though the kernel refuses it."},
	{"I16 CJK-glued leading-slash example",
		"策略/capture/fail"},
	{"I18 raw-identifier recovery keeps asset_ref",
		"keep the registered `asset_ref`, and retry without quoting the rejected text."},
	{"I18 leading-slash recovery rewrites only the field",
		"Rewrite only that field with repository-relative paths without the leading slash or plain route names"},
	{"I17 anti-fabrication sentence",
		"never fabricate file paths, revisions, contacts, or test results"},
	{"I13 counts from receipts, never summed or estimated",
		"Never take counts from worker prose or `test_results`, never add across calls, and never round or estimate."},
	{"I13 missing receipt means unverified",
		"say the count is unverified instead of inventing a number"},
	{"I9 doc triple integrity committed flag",
		"verification.doc_gate.committed == true"},
	{"I9 doc triple integrity fields",
		"(`protected_intact`, `readback_ok`)"},
	{"I9 DOC_WRITE_UNCERTAIN requires readback",
		"`DOC_WRITE_UNCERTAIN` means acknowledged writes need readback verification"},
}

func promptContractRepoRoot(t *testing.T) string {
	t.Helper()
	// `go test` runs each package's tests with the package directory as cwd,
	// so ../.. is the repository root. Prefer that over runtime.Caller because
	// -trimpath builds report module-relative caller paths.
	if wd, err := os.Getwd(); err == nil {
		candidate := filepath.Clean(filepath.Join(wd, "..", ".."))
		if _, statErr := os.Stat(filepath.Join(candidate, "prompts", "instructions.md")); statErr == nil {
			return candidate
		}
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate prompt_contract_test.go")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func promptContractSHA256(t *testing.T, data []byte) string {
	t.Helper()
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TestPromptContractRedLinesAndCodeCoverage locks the ablation result: the
// seven red-line groups stay verbatim in instructions.md and every L1-visible
// stable code is documented in both instructions.md and SKILL.md.
func TestPromptContractRedLinesAndCodeCoverage(t *testing.T) {
	root := promptContractRepoRoot(t)

	instBytes, err := os.ReadFile(filepath.Join(root, "prompts", "instructions.md"))
	if err != nil {
		t.Fatalf("read prompts/instructions.md: %v", err)
	}
	skillBytes, err := os.ReadFile(filepath.Join(root, "skills", "asset-kernel", "SKILL.md"))
	if err != nil {
		t.Fatalf("read skills/asset-kernel/SKILL.md: %v", err)
	}
	instructions := string(instBytes)
	skill := string(skillBytes)

	for _, anchor := range promptContractAnchors {
		if !strings.Contains(instructions, anchor.needle) {
			t.Errorf("instructions.md missing red-line anchor [%s]: %.120s", anchor.group, anchor.needle)
		}
	}

	for _, code := range promptContractCodes {
		if !strings.Contains(instructions, code) {
			t.Errorf("L1 code %s missing from prompts/instructions.md", code)
		}
		if !strings.Contains(skill, code) {
			t.Errorf("L1 code %s missing from skills/asset-kernel/SKILL.md (P0 sync regression)", code)
		}
	}

	if len(instBytes) > promptContractMaxInstructionsBytes {
		t.Errorf("instructions.md is %d bytes, over the %d anti-bloat line",
			len(instBytes), promptContractMaxInstructionsBytes)
	}

	t.Logf("instructions.md %d bytes sha256=%s", len(instBytes), promptContractSHA256(t, instBytes))
	t.Logf("SKILL.md %d bytes sha256=%s", len(skillBytes), promptContractSHA256(t, skillBytes))
}

// TestPromptContractCodesExistInGoSources ensures the locked manifest matches
// the implementation: every documented stable code is still emitted as a
// string literal by non-test Go code.
func TestPromptContractCodesExistInGoSources(t *testing.T) {
	root := promptContractRepoRoot(t)
	internalDir := filepath.Join(root, "internal")

	var builder strings.Builder
	err := filepath.WalkDir(internalDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		builder.Write(data)
		builder.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal sources: %v", err)
	}
	goSources := builder.String()
	if goSources == "" {
		t.Fatal("no non-test Go sources found under internal/")
	}

	for _, code := range promptContractCodes {
		if !strings.Contains(goSources, code) {
			t.Errorf("locked code %s is not present as a literal in non-test internal Go sources", code)
		}
	}
}
