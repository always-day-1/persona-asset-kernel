package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInitializeAndPromptEvidenceRules keeps the resident initialization
// instructions and the full L1 prompt aligned on review order and evidence
// caliber. The rules are deliberately generic across assets and question IDs.
func TestInitializeAndPromptEvidenceRules(t *testing.T) {
	prompt, err := os.ReadFile(filepath.Join("..", "..", "prompts", "instructions.md"))
	if err != nil {
		t.Fatalf("read prompts/instructions.md: %v", err)
	}
	if len(prompt) > 17_200 {
		t.Fatalf("instructions.md is %d bytes, over 17200", len(prompt))
	}

	for _, marker := range []string{
		"before concluding that it abstained",
		"outer fallback",
		"over-broad or mistaken target match",
		"independent components",
		"server/control-plane",
		"client/local-plugin",
		"version/compatibility",
		"PATH",
		"authorization/login preflight",
		"missing prerequisite",
		"post-install",
		"top-level tests, subtests and historical totals",
		"final edit",
		"stale/unverified",
		"verification.doc_gate",
		"complete cards",
		"SVG elements",
	} {
		if !strings.Contains(sidecarInitializeInstructions, marker) {
			t.Errorf("initialize instructions missing %q", marker)
		}
		if !strings.Contains(string(prompt), marker) {
			t.Errorf("prompts/instructions.md missing %q", marker)
		}
	}
}
