package mcp

import (
	"strings"
	"testing"
)

func TestWP2InitializeCarriesGenericEvidenceSlots(t *testing.T) {
	for _, want := range []string{
		"synthetic arithmetic recomputation",
		"zero-denominator/null",
		"terminal/finalize",
		"truncation/continuation",
		"mutable baseline reflow",
		"nonzero-check writes",
		"remote effective state",
		"after the last edit",
		"unimplemented items are incomplete",
	} {
		if !strings.Contains(sidecarInitializeInstructions, want) {
			t.Errorf("initialize instructions missing %q", want)
		}
	}
}
