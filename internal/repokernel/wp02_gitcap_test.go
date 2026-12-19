package repokernel

import (
	"context"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestWP02GitOutputCappedRejectsOversizedListing(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	k := New(config.Default(), nil)

	// A tiny cap must fail closed with the explicit too-large code rather than
	// silently returning a truncated listing.
	if _, err := k.gitOutputCapped(context.Background(), dir, 8, "ls-files"); err == nil ||
		!strings.Contains(err.Error(), "REPO_GIT_OUTPUT_TOO_LARGE") {
		t.Fatalf("want REPO_GIT_OUTPUT_TOO_LARGE, got %v", err)
	}

	// A generous cap returns the complete NUL-free/newline listing.
	out, err := k.gitOutputCapped(context.Background(), dir, maxGitNameOutput, "ls-files")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "README.md") || !strings.Contains(string(out), "scripts/shot.mjs") {
		t.Fatalf("listing incomplete: %q", string(out))
	}
}
