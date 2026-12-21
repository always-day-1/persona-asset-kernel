package repokernel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// W11: the bounded prior-change summary a follow-up code call starts from.
func TestW11PriorChangesListsSortedCappedDelta(t *testing.T) {
	k, dir := w4Kernel(t)
	if got := k.PriorChanges(context.Background(), dir, 10); got != nil {
		t.Fatalf("a clean worktree has no prior changes: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\nexport const w = 3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "added.mjs"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := k.PriorChanges(context.Background(), dir, 10)
	if got == nil || got.FilesChanged != 2 || got.Insertions != 5 || got.Deletions != 1 || got.Truncated || len(got.Files) != 2 {
		t.Fatalf("prior changes %+v", got)
	}
	if got.Files[0] != (PriorChangedFile{Path: "scripts/added.mjs", Added: 3}) ||
		got.Files[1] != (PriorChangedFile{Path: "scripts/shot.mjs", Added: 2, Deleted: 1}) {
		t.Fatalf("files must be sorted repo-relative path counts: %+v", got.Files)
	}
	capped := k.PriorChanges(context.Background(), dir, 1)
	if capped == nil || !capped.Truncated || len(capped.Files) != 1 || capped.FilesChanged != 2 || capped.Insertions != 5 {
		t.Fatalf("cap keeps complete totals: %+v", capped)
	}
	if k.PriorChanges(context.Background(), dir, 0) != nil || k.PriorChanges(context.Background(), "", 10) != nil {
		t.Fatal("zero limit or empty root yields nothing")
	}
	if cum := k.CumulativeDiffStat(context.Background(), dir); cum == nil || cum.FilesChanged != 2 || cum.Insertions != 5 || cum.Deletions != 1 {
		t.Fatalf("receipt totals unchanged by the refactor: %+v", cum)
	}
}
