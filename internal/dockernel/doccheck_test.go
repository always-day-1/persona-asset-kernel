package dockernel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeDocCheckWorkspace(t *testing.T, meta DocWorkspaceMeta, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	secDir := filepath.Join(dir, "sections")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "_doc_meta.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for id, body := range files {
		if err := os.WriteFile(filepath.Join(secDir, id+".md"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Default mode: untouched/placeholder sections and missing craft are advisory;
// unchanged_sections is reported but never fails Passed.
func TestCheckWorkspaceDirAdvisoryByDefault(t *testing.T) {
	initBody := "待撰写"
	meta := DocWorkspaceMeta{
		Title:        "测试文档",
		Revision:     "1",
		MinimumCards: 2,
		Sections: []DocWorkspaceMetaSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Protected: false, InitialSHA256: sha256Hex(initBody)},
			{SectionID: "blk_002", Heading: "实证", Level: 1, Protected: false, InitialSHA256: sha256Hex(initBody)},
			{SectionID: "audit_anchor", Heading: "保护区", Level: 1, Protected: true, InitialSHA256: sha256Hex("locked")},
		},
	}
	dir := writeDocCheckWorkspace(t, meta, map[string]string{
		"blk_001":      initBody,
		"blk_002":      initBody,
		"audit_anchor": "locked",
	})

	res, err := CheckWorkspaceDir(dir, 0, false)
	if err != nil {
		t.Fatalf("CheckWorkspaceDir failed: %v", err)
	}
	if !res.Passed || res.EnforceCraft {
		t.Fatalf("advisory mode must pass untouched workspace: %+v", res)
	}
	if !slices.Equal(res.UnchangedSections, []string{"blk_001", "blk_002"}) {
		t.Fatalf("unchanged sections still reported: %+v", res.UnchangedSections)
	}
	if len(res.HardFailures) != 0 {
		t.Fatalf("no hard failures expected: %+v", res.HardFailures)
	}
	warnCodes := map[string]bool{}
	for _, w := range res.Warnings {
		warnCodes[w.Code] = true
	}
	if !warnCodes[LintUnchangedSection] || !warnCodes[LintFirstScreen] {
		t.Fatalf("expected advisory unchanged/first-screen warnings, got %+v", res.Warnings)
	}
}

// A tampered protected section is a hard failure even in advisory mode.
func TestCheckWorkspaceDirProtectedTamperHardFails(t *testing.T) {
	meta := DocWorkspaceMeta{
		Sections: []DocWorkspaceMetaSection{
			{SectionID: "audit_anchor", Heading: "保护区", Level: 1, Protected: true, InitialSHA256: sha256Hex("locked")},
		},
	}
	dir := writeDocCheckWorkspace(t, meta, map[string]string{"audit_anchor": "tampered"})
	res, err := CheckWorkspaceDir(dir, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || len(res.HardFailures) != 1 || res.HardFailures[0] != LintProtectedModified+":audit_anchor" {
		t.Fatalf("protected tamper must hard-fail: %+v", res)
	}
}

// With --enforce-craft the legacy style/card verdict blocks, but unchanged
// sections alone still do not (the all-rewrite rule was removed).
func TestCheckWorkspaceDirEnforceCraft(t *testing.T) {
	s1 := "# 核心结论与待决策项\n\n结论：关键指标提升 91.6%，建议立项推进下一步。\n\n" +
		`<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg"><text x="10" y="20">Card 1</text></svg>`
	s2 := "## 实证明细\n\n| 指标 | 基线 | 新版 |\n|---|---:|---:|\n| 覆盖 | 10 | 31 |\n\n" +
		`<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg"><text x="10" y="20">Card 2</text></svg>`
	meta := DocWorkspaceMeta{
		MinimumCards: 2,
		Sections: []DocWorkspaceMetaSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, InitialSHA256: sha256Hex("待撰写")},
			{SectionID: "blk_002", Heading: "实证", Level: 1, InitialSHA256: sha256Hex("待撰写")},
		},
	}
	dir := writeDocCheckWorkspace(t, meta, map[string]string{"blk_001": s1, "blk_002": s2})

	res, err := CheckWorkspaceDir(dir, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed || !res.CraftPassed || res.CardCount != 2 || len(res.UnchangedSections) != 0 || res.HasExternalLinks {
		t.Fatalf("expected enforced pass, got %+v", res)
	}

	// A local edit that leaves another editable section untouched still passes
	// enforcement because unchanged_sections is no longer a hard rule; the
	// edited section is craft-valid and cards meet the minimum.
	meta2 := DocWorkspaceMeta{MinimumCards: 1, Sections: []DocWorkspaceMetaSection{
		{SectionID: "blk_001", Heading: "决策", Level: 1, InitialSHA256: sha256Hex("old one")},
		{SectionID: "blk_002", Heading: "实证", Level: 1, InitialSHA256: sha256Hex("old two")},
	}}
	dir2 := writeDocCheckWorkspace(t, meta2, map[string]string{
		"blk_001": s1,
		"blk_002": "old two",
	})
	res2, err := CheckWorkspaceDir(dir2, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Passed {
		t.Fatalf("single-section edit must not be blocked by untouched section: %+v", res2)
	}
	if !slices.Equal(res2.UnchangedSections, []string{"blk_002"}) {
		t.Fatalf("untouched section should be advisory-only: %+v", res2.UnchangedSections)
	}

	// External links remain a craft failure under enforcement.
	dir3 := writeDocCheckWorkspace(t, meta, map[string]string{
		"blk_001": s1,
		"blk_002": s2 + "\n<img src=\"https://example.com/a.png\"/>",
	})
	res3, err := CheckWorkspaceDir(dir3, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if res3.Passed || !res3.HasExternalLinks {
		t.Fatalf("expected enforced external-link failure, got %+v", res3)
	}
}

func TestCraftWarningsScopedToChangedSections(t *testing.T) {
	oldWideTable := "## 旧稿\n\n| a | b | c | d | e | f | g |\n|---|---|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 |\n"
	localEdit := "修正一处措辞。"
	warnings := craftWarningsForChanges([]string{"edit"}, map[string]string{"edit": localEdit}, 0)
	for _, w := range warnings {
		if w.SectionID == "old" {
			t.Fatalf("unchanged section must not be linted: %+v", w)
		}
	}
	// The old wide table lives in an untouched section and never appears.
	all := craftWarningsForChanges([]string{}, map[string]string{"old": oldWideTable}, 0)
	if len(all) != 0 {
		t.Fatalf("no changed sections means no scoped warnings: %+v", all)
	}
}
