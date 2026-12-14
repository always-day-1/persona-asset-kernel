package dockernel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCheckWorkspaceDirPassAndFail(t *testing.T) {
	dir := t.TempDir()
	secDir := filepath.Join(dir, "sections")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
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
	metaBytes, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, "_doc_meta.json"), metaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	// Initial state: unchanged sections, zero cards -> must fail.
	_ = os.WriteFile(filepath.Join(secDir, "blk_001.md"), []byte(initBody), 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "blk_002.md"), []byte(initBody), 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "audit_anchor.md"), []byte("locked"), 0o600)

	res, err := CheckWorkspaceDir(dir, 0)
	if err != nil {
		t.Fatalf("CheckWorkspaceDir failed: %v", err)
	}
	if res.Passed || !slices.Equal(res.UnchangedSections, []string{"blk_001", "blk_002"}) {
		t.Fatalf("expected failure with unchanged sections, got %+v", res)
	}

	// Write valid sections with first-screen conclusion and 2 self-contained SVG cards -> must pass.
	s1 := "# 核心结论与待决策项\n\n结论：关键指标提升 91.6%，建议立项推进下一步。\n\n" +
		`<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg"><text x="10" y="20">Card 1</text></svg>`
	s2 := "## 实证明细\n\n| 指标 | 基线 | 新版 |\n|---|---:|---:|\n| 覆盖 | 10 | 31 |\n\n" +
		`<svg viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg"><text x="10" y="20">Card 2</text></svg>`
	_ = os.WriteFile(filepath.Join(secDir, "blk_001.md"), []byte(s1), 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "blk_002.md"), []byte(s2), 0o600)

	res, err = CheckWorkspaceDir(dir, 0)
	if err != nil {
		t.Fatalf("CheckWorkspaceDir failed: %v", err)
	}
	if !res.Passed || !res.CraftPassed || res.CardCount != 2 || len(res.UnchangedSections) != 0 || res.HasExternalLinks {
		t.Fatalf("expected doc-check pass, got %+v", res)
	}

	// Inject external image link -> must fail.
	_ = os.WriteFile(filepath.Join(secDir, "blk_002.md"), []byte(s2+"\n<img src=\"https://example.com/a.png\"/>"), 0o600)
	res, err = CheckWorkspaceDir(dir, 0)
	if err != nil {
		t.Fatalf("CheckWorkspaceDir failed: %v", err)
	}
	if res.Passed || !res.HasExternalLinks {
		t.Fatalf("expected external link rejection, got %+v", res)
	}
}
