package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

func TestReadVerifiedDocUpdatesLimitsAndIdentity(t *testing.T) {
	base := t.TempDir()
	secDir := filepath.Join(base, "sections")
	if err := os.Mkdir(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secDirInfo, err := os.Lstat(secDir)
	if err != nil {
		t.Fatal(err)
	}
	sections := []dockernel.WorkspaceSection{
		{SectionID: "sec_prot", Protected: true, Content: "original protected"},
		{SectionID: "sec_a", Protected: false, Content: "old a"},
		{SectionID: "sec_b", Protected: false, Content: "old b"},
	}

	// 1. Valid edit harvested cleanly; protected section ignored even if modified.
	if err := os.WriteFile(filepath.Join(secDir, "sec_prot.md"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "sec_a.md"), []byte("new a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "sec_b.md"), []byte("old b"), 0o600); err != nil {
		t.Fatal(err)
	}
	updates, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 1024, 2048)
	if err != nil {
		t.Fatalf("valid read failed: %v", err)
	}
	if len(updates) != 1 || updates["sec_a"] != "new a" {
		t.Fatalf("unexpected updates: %+v", updates)
	}

	// 2. Per-file size limit rejects oversized section.
	if err := os.WriteFile(filepath.Join(secDir, "sec_a.md"), []byte(strings.Repeat("x", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 100, 1000); err == nil || !strings.Contains(err.Error(), "DOC_SECTION_TOO_LARGE") {
		t.Fatalf("expected per-file DOC_SECTION_TOO_LARGE, got %v", err)
	}

	// 3. Aggregate size limit rejects sections whose combined bytes exceed cap.
	if err := os.WriteFile(filepath.Join(secDir, "sec_a.md"), []byte(strings.Repeat("a", 80)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "sec_b.md"), []byte(strings.Repeat("b", 80)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 100, 120); err == nil || !strings.Contains(err.Error(), "DOC_SECTION_TOO_LARGE") {
		t.Fatalf("expected aggregate DOC_SECTION_TOO_LARGE, got %v", err)
	}

	// 4. Symlink replacing a section file MUST fail closed.
	outside := filepath.Join(base, "secret.txt")
	if err := os.WriteFile(outside, []byte("host secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(secDir, "sec_a.md"))
	if err := os.Symlink(outside, filepath.Join(secDir, "sec_a.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 1024, 2048); err == nil || !strings.Contains(err.Error(), "DOC_SECTION_IDENTITY_ERROR") {
		t.Fatalf("expected DOC_SECTION_IDENTITY_ERROR for symlink section, got %v", err)
	}

	// 5. Hardlink (nlink > 1) replacing a section file MUST fail closed.
	_ = os.Remove(filepath.Join(secDir, "sec_a.md"))
	if err := os.Link(outside, filepath.Join(secDir, "sec_a.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 1024, 2048); err == nil || !strings.Contains(err.Error(), "DOC_SECTION_IDENTITY_ERROR") {
		t.Fatalf("expected DOC_SECTION_IDENTITY_ERROR for hardlink section, got %v", err)
	}

	// 6. Swapping secDir itself with a fresh directory MUST fail closed.
	_ = os.Remove(filepath.Join(secDir, "sec_a.md"))
	if err := os.WriteFile(filepath.Join(secDir, "sec_a.md"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	altDir := filepath.Join(base, "sections_alt")
	if err := os.Mkdir(altDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(altDir, "sec_a.md"), []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Rename(secDir, filepath.Join(base, "sections_old"))
	_ = os.Rename(altDir, secDir)
	if _, err := readVerifiedDocUpdates(secDir, secDirInfo, sections, 1024, 2048); err == nil || !strings.Contains(err.Error(), "DOC_SECTION_IDENTITY_ERROR") {
		t.Fatalf("expected DOC_SECTION_IDENTITY_ERROR for swapped secDir, got %v", err)
	}
}
