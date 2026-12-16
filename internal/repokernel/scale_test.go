package repokernel

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func writeTree(t *testing.T, root string, files map[string]int64) {
	t.Helper()
	for name, size := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
}

// A monorepo whose service module carries a large dependency lock is large
// in that unit only; a small sibling module stays small, whatever the names.
func TestMeasureScaleTiersBuildUnitsByLockAndFileCount(t *testing.T) {
	root := t.TempDir()
	files := map[string]int64{
		"README.md":                 10,
		"svc/go.mod":                40,
		"svc/go.sum":                largeLockBytes + 1,
		"svc/pkg/a.go":              10,
		"tools/lint/go.mod":         40,
		"tools/lint/main.go":        10,
		"web/package.json":          20,
		"web/pnpm-lock.yaml":        mediumLockBytes,
		"web/src/app.ts":            10,
		"svc/vendor/x/huge.go":      10, // skipped dependency directory
		"web/node_modules/a/i.js":   10, // skipped dependency directory
		"svc/pkg/inner/notunit.txt": 10,
	}
	for i := 0; i < mediumUnitFiles; i++ {
		files[fmt.Sprintf("docs/page%04d.md", i)] = 1
	}
	writeTree(t, root, files)
	scale := MeasureScale(root)
	if scale.Tier != ScaleLarge || scale.Truncated {
		t.Fatalf("repository with a large unit must be large: %+v", scale)
	}
	want := map[string]string{"svc": ScaleLarge, "web": ScaleMedium, ".": ScaleMedium, "tools/lint": ScaleSmall}
	if len(scale.Units) != len(want) || scale.Units[0].Dir != "svc" {
		t.Fatalf("unexpected units (large first): %+v", scale.Units)
	}
	for _, unit := range scale.Units {
		if want[unit.Dir] != unit.Tier {
			t.Fatalf("unit %s: tier %s, want %s", unit.Dir, unit.Tier, want[unit.Dir])
		}
	}
	for path, unit := range map[string]string{
		"svc/pkg/a.go": "svc", "svc/pkg/inner/": "svc", "tools/lint/": "tools/lint", "/tools/lint/main.go": "tools/lint",
		"docs/page0001.md": ".", "tools/other.go": ".",
	} {
		if got, ok := scale.UnitFor(path); !ok || got.Dir != unit {
			t.Fatalf("UnitFor(%q) = %+v, want %s", path, got, unit)
		}
	}
}

func TestMeasureScaleFileCountAndWalkLimit(t *testing.T) {
	root := t.TempDir()
	files := map[string]int64{"go.mod": 10}
	for i := 0; i < 60; i++ {
		files[fmt.Sprintf("pkg/f%02d.go", i)] = 1
	}
	writeTree(t, root, files)
	if scale := MeasureScale(root); scale.Tier != ScaleSmall || scale.Files != 61 {
		t.Fatalf("small tree mis-tiered: %+v", scale)
	}
	saved := scaleWalkLimit
	scaleWalkLimit = 20
	t.Cleanup(func() { scaleWalkLimit = saved })
	if scale := MeasureScale(root); !scale.Truncated || scale.Tier != ScaleLarge {
		t.Fatalf("a tree beyond the walk limit must count as large: %+v", scale)
	}
	if scale := MeasureScale(""); scale.Files != 0 || len(scale.Units) != 0 {
		t.Fatalf("empty root measured: %+v", scale)
	}
}

func TestMeasureScaleNeverFollowsSymlinks(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, map[string]int64{"go.mod": 1, "go.sum": largeLockBytes + 1})
	root := t.TempDir()
	writeTree(t, root, map[string]int64{"main.go": 1})
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	if scale := MeasureScale(root); scale.Tier != ScaleSmall || len(scale.Units) != 1 {
		t.Fatalf("symlinked tree was measured: %+v", scale)
	}
}

// The scale signal must stay generic: no kernel source names a benchmark
// repository, module, task or sample to special-case.
func TestScaleRoutingHasNoHardcodedRepositoryNames(t *testing.T) {
	banned := regexp.MustCompile(`cart_mono|cart_core|cart_product|cart_sapi|orchestration_center|ethos|ut_lint|web_monorepo|core_shopping_kb|\b[BCRD]\d{2}\b|d279d19a`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "bin" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, "_test.go") || strings.HasSuffix(name, ".test.mjs") {
			return nil
		}
		if !strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, ".mjs") && !strings.HasPrefix(path, filepath.Join(root, "prompts")) && !strings.HasPrefix(path, filepath.Join(root, "skills")) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if loc := banned.FindIndex(data); loc != nil {
			t.Errorf("%s hardcodes %q", path, data[loc[0]:loc[1]])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
