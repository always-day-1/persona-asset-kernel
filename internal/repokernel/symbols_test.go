package repokernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

const goSource = `package cache

import "sync"

const (
	// MaxAddressNum caps rows per store.
	MaxAddressNum = 200
	AppID         = 573733
)

const Single = 7

var registry = map[string]int{
	"a": 1,
}

// Store keeps entries.
type Store struct {
	mu   sync.Mutex
	data map[string]string
}

// Refresh reloads one key.
// The tail below must never be cut.
func (s *Store) Refresh(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = map[string]string{}
	}
	for i := 0; i < 3; i++ {
		s.data[key] = "v"
	}
	return nil
}

func Load(s *Store) error {
	return s.Refresh("k")
}

func Refresh() {}
`

const pySource = `import functools

MAX_ROWS = 200
ROUTES = {
    "a": 1,
    "b": 2,
}


@functools.lru_cache(maxsize=None)
@trace
def resolve(
    key,
    default=None,
):
    """Resolve key.

Lower-indented docstring line stays inside.
    """
    def inner(x):
        return x

    # comment inside body
    return inner(key) or default


class Repo:
    LIMIT = 5

    def fetch(self):
        return resolve("k")


def caller():
    return resolve("z")
`

const tlaSource = `---- MODULE Cart ----
EXTENDS Naturals
CONSTANTS MaxItems,
          Users
VARIABLES cart

Limit == 3

\* Adds an item when below the limit.
Add(u, i) ==
    /\ Len(cart[u]) < MaxItems
    /\ cart' = [cart EXCEPT ![u] = Append(@, i)]

\* Next operator comment belongs to Next.
Next ==
    \E u \in Users : Add(u, 1)

Spec == Init /\ [][Next]_cart
====
`

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func rawSHA(lines []string, start, end int) string {
	h := sha256.New()
	for i := start; i <= end; i++ {
		h.Write([]byte(lines[i-1] + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func lineOf(t *testing.T, src, needle string) int {
	t.Helper()
	for i, l := range strings.Split(src, "\n") {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	t.Fatalf("needle %q not found", needle)
	return 0
}

func newSliceKernel() *Kernel {
	return New(config.Default(), nil, nil)
}

func mustSlice(t *testing.T, k *Kernel, req SliceRequest) SliceResult {
	t.Helper()
	res, err := k.Slice(context.Background(), tier.L2, req)
	if err != nil {
		t.Fatalf("slice %+v: %v", req, err)
	}
	return res
}

func checkSpan(t *testing.T, src string, res SliceResult, start, end int) {
	t.Helper()
	if res.StartLine != start || res.EndLine != end || res.Truncated || res.NextStartLine != 0 {
		t.Fatalf("want lines %d-%d untruncated, got %d-%d truncated=%v next=%d\n%s", start, end, res.StartLine, res.EndLine, res.Truncated, res.NextStartLine, res.Content)
	}
	lines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	if res.SliceSHA256 != rawSHA(lines, start, end) {
		t.Fatalf("slice_sha256 does not match raw lines %d-%d", start, end)
	}
}

func TestSliceGoSymbolsAndConsts(t *testing.T) {
	dir := writeTree(t, map[string]string{"dal/cache/store.go": goSource})
	k := newSliceKernel()

	// Method with doc comment: the full body including the tail is returned.
	res := mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "symbol", Symbol: "Store.Refresh"})
	checkSpan(t, goSource, res, lineOf(t, goSource, "// Refresh reloads"), lineOf(t, goSource, "return nil")+1)
	if res.Kind != "method" || res.ResolvedPath != "dal/cache/store.go" || res.Language != "go" || !strings.HasSuffix(strings.TrimSpace(res.Content), "}") {
		t.Fatalf("unexpected method slice: %+v", res)
	}
	if len(res.Candidates) != 0 {
		t.Fatalf("Store.Refresh must not match the free function Refresh: %+v", res.Candidates)
	}

	// Bare name without receiver resolves both; candidates list the other one.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "symbol", Symbol: "Refresh"})
	if len(res.Candidates) != 1 {
		t.Fatalf("expected one alternate candidate for Refresh, got %+v", res.Candidates)
	}

	// Struct with doc comment.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Symbol: "Store"})
	checkSpan(t, goSource, res, lineOf(t, goSource, "// Store keeps"), lineOf(t, goSource, "data map[string]string")+1)
	if res.Kind != "struct" || res.Mode != "symbol" {
		t.Fatalf("unexpected struct slice: %+v", res)
	}

	// Constant inside a grouped block returns the whole block.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "const", Symbol: "MaxAddressNum"})
	checkSpan(t, goSource, res, lineOf(t, goSource, "const ("), lineOf(t, goSource, "AppID")+1)
	if res.Kind != "const" || !strings.Contains(res.Content, "MaxAddressNum = 200") {
		t.Fatalf("unexpected const slice: %+v", res)
	}
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "const", Symbol: "Single"})
	checkSpan(t, goSource, res, lineOf(t, goSource, "const Single"), lineOf(t, goSource, "const Single"))

	// const mode never returns functions; var blocks are accepted.
	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "const", Symbol: "Load"}); err == nil {
		t.Fatalf("const mode must not resolve a function")
	}
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "const", Symbol: "registry"})
	checkSpan(t, goSource, res, lineOf(t, goSource, "var registry"), lineOf(t, goSource, `"a": 1,`)+1)

	// Without file, the definition is located across the worktree.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, Mode: "symbol", Symbol: "Load"})
	if res.ResolvedPath != "dal/cache/store.go" || res.Kind != "func" {
		t.Fatalf("worktree-wide lookup failed: %+v", res)
	}

	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "symbol", Symbol: "Missing"}); err == nil || !strings.Contains(err.Error(), "SYMBOL_NOT_FOUND") {
		t.Fatalf("expected SYMBOL_NOT_FOUND, got %v", err)
	}
	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, Mode: "symbol", Symbol: "a;rm"}); err == nil {
		t.Fatalf("expected invalid symbol rejection")
	}
}

func TestSlicePythonSymbolsAndConsts(t *testing.T) {
	dir := writeTree(t, map[string]string{"svc/resolve.py": pySource})
	k := newSliceKernel()

	res := mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "symbol", Symbol: "resolve"})
	checkSpan(t, pySource, res, lineOf(t, pySource, "@functools.lru_cache"), lineOf(t, pySource, "return inner(key) or default"))
	if res.Kind != "def" || res.Language != "python" || !strings.Contains(res.Content, "Lower-indented docstring") {
		t.Fatalf("unexpected python def slice: %+v", res)
	}

	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "symbol", Symbol: "Repo"})
	checkSpan(t, pySource, res, lineOf(t, pySource, "class Repo"), lineOf(t, pySource, `return resolve("k")`))
	if res.Kind != "class" {
		t.Fatalf("unexpected class kind: %+v", res)
	}

	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "symbol", Symbol: "Repo.fetch"})
	checkSpan(t, pySource, res, lineOf(t, pySource, "def fetch"), lineOf(t, pySource, `return resolve("k")`))

	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "const", Symbol: "ROUTES"})
	checkSpan(t, pySource, res, lineOf(t, pySource, "ROUTES = {"), lineOf(t, pySource, `"b": 2,`)+1)
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "const", Symbol: "MAX_ROWS"})
	checkSpan(t, pySource, res, 3, 3)
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "const", Symbol: "LIMIT"})
	checkSpan(t, pySource, res, lineOf(t, pySource, "LIMIT = 5"), lineOf(t, pySource, "LIMIT = 5"))

	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "svc/resolve.py", Mode: "const", Symbol: "resolve"}); err == nil {
		t.Fatalf("const mode must not resolve a def")
	}
}

func TestSliceTLASymbolsAndConsts(t *testing.T) {
	dir := writeTree(t, map[string]string{"spec/Cart.tla": tlaSource})
	k := newSliceKernel()

	res := mustSlice(t, k, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "symbol", Symbol: "Add"})
	checkSpan(t, tlaSource, res, lineOf(t, tlaSource, "Add(u, i) =="), lineOf(t, tlaSource, "cart' = [cart EXCEPT"))
	if res.Kind != "operator" || res.Language != "tlaplus" || strings.Contains(res.Content, "Next operator comment") {
		t.Fatalf("unexpected TLA+ operator slice: %+v", res)
	}
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "symbol", Symbol: "Next"})
	checkSpan(t, tlaSource, res, lineOf(t, tlaSource, "Next =="), lineOf(t, tlaSource, `\E u \in Users`))
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "symbol", Symbol: "Spec"})
	checkSpan(t, tlaSource, res, lineOf(t, tlaSource, "Spec =="), lineOf(t, tlaSource, "Spec =="))

	// CONSTANTS declarations span continuation lines.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "const", Symbol: "Users"})
	checkSpan(t, tlaSource, res, lineOf(t, tlaSource, "CONSTANTS MaxItems"), lineOf(t, tlaSource, "          Users"))
	if res.Kind != "constant" {
		t.Fatalf("unexpected TLA+ constant kind: %+v", res)
	}
	// Nullary operators act as constants.
	res = mustSlice(t, k, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "const", Symbol: "Limit"})
	checkSpan(t, tlaSource, res, lineOf(t, tlaSource, "Limit == 3"), lineOf(t, tlaSource, "Limit == 3"))

	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "spec/Cart.tla", Mode: "symbol", Symbol: "Missing"}); err == nil {
		t.Fatalf("expected SYMBOL_NOT_FOUND for TLA+")
	}
}

func TestSliceCallersAcrossLanguages(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"dal/cache/store.go": goSource,
		"svc/resolve.py":     pySource,
		"spec/Cart.tla":      tlaSource,
	})
	k := newSliceKernel()

	res := mustSlice(t, k, SliceRequest{Worktree: dir, Mode: "callers", Symbol: "Store.Refresh"})
	if len(res.Callers) != 1 || res.Callers[0].Symbol != "Load" || res.Callers[0].ResolvedPath != "dal/cache/store.go" {
		t.Fatalf("unexpected Go callers: %+v", res.Callers)
	}
	c := res.Callers[0]
	checkSpan(t, goSource, c, lineOf(t, goSource, "func Load"), lineOf(t, goSource, `return s.Refresh("k")`)+1)
	if c.CallSiteLine != lineOf(t, goSource, `return s.Refresh("k")`) || len(res.SliceSHA256) != 64 {
		t.Fatalf("unexpected caller audit fields: %+v", c)
	}

	res = mustSlice(t, k, SliceRequest{Worktree: dir, Mode: "callers", Symbol: "resolve", Subpath: "svc"})
	got := map[string]bool{}
	for _, c := range res.Callers {
		got[c.Symbol] = true
	}
	if len(res.Callers) != 2 || !got["fetch"] || !got["caller"] {
		t.Fatalf("unexpected Python callers: %+v", res.Callers)
	}

	res = mustSlice(t, k, SliceRequest{Worktree: dir, Mode: "callers", Symbol: "Add"})
	if len(res.Callers) != 1 || res.Callers[0].Symbol != "Next" || res.Callers[0].Language != "tlaplus" {
		t.Fatalf("unexpected TLA+ callers: %+v", res.Callers)
	}

	res = mustSlice(t, k, SliceRequest{Worktree: dir, Mode: "callers", Symbol: "resolve", MaxResults: 1})
	if len(res.Callers) != 1 || !res.Truncated {
		t.Fatalf("expected capped callers with truncated=true, got %+v", res)
	}
}

func TestSliceTruncationBoundaryAndSafety(t *testing.T) {
	dir := writeTree(t, map[string]string{"dal/cache/store.go": goSource, "outside.txt": "x\n"})
	cfg := config.Default()
	cfg.MaxSliceBytes = 120
	cfg.MaxSymbolSliceBytes = 120
	k := New(cfg, nil, nil)

	res := mustSlice(t, k, SliceRequest{Worktree: dir, File: "dal/cache/store.go", Mode: "symbol", Symbol: "Store.Refresh"})
	if !res.Truncated || res.NextStartLine != res.EndLine+1 || res.DefEndLine != lineOf(t, goSource, "return nil")+1 {
		t.Fatalf("expected explicit truncation with continuation, got %+v", res)
	}
	lines := strings.Split(strings.TrimSuffix(goSource, "\n"), "\n")
	if res.SliceSHA256 != rawSHA(lines, res.StartLine, res.EndLine) {
		t.Fatalf("truncated slice hash must cover returned lines only")
	}
	// Continuing from next_start_line reaches the definition end.
	next := mustSlice(t, New(config.Default(), nil, nil), SliceRequest{Worktree: dir, File: "dal/cache/store.go", StartLine: res.NextStartLine, EndLine: res.DefEndLine})
	if next.EndLine != res.DefEndLine || next.Truncated {
		t.Fatalf("continuation failed: %+v", next)
	}

	// Lines mode reports its own audit fields.
	ln := mustSlice(t, New(config.Default(), nil, nil), SliceRequest{Worktree: dir, File: "dal/cache/store.go", StartLine: 1, EndLine: 3})
	checkSpan(t, goSource, ln, 1, 3)

	// Symlink escape and traversal are denied; L1 is denied.
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package x\nfunc Secret() {}\n"), 0o644)
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(dir, "link.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "link.go", Mode: "symbol", Symbol: "Secret"}); err == nil || !strings.Contains(err.Error(), "PATH_TRAVERSAL_DENIED") {
		t.Fatalf("expected symlink escape denial, got %v", err)
	}
	if _, err := k.Slice(context.Background(), tier.L2, SliceRequest{Worktree: dir, File: "../x.go"}); err == nil {
		t.Fatalf("expected traversal denial")
	}
	if _, err := k.Slice(context.Background(), tier.L1, SliceRequest{Worktree: dir, File: "outside.txt"}); err == nil {
		t.Fatalf("expected L1 denial")
	}
}
