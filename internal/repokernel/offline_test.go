package repokernel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/packet"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
)

func putGateFile(t *testing.T, root, name, body string) {
	t.Helper()
	full := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestGoOfflineSDKAndModuleCache(t *testing.T) {
	dir := initDocRepo(t)
	cfg := repoTestConfig(dir)
	cfg.Gates.GoToolchains = map[string]string{}
	for _, version := range []string{"1.23", "1.24"} {
		sdk := t.TempDir()
		putGateFile(t, sdk, "bin/go", "fixture")
		putGateFile(t, sdk, "pkg/tool/compiler", "fixture")
		putGateFile(t, sdk, "VERSION", "go"+version+".4\n")
		cfg.Gates.GoToolchains[version] = sdk
	}
	cache := t.TempDir()
	putGateFile(t, cache, "cache/download/marker", "fixture")
	cfg.Gates.ModCacheDir = []string{t.TempDir(), cache}
	putGateFile(t, dir, "nested/go.mod", "module example.org/mod\n\ngo 1.24.0 // offline\ntoolchain go1.24.4\n")
	putGateFile(t, dir, "nested/sub/main.go", "package sub")
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	kernel := New(cfg, nil, nil)
	for workdir, version := range map[string]string{"": "1.23", "nested": "1.24", "nested/sub": "1.24"} {
		cmd, err := kernel.gateCommand(context.Background(), dir, workdir, []string{"go", "test", "./..."})
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(cmd.Args, " ")
		for _, want := range []string{"--unshare-all", "--ro-bind " + cache + " /modules", "--ro-bind " + cfg.Gates.GoToolchains[version] + " /sdk"} {
			if !strings.Contains(args, want) {
				t.Fatal("missing mount", want)
			}
		}
		for _, want := range []string{"GOMODCACHE=/modules", "GOROOT=/sdk", "GOCACHE=/tmp/cache", "GOTOOLCHAIN=local", "GOPROXY=off", "GONOSUMDB=*"} {
			if !slices.Contains(cmd.Env, want) {
				t.Fatal("missing environment", want)
			}
		}
	}
	cfg.Gates.GoToolchains["1.24"] = cfg.Gates.GoToolchains["1.23"]
	if cfg.NormalizeAndValidate() == nil {
		t.Fatal("mismatched SDK accepted")
	}
	delete(cfg.Gates.GoToolchains, "1.24")
	alias := filepath.Join(t.TempDir(), "modules")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{"/", dir, alias, "../cache"} {
		cfg.Gates.ModCacheDir = []string{unsafe}
		if cfg.NormalizeAndValidate() == nil {
			t.Fatal("unsafe cache accepted")
		}
	}
}

func TestOfflineLanguageSandbox(t *testing.T) {
	for _, fixture := range []struct {
		name, recipe string
		files        map[string]string
	}{
		{"cargo", "cargo test", map[string]string{
			"Cargo.toml": "[package]\nname=\"offline\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
			"src/lib.rs": `#[test] fn offline() {
assert_eq!(std::env::var("CARGO_NET_OFFLINE").unwrap(), "true");
assert_eq!(std::env::var("CARGO_TARGET_DIR").unwrap(), "/tmp/target");
assert!(!std::path::Path::new("/tmp/cargo/credentials.toml").exists());
assert!(std::path::Path::new("/tmp/cargo/registry/marker").exists());
assert!(std::fs::write("/tmp/cargo/registry/new","x").is_err());
}`}},
		{"python3", "python3 -m unittest discover", map[string]string{"test_gate.py": `import os, unittest
class TestGate(unittest.TestCase):
    def test_offline(self):
        self.assertEqual(os.getuid(), 65534)
        self.assertEqual(os.environ['PIP_NO_INDEX'], '1')
`}},
		{"node", "node --test", map[string]string{"gate.test.js": `require("node:test")("offline", () => {
require("node:assert").equal(process.getuid(),65534);
const interfaces = require("node:fs").readFileSync("/proc/net/dev", "utf8").split("\n").slice(2).filter(Boolean);
require("node:assert").ok(interfaces.length === 1 && interfaces[0].includes("lo:"));
});`}},
		{"tsc", "tsc --noEmit", map[string]string{"tsconfig.json": `{"files":["main.ts"]}`, "main.ts": "const input: number = 1"}},
		{"node", "node --test ./tests/selected.test.mjs", map[string]string{
			"tests/selected.test.mjs": `import test from "node:test"; test("selected", () => {});`,
			"tests/other.test.mjs":    `throw Error("unselected test ran");`,
		}},
		{"tsc", "tsc --noEmit -p web/tsconfig.build.json", map[string]string{
			"web/tsconfig.build.json": `{"files":["main.ts"]}`, "web/main.ts": "const input: number = 1",
			"tsconfig.json": `{"files":["wrong.ts"]}`, "wrong.ts": `const input: number = "invalid"`,
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			dir := initDocRepo(t)
			cfg := repoTestConfig(dir)
			cfg.Gates.ToolPaths = map[string]string{}
			if fixture.name == "cargo" {
				cfg.Gates.RustToolchain = os.Getenv("ASSET_KERNEL_TEST_RUST_TOOLCHAIN")
				if cfg.Gates.RustToolchain == "" {
					t.Skip("set ASSET_KERNEL_TEST_RUST_TOOLCHAIN for a local Rust SDK")
				}
				cfg.Gates.CargoHome = t.TempDir()
				putGateFile(t, cfg.Gates.CargoHome, "registry/marker", "1")
				putGateFile(t, cfg.Gates.CargoHome, "credentials.toml", "excluded")
			}
			if fixture.name == "tsc" {
				tool := os.Getenv("ASSET_KERNEL_TEST_TSC")
				if tool == "" {
					t.Skip("set ASSET_KERNEL_TEST_TSC for a local TypeScript installation")
				}
				cfg.Gates.ToolPaths["tsc"] = tool
			}
			for _, name := range []string{"node", "python3", "bwrap"} {
				if tool := os.Getenv("ASSET_KERNEL_TEST_" + strings.ToUpper(name)); tool != "" {
					cfg.Gates.ToolPaths[name] = tool
				}
			}
			cfg.Gates.AllowedCommands = []string{fixture.name}
			cfg.Gates.Presets = map[string]string{"verify": fixture.recipe}
			if err := cfg.NormalizeAndValidate(); err != nil {
				t.Fatal(err)
			}
			for name, body := range fixture.files {
				putGateFile(t, dir, name, body)
			}
			kernel := New(cfg, nil, nil)
			cmd, err := kernel.gateCommand(context.Background(), dir, "", strings.Fields(fixture.recipe))
			if err != nil || !slices.Contains(cmd.Args, "--unshare-all") || fixture.name == "cargo" && !slices.Contains(cmd.Args, "--offline") {
				t.Fatal("sandbox command", err)
			}
			got, err := kernel.VerifyGate(context.Background(), VerifyGateRequest{Worktree: dir, Gate: "verify"})
			if err != nil || !got.Passed || got.SideEffectsReverted != 0 {
				t.Fatalf("gate %+v %v", got, err)
			}
			if fixture.name == "cargo" {
				if _, err := os.Stat(filepath.Join(dir, "Cargo.lock")); !os.IsNotExist(err) || got.ByproductsCleaned != 1 {
					t.Fatal("generated lockfile escaped")
				}
				putGateFile(t, dir, "Cargo.lock", "version = 3\n\n[[package]]\nname = \"offline\"\nversion = \"0.1.0\"\n")
				got, err = kernel.VerifyGate(context.Background(), VerifyGateRequest{Worktree: dir, Gate: "verify"})
				if err != nil || !got.Passed || got.ByproductsCleaned != 0 {
					t.Fatalf("locked gate %+v %v", got, err)
				}
			}
		})
	}
}

func TestOfflineDiagnostics(t *testing.T) {
	snap := &wtSnapshot{files: map[string]fileState{}}
	for _, name := range []string{"src/lib.rs", "test_main.py", "a.test.js", "a.ts"} {
		snap.files[name] = fileState{exists: true, data: []byte("one\ntwo\n")}
	}
	for _, tc := range []struct {
		recipe, output, code, file string
		failures, errors           int
	}{
		{"cargo check", "error[E0308]: SENTINEL\n --> src/lib.rs:2:3\nerror[E0425]: missing\n --> src/lib.rs:1:2", "RUST_E0308", "src/lib.rs", 0, 2},
		{"cargo check", "error[E0425]: SENTINEL\n --> /private/src/lib.rs:2:3", "RUST_E0425", "", 0, 1},
		{"cargo test", "test result: FAILED. 2 passed; 3 failed; 0 ignored", "RUST_TEST_FAILED", "", 3, 0},
		{"python3 -m unittest", "FAIL: SENTINEL\n  File \"/work/test_main.py\", line 2, in test", "UNITTEST_FAILED", "test_main.py", 1, 0},
		{"python3 -m pytest", "test_main.py:2: SENTINEL\n1 failed in 0.01s", "PYTEST_FAILED", "test_main.py", 1, 0},
		{"node --test", "  location: '/work/a.test.js:2:1'\n# fail 1", "NODE_TEST_FAILED", "a.test.js", 1, 0},
		{"tsc --noEmit", "a.ts(2,1): error TS2322: SENTINEL", "TS2322", "a.ts", 0, 1},
	} {
		stdout, stderr := tc.output, ""
		if strings.Contains(tc.recipe, "unittest") {
			stdout, stderr = "", tc.output
		}
		got := gateDiagnostic("verify", strings.Fields(tc.recipe), "", snap, stdout, stderr)
		data, _ := json.Marshal(got)
		if !receipt.ValidDiagnostic(got) || got.RuleCode != tc.code || got.Path != tc.file || tc.file != "" && got.Line != 2 || got.FailedTests != tc.failures || got.ErrorCount != tc.errors || strings.Contains(string(data), "SENTINEL") || strings.Contains(string(data), "/private") {
			t.Fatal(tc.recipe, string(data))
		}
	}
}

func TestBatchCacheSameSnapshotOnly(t *testing.T) {
	dir := initDocRepo(t)
	kernel := New(repoTestConfig(dir), nil, nil)
	result := VerifyGateResult{Passed: true, Gate: "go_test"}
	cache := gateCache{"go_test": result}
	gate := packet.ExecutableGate{Command: "go_test"}
	got, err := kernel.contractGate(context.Background(), nil, cache, nil, gate)
	if err != nil || !got.Passed {
		t.Fatal("duplicate gate reran")
	}
	gate.TimeoutSeconds = 181
	if _, err := kernel.contractGate(context.Background(), nil, cache, nil, gate); err == nil {
		t.Fatal("reused gate bypassed custom policy")
	}
}
