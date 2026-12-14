package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestPresetFixedArguments(t *testing.T) {
	gates := GatesConfig{
		AllowedCommands: []string{"go", "pytest", "npm", "make"},
		Presets: map[string]string{
			"GoSelected": "go test -v -count=1 -timeout=30s -run TestAdd ./calc/...",
			"GoUnit":     "go test -short -run=TestSum ./pkg",
			"GoVet":      "go vet ./pkg/...",
			"PyUnit":     "pytest -q -k selected tests/test_sample.py::TestSum::test_sum",
			"PyAll":      "pytest --maxfail=1 tests/",
			"NpmUnit":    "npm run test:unit -- --ci --runInBand",
			"NpmTest":    "npm test",
			"MakeUnit":   "make test-unit",
		},
	}
	if err := gates.validate(); err != nil {
		t.Fatal(err)
	}
	for name, raw := range gates.Presets {
		got, err := gates.Recipe(name)
		if err != nil || !slices.Equal(got, strings.Split(raw, " ")) {
			t.Fatalf("preset %q: %v %v", name, got, err)
		}
		for _, input := range []string{raw, name + " --extra", name + "\n", " " + name} {
			if _, err := gates.Recipe(input); err == nil {
				t.Errorf("accepted untrusted command %q", input)
			}
		}
	}
	gates.AllowedCommands = nil
	if _, err := gates.Recipe("GoUnit"); err == nil {
		t.Fatal("deny-all ignored")
	}
}

func TestOfflineLanguageRecipes(t *testing.T) {
	gates := GatesConfig{AllowedCommands: []string{"cargo", "python3", "node", "tsc", "go"}, Presets: map[string]string{}}
	for _, recipe := range []string{"cargo check", "cargo test --offline -p sample-core --lib", "python3 -m pytest -q", "python3 -m unittest discover", "node --test", "tsc --noEmit", "go test -race ./..."} {
		gates.Presets["offline"] = recipe
		if err := gates.validate(); err != nil {
			t.Fatal(recipe, err)
		}
	}
	for _, recipe := range []string{"cargo run", "cargo test --config net.offline=false", "cargo check --manifest-path /tmp/a", "cargo test -p ../outside", "python3 -c print", "python3 -m pip", "python3 -m pytest -p arbitrary", "python3 -m unittest ../escape", "node --test --require=x", "tsc --outDir /tmp"} {
		gates.Presets["offline"] = recipe
		if _, err := gates.Recipe("offline"); err == nil {
			t.Fatal("unsafe recipe", recipe)
		}
	}
}

func TestScopedGateArguments(t *testing.T) {
	gates := GatesConfig{AllowedCommands: []string{"go", "node", "tsc"}, Presets: map[string]string{}}
	for _, recipe := range []string{
		"go test -gcflags=all=-l ./...", "go test -race -gcflags=-l ./pkg/...",
		"node --test test.mjs", "node --test ./tests/a.test.js test/b.test.cjs",
		"tsc --noEmit -p tsconfig.json", "tsc --noEmit --project ./web/tsconfig.build.json",
	} {
		gates.Presets["check"] = recipe
		got, err := gates.Recipe("check")
		if gates.validate() != nil || err != nil || !slices.Equal(got, strings.Fields(recipe)) {
			t.Fatalf("denied %q: %v", recipe, err)
		}
	}
	for _, recipe := range []string{
		"go vet -gcflags=-l ./...", "go test -gcflags=all=-N", "go test -gcflags=-l=4",
		"go test -gcflags=all=-l -exec tool", "go test -gcflags=-l;true",
		"node --test /tmp/a.js", "node --test a.js ../b.js", "node --test ./a/../b.js",
		"node --test ./a.js --require=bad", `node --test C:\tests\a.js`, "node --test tests/*.js",
		"tsc --noEmit -p", "tsc --noEmit -p /tsconfig.json", "tsc --noEmit -p web/../tsconfig.json",
		"tsc --noEmit --project ../tsconfig.build.json", "tsc --noEmit -p config.json",
		"tsc --noEmit -p tsconfig.json --watch", "tsc --noEmit -p tsconfig.json.js",
	} {
		gates.Presets["check"] = recipe
		if _, err := gates.Recipe("check"); err == nil || gates.validate() == nil {
			t.Fatalf("accepted %q", recipe)
		}
	}
}

func TestPresetRejectsUnsafeArguments(t *testing.T) {
	t.Setenv("SAFE_TEST_NAME", "TestAdd")
	for _, raw := range []string{
		"sh check", "python3 -m pytest", "/opt/bin/go test .", "./go test .", "env go test .",
		"go test ./...;true", "go test ./... | cat", "go test ./... && true", "go test ./...\n",
		"go test -run ${SAFE_TEST_NAME} .", "go test `pwd`", "go test ./... > file", "go test @args",
		"go test ../pkg", "go test /tmp", "go test ./a/../../pkg", "go test ./a.go", "go test ./p\\..\\q",
		"go test -exec runner .", "go test -toolexec=runner .", "go vet -vettool=runner ./...",
		"go test -args -test.run Example", "go test -timeout=181s ./...", "go test -run -exec ./...",
		"go test -coverprofile=../../other .", "go test -overlay=overlay.json", "go run .", "go env -w",
		"pytest -p custom", "pytest --basetemp=../out", "pytest -c other.ini", "pytest @args",
		"pytest -k 'custom or name'", "pytest ../test.py", "pytest /suite", "pytest tests/../other",
		"npm install", "npm exec -- cmd", "npm run build", "npm run test -- --require ./file",
		"npm test --script-shell=other", "npm test -- ../outside", "npm test -- --config=file",
		"make", "make all", "make test SHELL=foo", "make -f outside", "make --eval=foo",
		"make -C ../outside test", "make ../test", "make test clean", "make test\tother",
	} {
		cfg := GatesConfig{AllowedCommands: []string{"go", "pytest", "npm", "make"}, Presets: map[string]string{"check": raw}, ByproductGlobs: []string{}}
		payload, err := json.Marshal(map[string]any{"gates": cfg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseBytes(payload); err == nil {
			t.Errorf("accepted unsafe config %q", raw)
		}
		if _, err := cfg.Recipe("check"); err == nil {
			t.Errorf("runtime accepted %q", raw)
		}
	}
	for _, raw := range []string{
		`{"gates":{"allowed_commands":["go","go"]}}`,
		`{"gates":{"allowed_commands":["go"],"presets":{"test":"make test"}}}`,
		`{"gates":{"presets":{"go test .":"go test ."}}}`,
		`{"gates":{"python_home":"../python"}}`,
		`{"gates":{"pytest_packages":"/home/../packages"}}`,
		`{"gates":{"python_home":"/"}}`,
		`{"gates":{"tool_paths":{"git":"./git"}}}`,
		`{"gates":{"tool_paths":{"bwrap":"~/bin/bwrap"}}}`,
		`{"gates":{"tool_paths":{"bash":"/bin/bash"}}}`,
		`{"gates":{"tool_paths":{"go":"${HOME}/go"}}}`,
	} {
		if _, err := ParseBytes([]byte(raw)); err == nil {
			t.Errorf("accepted invalid policy %q", raw)
		}
	}
}
