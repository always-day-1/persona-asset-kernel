package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeFakePythonVenv(t *testing.T, dir string, pyTarget string) {
	t.Helper()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pyPath := filepath.Join(binDir, "python3")
	if pyTarget == "" {
		if err := os.WriteFile(pyPath, []byte("#!/bin/sh\necho py-ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.Symlink(pyTarget, pyPath); err != nil {
			t.Fatal(err)
		}
	}
	cfg := "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.0\n"
	if err := os.WriteFile(filepath.Join(dir, "pyvenv.cfg"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeFakeBasePythonPrefix(t *testing.T, prefix string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(prefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	py := filepath.Join(prefix, "bin", "python3.12")
	if err := os.WriteFile(py, []byte("#!/bin/sh\necho custom-py\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return py
}

func TestPythonRuntimeResolvesLocalAndBasePrefixVenvs(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realBase, "workspace")}

	// 1. Unconfigured python_venv resolves to empty struct without error.
	if info, err := (GatesConfig{}).PythonRuntime(roots); err != nil || info != (PythonRuntimeInfo{}) {
		t.Fatalf("unconfigured PythonRuntime = (%+v, %v), want empty", info, err)
	}

	// 2. Self-contained venv (regular bin/python3 inside venvDir) needs no basePrefix.
	localVenv := filepath.Join(realBase, "local-venv")
	makeFakePythonVenv(t, localVenv, "")
	gates := GatesConfig{PythonVenv: localVenv}
	info, err := gates.PythonRuntime(roots)
	wantLocalPy := filepath.Join(localVenv, "bin", "python3")
	if err != nil || info.VenvDir != localVenv || info.BasePrefix != "" || info.RealPython != wantLocalPy {
		t.Fatalf("local venv: got (%+v, %v), want (%q, \"\", %q, nil)", info, err, localVenv, wantLocalPy)
	}
	if err := gates.ValidateRuntimes(roots); err != nil {
		t.Fatalf("ValidateRuntimes(local): %v", err)
	}

	// 3. Symlink venv pointing to a custom non-/usr base interpreter prefix with lib/python3*.
	customPrefix := filepath.Join(realBase, "opt-python-312")
	customPy := makeFakeBasePythonPrefix(t, customPrefix)
	linkedVenv := filepath.Join(realBase, "linked-venv")
	makeFakePythonVenv(t, linkedVenv, customPy)
	gates = GatesConfig{PythonVenv: linkedVenv}
	info, err = gates.PythonRuntime(roots)
	if err != nil || info.VenvDir != linkedVenv || info.BasePrefix != customPrefix || info.RealPython != customPy {
		t.Fatalf("linked venv: got (%+v, %v), want (%q, %q, %q, nil)", info, err, linkedVenv, customPrefix, customPy)
	}
	if err := gates.ValidateRuntimes(roots); err != nil {
		t.Fatalf("ValidateRuntimes(linked): %v", err)
	}

	// 4. Relative chained symlink inside venv/bin -> custom base interpreter.
	chainedVenv := filepath.Join(realBase, "chained-venv")
	if err := os.MkdirAll(filepath.Join(chainedVenv, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(customPy, filepath.Join(chainedVenv, "bin", "python3.12")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("python3.12", filepath.Join(chainedVenv, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	gates = GatesConfig{PythonVenv: chainedVenv}
	info, err = gates.PythonRuntime(roots)
	if err != nil || info.VenvDir != chainedVenv || info.BasePrefix != customPrefix || info.RealPython != customPy {
		t.Fatalf("chained venv: got (%+v, %v), want (%q, %q, %q, nil)", info, err, chainedVenv, customPrefix, customPy)
	}
}

func TestPythonVenvStrictYAMLAndTildeExpansion(t *testing.T) {
	home := t.TempDir()
	realHome, err := canonicalPath(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", realHome)
	venv := filepath.Join(realHome, "venvs", "offline")
	makeFakePythonVenv(t, venv, "")

	cfg, err := ParseBytes([]byte("version: 1\ngates:\n  python_venv: \"~/venvs/offline\"\n"))
	if err != nil {
		t.Fatalf("ParseBytes rejected valid gates.python_venv: %v", err)
	}
	if cfg.Gates.PythonVenv != venv {
		t.Fatalf("PythonVenv = %q, want %q", cfg.Gates.PythonVenv, venv)
	}

	// Strict YAML schema still rejects typos and null values.
	for _, bad := range []string{
		"version: 1\ngates:\n  python_venvs: \"~/venvs/offline\"\n",
		"version: 1\ngates:\n  python_venv: null\n",
	} {
		if _, err := ParseBytes([]byte(bad)); err == nil {
			t.Errorf("ParseBytes accepted invalid YAML: %q", bad)
		}
	}
}

func TestPythonRuntimeRejectsUnsafeConfigurations(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(realBase, "ControlledWorkspace")
	ctrlSub := filepath.Join(workspace, "sub")
	if err := os.MkdirAll(ctrlSub, 0o755); err != nil {
		t.Fatal(err)
	}

	// Valid external base Python prefix for symlink-hop & lexical-clean attack tests.
	goodPrefix := filepath.Join(realBase, "good-py")
	goodPy := makeFakeBasePythonPrefix(t, goodPrefix)

	// 1. Missing bin/python3
	missingPy := filepath.Join(realBase, "missing-py")
	if err := os.MkdirAll(filepath.Join(missingPy, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 2. Non-executable bin/python3
	nonExec := filepath.Join(realBase, "non-exec")
	makeFakePythonVenv(t, nonExec, "")
	if err := os.Chmod(filepath.Join(nonExec, "bin", "python3"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. World-writable and group-writable venvDir, world-writable bin/, world-writable pyvenv.cfg
	worldWritable := filepath.Join(realBase, "world-writable")
	makeFakePythonVenv(t, worldWritable, "")
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}
	groupWritable := filepath.Join(realBase, "group-writable")
	makeFakePythonVenv(t, groupWritable, "")
	if err := os.Chmod(groupWritable, 0o775); err != nil {
		t.Fatal(err)
	}
	writableBin := filepath.Join(realBase, "writable-bin")
	makeFakePythonVenv(t, writableBin, "")
	if err := os.Chmod(filepath.Join(writableBin, "bin"), 0o777); err != nil {
		t.Fatal(err)
	}
	writableCfg := filepath.Join(realBase, "writable-cfg")
	makeFakePythonVenv(t, writableCfg, "")
	if err := os.Chmod(filepath.Join(writableCfg, "pyvenv.cfg"), 0o666); err != nil {
		t.Fatal(err)
	}

	// 4. World-writable base interpreter directory
	writableBase := filepath.Join(realBase, "writable-base")
	writableBasePy := makeFakeBasePythonPrefix(t, writableBase)
	if err := os.Chmod(filepath.Join(writableBase, "bin"), 0o777); err != nil {
		t.Fatal(err)
	}
	venvWritableBase := filepath.Join(realBase, "venv-writable-base")
	makeFakePythonVenv(t, venvWritableBase, writableBasePy)

	// 5. Base interpreter prefix without Python 3 stdlib layout (generic lib/ only)
	genericPrefix := filepath.Join(realBase, "generic-prefix")
	if err := os.MkdirAll(filepath.Join(genericPrefix, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(genericPrefix, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	genericPy := filepath.Join(genericPrefix, "bin", "python3")
	if err := os.WriteFile(genericPy, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	venvGenericBase := filepath.Join(realBase, "venv-generic-base")
	makeFakePythonVenv(t, venvGenericBase, genericPy)

	// 6. Venv inside controlled_paths and gates.python_venv symlinked into controlled_paths
	insideCtrl := filepath.Join(workspace, "venv")
	makeFakePythonVenv(t, insideCtrl, "")
	venvSymlinkToCtrl := filepath.Join(realBase, "venv-symlink-ctrl")
	if err := os.Symlink(insideCtrl, venvSymlinkToCtrl); err != nil {
		t.Fatal(err)
	}

	// 7. Symlink bin/python3 pointing into controlled_paths
	ctrlPy := filepath.Join(workspace, "evil-py")
	if err := os.WriteFile(ctrlPy, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkToCtrl := filepath.Join(realBase, "link-to-ctrl")
	makeFakePythonVenv(t, linkToCtrl, ctrlPy)

	// 8. Intermediate symlink hop inside controlled_paths pointing out to goodPy
	ctrlHop := filepath.Join(workspace, "hop-py")
	if err := os.Symlink(goodPy, ctrlHop); err != nil {
		t.Fatal(err)
	}
	hopViaCtrl := filepath.Join(realBase, "hop-via-ctrl")
	makeFakePythonVenv(t, hopViaCtrl, ctrlHop)

	// 9. Lexical filepath.Clean bypass attempt: symlink/.. traverses controlled workspace
	//    via POSIX resolution before climbing back out to goodPy!
	escHop := filepath.Join(realBase, "esc-hop")
	if err := os.Symlink(ctrlSub, escHop); err != nil {
		t.Fatal(err)
	}
	// POSIX resolves esc-hop -> ControlledWorkspace/sub, then ../../good-py/bin/python3.12 -> realBase/good-py/bin/python3.12.
	// Lexical filepath.Clean would collapse esc-hop/.. before noticing ControlledWorkspace!
	lexicalBypassVenv := filepath.Join(realBase, "lexical-bypass")
	makeFakePythonVenv(t, lexicalBypassVenv, filepath.Join(escHop, "..", "..", "good-py", "bin", "python3.12"))

	// Relative variant inside venv: ../esc -> ControlledWorkspace/sub -> ../../good-py/bin/python3.12
	relBypassVenv := filepath.Join(realBase, "rel-bypass")
	if err := os.MkdirAll(filepath.Join(relBypassVenv, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ctrlSub, filepath.Join(relBypassVenv, "esc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../esc/../../good-py/bin/python3.12", filepath.Join(relBypassVenv, "bin", "python3")); err != nil {
		t.Fatal(err)
	}

	// 10. Dangling bin/python3 symlink
	danglingVenv := filepath.Join(realBase, "dangling-venv")
	makeFakePythonVenv(t, danglingVenv, filepath.Join(realBase, "does-not-exist", "python3"))

	// 11. Symlink bin/python3 pointing into sensitive .ssh and .claude directories
	sshDir := filepath.Join(realBase, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshPy := filepath.Join(sshDir, "python3")
	if err := os.WriteFile(sshPy, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkToSSH := filepath.Join(realBase, "link-to-ssh")
	makeFakePythonVenv(t, linkToSSH, sshPy)

	claudeBase := filepath.Join(realBase, ".claude")
	claudePy := makeFakeBasePythonPrefix(t, claudeBase)
	linkToClaude := filepath.Join(realBase, "link-to-claude")
	makeFakePythonVenv(t, linkToClaude, claudePy)

	// 12. Symlink pyvenv.cfg escaping to controlled workspace
	ctrlSecret := filepath.Join(workspace, "secret.txt")
	if err := os.WriteFile(ctrlSecret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkCfg := filepath.Join(realBase, "symlink-cfg")
	makeFakePythonVenv(t, symlinkCfg, "")
	if err := os.Remove(filepath.Join(symlinkCfg, "pyvenv.cfg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ctrlSecret, filepath.Join(symlinkCfg, "pyvenv.cfg")); err != nil {
		t.Fatal(err)
	}

	// 13. Oversized pyvenv.cfg (> 64 KiB)
	hugeCfg := filepath.Join(realBase, "huge-cfg")
	makeFakePythonVenv(t, hugeCfg, "")
	if err := os.WriteFile(filepath.Join(hugeCfg, "pyvenv.cfg"), []byte(strings.Repeat("a", 65<<10)), 0o644); err != nil {
		t.Fatal(err)
	}

	// 14. Symlink bin directory escaping to controlled workspace
	ctrlBin := filepath.Join(workspace, "bin")
	if err := os.MkdirAll(ctrlBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrlBin, "python3"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symlinkBin := filepath.Join(realBase, "symlink-bin")
	if err := os.MkdirAll(symlinkBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ctrlBin, filepath.Join(symlinkBin, "bin")); err != nil {
		t.Fatal(err)
	}

	// 15. Cyclic bin/python3 symlink
	cyclicVenv := filepath.Join(realBase, "cyclic-venv")
	if err := os.MkdirAll(filepath.Join(cyclicVenv, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("python3-b", filepath.Join(cyclicVenv, "bin", "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("python3", filepath.Join(cyclicVenv, "bin", "python3-b")); err != nil {
		t.Fatal(err)
	}

	// 16. Venv inside sensitive .ssh, .config/pip, and .cache/pip directories
	sshVenv := filepath.Join(sshDir, "venv")
	makeFakePythonVenv(t, sshVenv, "")
	pipCfgVenv := filepath.Join(realBase, ".config", "pip", "venv")
	makeFakePythonVenv(t, pipCfgVenv, "")
	pipCacheVenv := filepath.Join(realBase, ".cache", "pip", "venv")
	makeFakePythonVenv(t, pipCacheVenv, "")

	// 17. Venv nested inside its own base interpreter prefix -> must reject explicitly!
	nestedBase := filepath.Join(realBase, "nested-base")
	nestedPy := makeFakeBasePythonPrefix(t, nestedBase)
	nestedVenv := filepath.Join(nestedBase, "myvenv")
	makeFakePythonVenv(t, nestedVenv, nestedPy)

	cases := map[string]GatesConfig{
		"missing bin/python3":             {PythonVenv: missingPy},
		"non-executable bin/python3":      {PythonVenv: nonExec},
		"world-writable venv":             {PythonVenv: worldWritable},
		"group-writable venv":             {PythonVenv: groupWritable},
		"world-writable bin dir":          {PythonVenv: writableBin},
		"world-writable pyvenv.cfg":       {PythonVenv: writableCfg},
		"world-writable base dir":         {PythonVenv: venvWritableBase},
		"generic non-python base prefix":  {PythonVenv: venvGenericBase},
		"venv inside controlled_paths":    {PythonVenv: insideCtrl},
		"venv symlinked to ctrl":          {PythonVenv: venvSymlinkToCtrl},
		"bin/python3 symlink to ctrl":     {PythonVenv: linkToCtrl},
		"bin/python3 hop via ctrl":        {PythonVenv: hopViaCtrl},
		"lexical clean bypass (abs)":      {PythonVenv: lexicalBypassVenv},
		"lexical clean bypass (rel)":      {PythonVenv: relBypassVenv},
		"dangling bin/python3 symlink":    {PythonVenv: danglingVenv},
		"bin/python3 symlink to .ssh":     {PythonVenv: linkToSSH},
		"bin/python3 symlink to .claude":  {PythonVenv: linkToClaude},
		"pyvenv.cfg symlink escape":       {PythonVenv: symlinkCfg},
		"pyvenv.cfg exceeds 64 KiB":       {PythonVenv: hugeCfg},
		"bin dir symlink escape":          {PythonVenv: symlinkBin},
		"cyclic bin/python3 symlink":      {PythonVenv: cyclicVenv},
		"venv inside sensitive .ssh dir":  {PythonVenv: sshVenv},
		"venv inside .config/pip":         {PythonVenv: pipCfgVenv},
		"venv inside .cache/pip":          {PythonVenv: pipCacheVenv},
		"venv nested inside base prefix":  {PythonVenv: nestedVenv},
		"whitespace-only python_venv":     {PythonVenv: "   "},
		"relative path":                   {PythonVenv: "venv"},
		"root directory":                  {PythonVenv: "/"},
	}

	roots := []string{workspace}
	for name, gates := range cases {
		if info, err := gates.PythonRuntime(roots); err == nil {
			t.Errorf("%s: PythonRuntime accepted %+v", name, info)
		}
		if err := gates.ValidateRuntimes(roots); err == nil {
			t.Errorf("%s: ValidateRuntimes accepted", name)
		}
	}

	// Verify nested-inside-base-prefix emits explicit error message.
	if _, err := (GatesConfig{PythonVenv: nestedVenv}).PythonRuntime(roots); err == nil || !strings.Contains(err.Error(), "outside base interpreter prefix") {
		t.Fatalf("nested venv error = %v, want message mentioning outside base interpreter prefix", err)
	}

	// 18. On case-insensitive Darwin APFS, mixed-case controlled root must still block overlap.
	if runtime.GOOS == "darwin" {
		lowerWorkspace := filepath.Join(realBase, "controlledworkspace")
		if _, err := os.Stat(lowerWorkspace); err == nil {
			gates := GatesConfig{PythonVenv: insideCtrl}
			if _, err := gates.PythonRuntime([]string{lowerWorkspace}); err == nil {
				t.Errorf("APFS mixed-case controlled root failed to block insideCtrl venv")
			}
		}
	}
}

func TestPythonRuntimeRejectsBroadHomeContainerBasePrefixes(t *testing.T) {
	home := t.TempDir()
	realHome, err := canonicalPath(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", realHome)

	venvBase := t.TempDir()
	realVenvBase, err := canonicalPath(venvBase)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realVenvBase, "workspace")}

	broadContainers := []struct {
		name string
		dir  string
	}{
		{"HOME", realHome},
		{"HOME/.local", filepath.Join(realHome, ".local")},
		{"HOME/.config", filepath.Join(realHome, ".config")},
		{"HOME/.cache", filepath.Join(realHome, ".cache")},
		{"HOME/.claude", filepath.Join(realHome, ".claude")},
	}
	for _, tc := range broadContainers {
		t.Run(tc.name, func(t *testing.T) {
			py := makeFakeBasePythonPrefix(t, tc.dir)
			venv := filepath.Join(realVenvBase, "venv-"+strings.ReplaceAll(tc.name, "/", "_"))
			makeFakePythonVenv(t, venv, py)
			if info, err := (GatesConfig{PythonVenv: venv}).PythonRuntime(roots); err == nil {
				t.Fatalf("basePrefix landing on %s (%q) was accepted: %+v", tc.name, tc.dir, info)
			}
		})
	}
}

func TestPythonRuntimeCopiesVenvAndPyvenvCfgHomeValidation(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(realBase, "workspace")
	if err := os.MkdirAll(filepath.Join(workspace, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	roots := []string{workspace}

	// 1. Valid `--copies` venv (regular file bin/python3 inside venvDir) with
	//    pyvenv.cfg `home = <customPrefix>/bin` derives basePrefix = customPrefix.
	customPrefix := filepath.Join(realBase, "custom-py-312")
	_ = makeFakeBasePythonPrefix(t, customPrefix)
	copiesVenv := filepath.Join(realBase, "copies-venv")
	makeFakePythonVenv(t, copiesVenv, "")
	if err := os.WriteFile(filepath.Join(copiesVenv, "pyvenv.cfg"), []byte("home = "+filepath.Join(customPrefix, "bin")+"\ninclude-system-site-packages = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := (GatesConfig{PythonVenv: copiesVenv}).PythonRuntime(roots)
	if err != nil {
		t.Fatalf("valid --copies venv failed: %v", err)
	}
	if info.VenvDir != copiesVenv || info.BasePrefix != customPrefix || info.RealPython != filepath.Join(copiesVenv, "bin", "python3") {
		t.Fatalf("valid --copies venv got %+v, want venv=%q base=%q", info, copiesVenv, customPrefix)
	}

	// 2. `--copies` venv with shim bin dir in `home` whose python3 symlinks to customPrefix.
	shimDir := filepath.Join(realBase, "shim-bin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(customPrefix, "bin", "python3.12"), filepath.Join(shimDir, "python3")); err != nil {
		t.Fatal(err)
	}
	shimCopiesVenv := filepath.Join(realBase, "shim-copies-venv")
	makeFakePythonVenv(t, shimCopiesVenv, "")
	if err := os.WriteFile(filepath.Join(shimCopiesVenv, "pyvenv.cfg"), []byte("home = "+shimDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err = (GatesConfig{PythonVenv: shimCopiesVenv}).PythonRuntime(roots)
	if err != nil || info.BasePrefix != customPrefix {
		t.Fatalf("shim --copies venv got (%+v, %v), want base=%q", info, err, customPrefix)
	}

	// 3. Symlink venv whose bin/python3 prefix disagrees with pyvenv.cfg home fails closed.
	otherPrefix := filepath.Join(realBase, "other-py-311")
	otherPy := makeFakeBasePythonPrefix(t, otherPrefix)
	mismatchVenv := filepath.Join(realBase, "mismatch-venv")
	makeFakePythonVenv(t, mismatchVenv, otherPy)
	if err := os.WriteFile(filepath.Join(mismatchVenv, "pyvenv.cfg"), []byte("home = "+filepath.Join(customPrefix, "bin")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := (GatesConfig{PythonVenv: mismatchVenv}).PythonRuntime(roots); err == nil {
		t.Fatalf("mismatched pyvenv.cfg home was accepted: %+v", got)
	}

	// 4. Malicious pyvenv.cfg home pointing to controlled workspace or ~/.ssh fails closed.
	sshDir := filepath.Join(realBase, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badHomes := map[string]string{
		"controlled workspace":   "home = " + filepath.Join(workspace, "bin") + "\n",
		"sensitive .ssh dir":     "home = " + sshDir + "\n",
		"relative home":          "home = ../custom-py-312/bin\n",
		"empty home":             "home =   \n",
		"duplicate home":         "home = /usr/bin\nhome = " + filepath.Join(customPrefix, "bin") + "\n",
		"nonexistent home":       "home = " + filepath.Join(realBase, "missing", "bin") + "\n",
		"nested venv under home": "",
	}
	for name, cfgBody := range badHomes {
		if name == "nested venv under home" {
			nestedCopies := filepath.Join(customPrefix, "nested-copies")
			makeFakePythonVenv(t, nestedCopies, "")
			if err := os.WriteFile(filepath.Join(nestedCopies, "pyvenv.cfg"), []byte("home = "+filepath.Join(customPrefix, "bin")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if got, err := (GatesConfig{PythonVenv: nestedCopies}).PythonRuntime(roots); err == nil {
				t.Fatalf("%s was accepted: %+v", name, got)
			}
			continue
		}
		badVenv := filepath.Join(realBase, "bad-home-"+strings.ReplaceAll(name, " ", "-"))
		makeFakePythonVenv(t, badVenv, "")
		if err := os.WriteFile(filepath.Join(badVenv, "pyvenv.cfg"), []byte(cfgBody), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := (GatesConfig{PythonVenv: badVenv}).PythonRuntime(roots); err == nil {
			t.Fatalf("malicious pyvenv.cfg (%s) was accepted: %+v", name, got)
		}
	}
}

func TestSensitiveHomeSubpathsSSOT(t *testing.T) {
	subpaths := SensitiveHomeSubpaths()
	if len(subpaths) == 0 {
		t.Fatal("SensitiveHomeSubpaths returned empty slice")
	}
	// Mutating the returned copy must not corrupt the package SSOT.
	orig0 := subpaths[0]
	subpaths[0] = "MUTATED_SENTINEL"
	if got := SensitiveHomeSubpaths()[0]; got != orig0 {
		t.Fatalf("SensitiveHomeSubpaths did not return a defensive copy: got %q, want %q", got, orig0)
	}
	subpaths = SensitiveHomeSubpaths()
	for _, sub := range subpaths {
		direct := filepath.Join("/home/tester", filepath.FromSlash(sub))
		if !isSensitiveCredentialPath(direct) {
			t.Errorf("isSensitiveCredentialPath(%q) = false for SensitiveHomeSubpaths entry %q", direct, sub)
		}
		nested := filepath.Join(direct, "nested", "secret.conf")
		if !isSensitiveCredentialPath(nested) {
			t.Errorf("isSensitiveCredentialPath(%q) = false for nested SensitiveHomeSubpaths entry %q", nested, sub)
		}
		if runtime.GOOS == "darwin" {
			upper := filepath.Join("/Users/tester", filepath.FromSlash(strings.ToUpper(sub)), "secret")
			if !isSensitiveCredentialPath(upper) {
				t.Errorf("Darwin case-insensitive check failed for %q (entry %q)", upper, sub)
			}
		}
	}
	// Benign sibling names sharing a prefix must not false-positive.
	for _, benign := range []string{
		"/home/tester/.ssh-public/venv",
		"/home/tester/.config/pipx/venvs/demo",
		"/opt/venvs/project-offline",
	} {
		if isSensitiveCredentialPath(benign) {
			t.Errorf("isSensitiveCredentialPath(%q) false-positived on benign path", benign)
		}
	}
}

func TestResolveTrustedPathRejectsTrailingDotDotIntoStickyDir(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	sticky := filepath.Join(realBase, "sticky_1777")
	if err := os.Mkdir(sticky, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sticky, 0o755) })
	sub := filepath.Join(sticky, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sub, "link")
	if err := os.Symlink("..", link); err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realBase, "workspace")}
	if got, err := resolveTrustedPathComponentByComponent(link, roots); err == nil {
		t.Fatalf("resolveTrustedPathComponentByComponent(%q) accepted sticky world-writable dir %q via trailing '..'", link, got)
	}
	if got, err := resolveTrustedPathComponentByComponent(sticky, roots); err == nil {
		t.Fatalf("resolveTrustedPathComponentByComponent(%q) directly accepted sticky world-writable dir %q", sticky, got)
	}
}

func TestPythonBasePrefixFrameworkBundleLayout(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realBase, "workspace")}

	// 1. macOS Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python
	//    is 4 hops below Versions/3.12 and must resolve cleanly to Versions/3.12.
	fwVersion := filepath.Join(realBase, "Python.framework", "Versions", "3.12")
	fwMacOS := filepath.Join(fwVersion, "Resources", "Python.app", "Contents", "MacOS")
	if err := os.MkdirAll(fwMacOS, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fwVersion, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	fwPy := filepath.Join(fwMacOS, "Python")
	if err := os.WriteFile(fwPy, []byte("#!/bin/sh\necho fw-py\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fwVenv := filepath.Join(realBase, "fw-venv")
	makeFakePythonVenv(t, fwVenv, fwPy)
	if err := os.WriteFile(filepath.Join(fwVenv, "pyvenv.cfg"), []byte("home = "+fwMacOS+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := (GatesConfig{PythonVenv: fwVenv}).PythonRuntime(roots)
	if err != nil {
		t.Fatalf("Python.framework app bundle layout rejected: %v", err)
	}
	if info.BasePrefix != fwVersion || info.RealPython != fwPy {
		t.Fatalf("Python.framework bundle got %+v, want basePrefix=%q realPy=%q", info, fwVersion, fwPy)
	}

	// 2. Non-framework 4-hop deep layout MUST still fail (2-hop cap everywhere else).
	deepPrefix := filepath.Join(realBase, "deep-non-fw")
	deepBin := filepath.Join(deepPrefix, "a", "b", "c", "bin")
	if err := os.MkdirAll(deepBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(deepPrefix, "lib", "python3.12"), 0o755); err != nil {
		t.Fatal(err)
	}
	deepPy := filepath.Join(deepBin, "python3")
	if err := os.WriteFile(deepPy, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	deepVenv := filepath.Join(realBase, "deep-venv")
	makeFakePythonVenv(t, deepVenv, deepPy)
	if got, err := (GatesConfig{PythonVenv: deepVenv}).PythonRuntime(roots); err == nil {
		t.Fatalf("non-framework 4-hop layout unexpectedly accepted: %+v", got)
	}
}

func TestPythonRuntimeVersionedOnlyCopiesShimAndEmptyRoots(t *testing.T) {
	base := t.TempDir()
	realBase, err := canonicalPath(base)
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{filepath.Join(realBase, "workspace")}

	// Simulate Homebrew Cellar layout:
	//   <cellar>/bin/python3.11 -> ../Frameworks/Python.framework/Versions/3.11/bin/python3.11
	//   (NO unversioned python3 in <cellar>/bin, only lib/pkgconfig under <cellar>/lib)
	//   <cellar>/Frameworks/Python.framework/Versions/3.11/bin/python3.11 -> ../Resources/Python.app/Contents/MacOS/Python
	//   <cellar>/Frameworks/Python.framework/Versions/3.11/lib/python3.11/
	cellar := filepath.Join(realBase, "cellar", "python-3.11", "3.11.15")
	cellarBin := filepath.Join(cellar, "bin")
	fwVersion := filepath.Join(cellar, "Frameworks", "Python.framework", "Versions", "3.11")
	fwBin := filepath.Join(fwVersion, "bin")
	fwMacOS := filepath.Join(fwVersion, "Resources", "Python.app", "Contents", "MacOS")
	for _, d := range []string{
		cellarBin,
		filepath.Join(cellar, "lib", "pkgconfig"),
		fwBin,
		fwMacOS,
		filepath.Join(fwVersion, "lib", "python3.11"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fwPy := filepath.Join(fwMacOS, "Python")
	if err := os.WriteFile(fwPy, []byte("#!/bin/sh\necho hb-py\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Resources/Python.app/Contents/MacOS/Python", filepath.Join(fwBin, "python3.11")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Frameworks/Python.framework/Versions/3.11/bin/python3.11", filepath.Join(cellarBin, "python3.11")); err != nil {
		t.Fatal(err)
	}

	// 1. stdlib venv --copies with `version = 3.11.15` in pyvenv.cfg
	t.Run("stdlib_version_copies", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-hb-version")
		makeFakePythonVenv(t, venvDir, "")
		cfgText := "home = " + cellarBin + "\ninclude-system-site-packages = false\nversion = 3.11.15\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("versioned-only Homebrew --copies venv rejected: %v", err)
		}
		if info.BasePrefix != fwVersion {
			t.Fatalf("BasePrefix = %q, want %q", info.BasePrefix, fwVersion)
		}
	})

	// 2. PyPA virtualenv --copies with `version_info = 3.11.15.final.0`
	t.Run("virtualenv_version_info_copies", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-hb-version-info")
		makeFakePythonVenv(t, venvDir, "")
		cfgText := "home = " + cellarBin + "\nversion_info = 3.11.15.final.0\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("version_info --copies venv rejected: %v", err)
		}
		if info.BasePrefix != fwVersion {
			t.Fatalf("BasePrefix = %q, want %q", info.BasePrefix, fwVersion)
		}
	})

	// 3. Minimal pyvenv.cfg without version key falls back to sibling venv/bin/python3.11
	t.Run("sibling_minor_binary_fallback", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-hb-sibling")
		makeFakePythonVenv(t, venvDir, "")
		if err := os.WriteFile(filepath.Join(venvDir, "bin", "python3.11"), []byte("#!/bin/sh\necho copy\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte("home = "+cellarBin+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("sibling python3.11 fallback --copies venv rejected: %v", err)
		}
		if info.BasePrefix != fwVersion {
			t.Fatalf("BasePrefix = %q, want %q", info.BasePrefix, fwVersion)
		}
	})

	// 4. Empty controlled_paths (roots == nil) must short-circuit insideAnyRoot
	//    without failing on unreadable/non-existent paths.
	t.Run("empty_roots_short_circuit", func(t *testing.T) {
		if insideAnyRoot("/nonexistent-path-should-not-stat", nil) {
			t.Fatal("insideAnyRoot must return false when roots is empty")
		}
		venvDir := filepath.Join(realBase, "venv-empty-roots")
		makeFakePythonVenv(t, venvDir, "")
		cfgText := "home = " + cellarBin + "\nversion = 3.11.15\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(nil)
		if err != nil {
			t.Fatalf("PythonRuntime(nil) rejected valid venv: %v", err)
		}
		if info.BasePrefix != fwVersion {
			t.Fatalf("BasePrefix = %q, want %q", info.BasePrefix, fwVersion)
		}
	})

	// 5. Dual-layer lib/python3.14 layout (e.g. Homebrew Python 3.14.x): both the
	//    outer Cellar version root AND the inner Frameworks/Python.framework/Versions/3.14
	//    directory contain lib/python3.14, while sys.base_prefix is the inner framework.
	//    Default symlink mode (both python3.14 and python3 entries) and --copies must
	//    derive the inner framework prefix, while genuine home/interpreter mismatches
	//    and poisoned home interpreters remain fail-closed.
	cellar314 := filepath.Join(realBase, "cellar", "python-3.14", "3.14.7")
	cellar314Bin := filepath.Join(cellar314, "bin")
	cellar314LibexecBin := filepath.Join(cellar314, "libexec", "bin")
	fwVersion314 := filepath.Join(cellar314, "Frameworks", "Python.framework", "Versions", "3.14")
	fwBin314 := filepath.Join(fwVersion314, "bin")
	fwMacOS314 := filepath.Join(fwVersion314, "Resources", "Python.app", "Contents", "MacOS")
	for _, d := range []string{
		cellar314Bin,
		cellar314LibexecBin,
		filepath.Join(cellar314, "lib", "python3.14", "site-packages"),
		fwBin314,
		fwMacOS314,
		filepath.Join(fwVersion314, "lib", "python3.14"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fwPy314 := filepath.Join(fwMacOS314, "Python")
	if err := os.WriteFile(fwPy314, []byte("#!/bin/sh\necho hb-py314\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Resources/Python.app/Contents/MacOS/Python", filepath.Join(fwBin314, "python3.14")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Frameworks/Python.framework/Versions/3.14/bin/python3.14", filepath.Join(cellar314Bin, "python3.14")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Frameworks/Python.framework/Versions/3.14/bin/python3.14", filepath.Join(cellar314Bin, "python3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../Frameworks/Python.framework/Versions/3.14/bin/python3.14", filepath.Join(cellar314LibexecBin, "python3")); err != nil {
		t.Fatal(err)
	}

	t.Run("dual_lib_default_symlink_python314", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-dual-lib-link-314")
		if err := os.MkdirAll(filepath.Join(venvDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(cellar314Bin, "python3.14"), filepath.Join(venvDir, "bin", "python3.14")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("python3.14", filepath.Join(venvDir, "bin", "python3")); err != nil {
			t.Fatal(err)
		}
		cfgText := "home = " + cellar314Bin + "\ninclude-system-site-packages = false\nversion = 3.14.7\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("dual-lib default symlink (python3.14) rejected: %v", err)
		}
		if info.BasePrefix != fwVersion314 || info.RealPython != fwPy314 {
			t.Fatalf("got %+v, want BasePrefix=%q RealPython=%q", info, fwVersion314, fwPy314)
		}
	})

	t.Run("dual_lib_default_symlink_python3_entry", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-dual-lib-link-py3")
		makeFakePythonVenv(t, venvDir, filepath.Join(cellar314LibexecBin, "python3"))
		cfgText := "home = " + cellar314LibexecBin + "\ninclude-system-site-packages = false\nversion = 3.14.7\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("dual-lib default symlink (libexec/bin/python3) rejected: %v", err)
		}
		if info.BasePrefix != fwVersion314 || info.RealPython != fwPy314 {
			t.Fatalf("got %+v, want BasePrefix=%q RealPython=%q", info, fwVersion314, fwPy314)
		}
	})

	t.Run("dual_lib_direct_framework_bin_symlink", func(t *testing.T) {
		// Also cover Homebrew's direct framework launcher binary layout where
		// Frameworks/Python.framework/Versions/3.14/bin/python3.14 is a regular
		// executable (1 hop below Versions/3.14) while outer Cellar also has lib/python3.14.
		directCellar := filepath.Join(realBase, "cellar", "python-direct-3.14", "3.14.7")
		directBin := filepath.Join(directCellar, "bin")
		directFwVer := filepath.Join(directCellar, "Frameworks", "Python.framework", "Versions", "3.14")
		directFwBin := filepath.Join(directFwVer, "bin")
		for _, d := range []string{
			directBin,
			filepath.Join(directCellar, "lib", "python3.14", "site-packages"),
			directFwBin,
			filepath.Join(directFwVer, "lib", "python3.14"),
		} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		directFwPy := filepath.Join(directFwBin, "python3.14")
		if err := os.WriteFile(directFwPy, []byte("#!/bin/sh\necho hb-direct-314\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../Frameworks/Python.framework/Versions/3.14/bin/python3.14", filepath.Join(directBin, "python3.14")); err != nil {
			t.Fatal(err)
		}
		venvDir := filepath.Join(realBase, "venv-dual-lib-direct-314")
		makeFakePythonVenv(t, venvDir, filepath.Join(directBin, "python3.14"))
		cfgText := "home = " + directBin + "\ninclude-system-site-packages = false\nversion = 3.14.7\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("dual-lib direct framework bin symlink rejected: %v", err)
		}
		if info.BasePrefix != directFwVer || info.RealPython != directFwPy {
			t.Fatalf("got %+v, want BasePrefix=%q RealPython=%q", info, directFwVer, directFwPy)
		}
	})

	t.Run("dual_lib_copies_control", func(t *testing.T) {
		venvDir := filepath.Join(realBase, "venv-dual-lib-copies")
		makeFakePythonVenv(t, venvDir, "")
		cfgText := "home = " + cellar314Bin + "\ninclude-system-site-packages = false\nversion = 3.14.7\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		info, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots)
		if err != nil {
			t.Fatalf("dual-lib --copies control rejected: %v", err)
		}
		if info.BasePrefix != fwVersion314 {
			t.Fatalf("BasePrefix = %q, want %q", info.BasePrefix, fwVersion314)
		}
	})

	t.Run("dual_lib_genuine_mismatch_still_rejected", func(t *testing.T) {
		// bin/python3 points to 3.11 framework while pyvenv.cfg home points to 3.14 Cellar.
		venvDir := filepath.Join(realBase, "venv-dual-lib-mismatch")
		makeFakePythonVenv(t, venvDir, filepath.Join(cellarBin, "python3.11"))
		cfgText := "home = " + cellar314Bin + "\ninclude-system-site-packages = false\nversion = 3.14.7\n"
		if err := os.WriteFile(filepath.Join(venvDir, "pyvenv.cfg"), []byte(cfgText), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := (GatesConfig{PythonVenv: venvDir}).PythonRuntime(roots); err == nil {
			t.Fatalf("genuine dual-lib home mismatch unexpectedly accepted: %+v", got)
		} else if !strings.Contains(err.Error(), "disagrees") {
			t.Fatalf("unexpected mismatch error: %v", err)
		}

		// Poisoned candidate interpreter inside a dual-lib home must fail closed
		// rather than falling back to outer lib/python3.14 directory derivation.
		poisonCellar := filepath.Join(realBase, "cellar", "poison-3.14", "3.14.7")
		poisonBin := filepath.Join(poisonCellar, "bin")
		if err := os.MkdirAll(poisonBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(poisonCellar, "lib", "python3.14"), 0o755); err != nil {
			t.Fatal(err)
		}
		evilPy := filepath.Join(roots[0], "evil-py")
		if err := os.MkdirAll(roots[0], 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(evilPy, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(evilPy, filepath.Join(poisonBin, "python3.14")); err != nil {
			t.Fatal(err)
		}
		poisonVenv := filepath.Join(realBase, "venv-dual-lib-poison")
		makeFakePythonVenv(t, poisonVenv, "")
		if err := os.WriteFile(filepath.Join(poisonVenv, "pyvenv.cfg"), []byte("home = "+poisonBin+"\nversion = 3.14.7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := (GatesConfig{PythonVenv: poisonVenv}).PythonRuntime(roots); err == nil {
			t.Fatalf("poisoned dual-lib home interpreter unexpectedly accepted: %+v", got)
		}
	})
}
