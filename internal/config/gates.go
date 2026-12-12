package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

func trustedOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || stat.Uid == uint32(os.Geteuid())) && info.Mode().Perm()&0o022 == 0
}

func trustedToolDir(dir string) bool {
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || !trustedOwner(info) {
		return false
	}
	for parent := filepath.Dir(dir); parent != "/"; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil || info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return false
		}
	}
	return true
}

func (gates GatesConfig) ConfiguredTool(name string, roots []string) (string, error) {
	path, ok := gates.ToolPaths[name]
	if !ok {
		return "", nil
	}
	switch name {
	case "bwrap", "git", "go":
	default:
		return "", fmt.Errorf("gates.tool_paths: unsupported tool %q", name)
	}
	if !toolPath.MatchString(path) || filepath.Clean(path) != path || !filepath.IsAbs(path) {
		return "", fmt.Errorf("gates.tool_paths.%s: expected an absolute executable path", name)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || !trustedToolDir(filepath.Dir(path)) || !trustedToolDir(filepath.Dir(real)) {
		return "", fmt.Errorf("gates.tool_paths.%s: missing tool or untrusted directory", name)
	}
	info, err := os.Lstat(real)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || !trustedOwner(info) {
		return "", fmt.Errorf("gates.tool_paths.%s: expected a private executable owned by root or the service user", name)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("gates.tool_paths.%s: invalid parent", name)
	}
	for _, root := range roots {
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			resolved = root
		}
		for _, candidate := range []string{path, parent, real} {
			if strings.HasPrefix(candidate+"/", filepath.Clean(root)+"/") || strings.HasPrefix(candidate+"/", resolved+"/") {
				return "", fmt.Errorf("gates.tool_paths.%s: tool inside controlled workspace", name)
			}
		}
	}
	if name == "go" {
		sdk := filepath.Dir(filepath.Dir(real))
		if real != filepath.Join(sdk, "bin", "go") || !trustedToolDir(filepath.Join(sdk, "pkg", "tool")) {
			return "", errors.New("gates.tool_paths.go: use the Go SDK bin/go executable, wrappers are unsupported")
		}
	}
	return real, nil
}

var (
	presetName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	toolPath     = regexp.MustCompile(`^(/\.?[A-Za-z0-9_][A-Za-z0-9_.+-]*)+$`)
	goTarget     = regexp.MustCompile(`^\.(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*(?:/\.\.\.)?$`)
	testName     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,95}$`)
	pytestTarget = regexp.MustCompile(`^(?:\./)?(?:[A-Za-z0-9_][A-Za-z0-9_-]*/)*[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.py(?:::[A-Za-z_][A-Za-z0-9_]*){0,2})?/?$`)
	testTarget   = regexp.MustCompile(`^(?:test|check|lint|verify|unit|ci)(?:[-_:][A-Za-z0-9_]+)*$`)
	goTimeout    = regexp.MustCompile(`^-timeout=(?:[1-9]|[1-9][0-9]|1[0-7][0-9]|180)s$`)
)

func (gates GatesConfig) validate() error {
	for index, command := range gates.AllowedCommands {
		switch command {
		case "go", "pytest", "npm", "make":
		default:
			return fmt.Errorf("gates.allowed_commands: unsupported command %q", command)
		}
		if slices.Contains(gates.AllowedCommands[:index], command) {
			return fmt.Errorf("gates.allowed_commands: duplicate %q", command)
		}
	}
	for name, raw := range gates.Presets {
		argv, err := parseRecipe(name, raw)
		if err != nil {
			return fmt.Errorf("gates.presets[%q]: %w", name, err)
		}
		if len(gates.AllowedCommands) > 0 && !slices.Contains(gates.AllowedCommands, argv[0]) {
			return fmt.Errorf("gates.presets[%q]: command not enabled by allowed_commands", name)
		}
	}
	for _, path := range []string{gates.PythonHome, gates.PytestPackages} {
		if path != "" && (!toolPath.MatchString(path) || path != filepath.Clean(path)) {
			return errors.New("gates: expected canonical absolute Python runtime paths")
		}
	}
	return nil
}

func (gates GatesConfig) Recipe(name string) ([]string, error) {
	argv, err := parseRecipe(name, gates.Presets[name])
	if err != nil || !slices.Contains(gates.AllowedCommands, argv[0]) {
		return nil, errors.New("GATE_POLICY_DENIED: expected an enabled, safe preset")
	}
	return argv, nil
}

func parseRecipe(name, raw string) ([]string, error) {
	denied := errors.New("unsafe verification recipe")
	if !presetName.MatchString(name) || len(raw) > 1024 || strings.ContainsAny(raw, "\r\n\t") {
		return nil, denied
	}
	argv := strings.Split(raw, " ")
	if len(argv) > 32 || name == "go_test" && !strings.HasPrefix(raw, "go test") || name == "go_vet" && !strings.HasPrefix(raw, "go vet") {
		return nil, denied
	}
	args := argv[1:]
	switch argv[0] {
	case "go":
		if len(args) == 0 || (args[0] != "test" && args[0] != "vet") {
			return nil, denied
		}
		for index := 1; index < len(args); index++ {
			arg := args[index]
			if goTarget.MatchString(arg) && !strings.HasSuffix(arg, ".go") {
				continue
			}
			if args[0] != "test" {
				return nil, denied
			}
			switch {
			case arg == "-v", arg == "-short", arg == "-count=1", arg == "-failfast", goTimeout.MatchString(arg):
			case strings.HasPrefix(arg, "-run=") && testName.MatchString(arg[5:]):
			case arg == "-run" && index+1 < len(args) && testName.MatchString(args[index+1]):
				index++
			default:
				return nil, denied
			}
		}
	case "pytest":
		for index := 0; index < len(args); index++ {
			arg := args[index]
			switch {
			case arg == "-q", arg == "-v", arg == "-vv", arg == "-x", arg == "--maxfail=1", arg == "--disable-warnings", arg == "--tb=short":
			case arg == "-k" && index+1 < len(args) && testName.MatchString(args[index+1]):
				index++
			case arg == ".", pytestTarget.MatchString(arg):
			default:
				return nil, denied
			}
		}
	case "npm":
		switch {
		case len(args) > 0 && args[0] == "test":
			args = args[1:]
		case len(args) >= 2 && args[0] == "run" && testTarget.MatchString(args[1]):
			args = args[2:]
		default:
			return nil, denied
		}
		if len(args) > 0 {
			if len(args) < 2 || args[0] != "--" {
				return nil, denied
			}
			for _, arg := range args[1:] {
				switch arg {
				case "--runInBand", "--ci", "--silent", "--watch=false":
				default:
					return nil, denied
				}
			}
		}
	case "make":
		if len(args) != 1 || !testTarget.MatchString(args[0]) || strings.Contains(args[0], ":") {
			return nil, denied
		}
	default:
		return nil, denied
	}
	return argv, nil
}
