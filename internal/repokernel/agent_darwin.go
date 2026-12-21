//go:build darwin

package repokernel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

type sbPathMap struct {
	virtual string
	real    string
	isDir   bool
}

func resolveRealPath(p string) (string, bool, error) {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\r\n") {
		return "", false, errScope
	}
	real, err := canonicalPath(p)
	if err != nil {
		return "", false, err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", false, err
	}
	return real, info.IsDir(), nil
}

func sbQuote(p string) (string, error) {
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", errors.New("SANDBOX_FAILED: invalid path for Seatbelt profile")
	}
	esc := strings.ReplaceAll(p, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return `"` + esc + `"`, nil
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func translateVirtualPath(val string, mappings []sbPathMap) string {
	for _, m := range mappings {
		if val == m.virtual {
			return m.real
		}
		if strings.HasPrefix(val, m.virtual+"/") {
			return filepath.Join(m.real, strings.TrimPrefix(val, m.virtual+"/"))
		}
	}
	// Also handle --flag=/virtual/path syntax.
	if strings.HasPrefix(val, "-") {
		if flag, rhs, ok := strings.Cut(val, "="); ok && strings.HasPrefix(rhs, "/") {
			translated := translateVirtualPath(rhs, mappings)
			if translated != rhs {
				return flag + "=" + translated
			}
		}
	}
	return val
}

func translateEnvEntry(entry string, mappings []sbPathMap) string {
	key, val, ok := strings.Cut(entry, "=")
	if !ok {
		return entry
	}
	return key + "=" + translateVirtualPath(val, mappings)
}

func parseLoopbackHTTPPort(rawURL string) int {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "http" {
		return 0
	}
	host := u.Hostname()
	if host != "127.0.0.1" {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// agentLauncherWithMode builds a file-default-deny macOS Seatbelt
// (sandbox-exec) sandbox for an L2 worker: the host network is open (TCP/UDP,
// DNS, TLS trust) while Unix sockets stay closed outside the session scratch,
// so kernel control sockets cannot be reached; a minimal mach-lookup
// allowlist, narrowed system read paths, no host HOME or unrelated controlled
// trees, rename-protected read-only overlays, and writes restricted strictly
// to the work copy (when writable) and explicit writable scratch mounts.
func (k *Kernel) agentLauncherWithMode(work, workdir string, readOnly bool) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
		env = append([]string(nil), env...)
		launcher, err := k.executable("sandbox-exec")
		if err != nil {
			return nil, err
		}
		realWork, err := canonicalDir(work)
		if err != nil {
			return nil, err
		}

		// Build virtual -> real path mappings (longest virtual prefix first).
		mappings := []sbPathMap{{virtual: "/work", real: realWork, isDir: true}}
		var (
			readDirs              []string
			readFiles             []string
			writeDirs             []string
			writeFiles            []string
			roOverlays            []sbPathMap
			sandboxTmp            string
			relaySocket           string
			verifiedCLIBinary     string
			verifiedAgentSettings string
			hasBrowser            bool
			denySensitiveFiles    []string
			denyWriteDirs         []string
			pythonVenvPath        string
		)
		if !readOnly {
			writeDirs = append(writeDirs, realWork)
		}

		for _, m := range mounts {
			realSrc, isDir, rerr := resolveRealPath(m.Source)
			if rerr != nil {
				return nil, fmt.Errorf("SANDBOX_FAILED: mount %s unavailable: %w", m.Target, rerr)
			}
			mappings = append(mappings, sbPathMap{virtual: m.Target, real: realSrc, isDir: isDir})
			if isDir {
				readDirs = append(readDirs, realSrc)
				if m.Writable {
					writeDirs = append(writeDirs, realSrc)
				}
			} else {
				readFiles = append(readFiles, realSrc)
				if m.Writable {
					writeFiles = append(writeFiles, realSrc)
				}
				if m.Target == llm.AgentCLITarget && !m.Writable {
					if info, serr := os.Lstat(realSrc); serr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
						verifiedCLIBinary = realSrc
					}
				}
				if m.Target == llm.AgentSettingsTarget && !m.Writable {
					if info, serr := os.Lstat(realSrc); serr == nil && info.Mode().IsRegular() {
						verifiedAgentSettings = realSrc
					}
				}
			}
			if m.Target == "/tmp" && m.Writable && isDir {
				sandboxTmp = realSrc
			}
			if m.Target == "/run/agent" && isDir {
				relaySocket = filepath.Join(realSrc, "llm.sock")
			}
			if strings.HasPrefix(m.Target, "/work/") && !m.Writable {
				roOverlays = append(roOverlays, sbPathMap{virtual: m.Target, real: realSrc, isDir: isDir})
			}
		}

		// Resolve trusted toolchains (read-only) just like Linux bwrap.
		var pathDirs []string
		if sdk, err := k.goSDK(realWork, workdir); err == nil && k.runtimeDir(sdk) == nil {
			readDirs = append(readDirs, sdk)
			pathDirs = append(pathDirs, filepath.Join(sdk, "bin"))
			goFlags := "GOFLAGS=-buildvcs=false"
			if readOnly {
				goFlags += " -mod=readonly"
			}
			goEnv := []string{
				"GOROOT=" + sdk, "GOTOOLCHAIN=local",
				"GOENV=off", "GOWORK=off", "GOTELEMETRY=off", goFlags,
			}
			if sandboxTmp != "" {
				goEnv = append(goEnv,
					"GOCACHE="+filepath.Join(sandboxTmp, "gocache"),
					"GOPATH="+filepath.Join(sandboxTmp, "gopath"),
				)
			}
			env = append(env, goEnv...)
			if modCache, skipped := k.selectModCacheDir(); modCache != "" {
				readDirs = append(readDirs, modCache)
				env = append(env, "GOMODCACHE="+modCache)
			} else if len(k.cfg.Gates.ModCacheDir) > 0 {
				k.warnModCacheSkipped(skipped)
			}
		}
		if nodeBin, err := k.cfg.Gates.ConfiguredTool("node", k.cfg.Domains.ControlledPaths); err == nil && nodeBin != "" {
			readFiles = append(readFiles, nodeBin)
			pathDirs = append(pathDirs, filepath.Dir(nodeBin))
		}

		if !readOnly && strings.TrimSpace(k.cfg.Gates.BrowserBinary) != "" {
			if realBrowser, err := config.TrustedBrowserBinary(k.cfg.Gates.BrowserBinary, k.cfg.Domains.ControlledPaths); err == nil {
				browserDir := filepath.Dir(realBrowser)
				readDirs = append(readDirs, browserDir)
				mappings = append(mappings, sbPathMap{virtual: "/browser", real: browserDir, isDir: true})
				env = append(env, "CHROME="+realBrowser)
				hasBrowser = true
			}
		}
		extraTargets := make([]string, 0, len(k.cfg.Gates.ExtraROMounts))
		for target := range k.cfg.Gates.ExtraROMounts {
			extraTargets = append(extraTargets, target)
		}
		sort.Strings(extraTargets)
		for _, target := range extraTargets {
			src := k.cfg.Gates.ExtraROMounts[target]
			if realSrc, err := config.TrustedExtraROMount(src, target, k.cfg.Domains.ControlledPaths); err == nil {
				if realCanonical, isDir, rerr := resolveRealPath(realSrc); rerr == nil {
					if isDir {
						readDirs = append(readDirs, realCanonical)
					} else {
						readFiles = append(readFiles, realCanonical)
					}
					mappings = append(mappings, sbPathMap{virtual: target, real: realCanonical, isDir: isDir})
				}
			}
		}
		if toolchain, cargoHome := k.rustRuntime(); toolchain != "" {
			readDirs = append(readDirs, toolchain)
			pathDirs = append(pathDirs, filepath.Join(toolchain, "bin"))
			mappings = append(mappings, sbPathMap{virtual: sandboxRustToolchain, real: toolchain, isDir: true})
			rustEnv := []string{
				"RUSTC=" + filepath.Join(toolchain, "bin", "rustc"),
				"RUSTDOC=" + filepath.Join(toolchain, "bin", "rustdoc"),
			}
			if sandboxTmp != "" {
				sbCargoHome := filepath.Join(sandboxTmp, "cargo-home")
				sbCargoTarget := filepath.Join(sandboxTmp, "cargo-target")
				_ = os.MkdirAll(sbCargoHome, 0o700)
				_ = os.MkdirAll(sbCargoTarget, 0o700)
				for _, cache := range []string{"registry", "git"} {
					if cargoHome == "" {
						break
					}
					if realCache, err := config.TrustedRuntimeDir(filepath.Join(cargoHome, cache), k.cfg.Domains.ControlledPaths); err == nil {
						readDirs = append(readDirs, realCache)
						_ = os.Symlink(realCache, filepath.Join(sbCargoHome, cache))
					}
				}
				rustEnv = append(rustEnv, "CARGO_HOME="+sbCargoHome, "CARGO_TARGET_DIR="+sbCargoTarget)
			}
			if cargoHome != "" {
				denySensitiveFiles = append(denySensitiveFiles,
					filepath.Join(cargoHome, "credentials.toml"),
					filepath.Join(cargoHome, "credentials"),
					filepath.Join(cargoHome, "config.toml"),
				)
			}
			env = append(env, rustEnv...)
		}
		if !readOnly {
			pyInfo, pyErr := k.pythonRuntime()
			if pyErr != nil {
				return nil, pyErr
			}
			if pyInfo.VenvDir != "" {
				venvDir := pyInfo.VenvDir
				basePrefix := pyInfo.BasePrefix
				// realWork is already included in writeDirs when !readOnly.
				writePaths := make([]string, 0, len(writeDirs)+len(writeFiles))
				writePaths = append(writePaths, writeDirs...)
				writePaths = append(writePaths, writeFiles...)
				for _, wp := range writePaths {
					if hasPathPrefix(venvDir, wp) || hasPathPrefix(wp, venvDir) {
						return nil, errors.New("SANDBOX_FAILED: python_venv overlaps writable path")
					}
					if basePrefix != "" && (hasPathPrefix(basePrefix, wp) || hasPathPrefix(wp, basePrefix)) {
						return nil, errors.New("SANDBOX_FAILED: python_venv base prefix overlaps writable path")
					}
				}
				readDirs = append(readDirs, venvDir)
				denyWriteDirs = append(denyWriteDirs, venvDir)
				if basePrefix != "" {
					readDirs = append(readDirs, basePrefix)
					denyWriteDirs = append(denyWriteDirs, basePrefix)
				}
				for _, root := range []string{venvDir, basePrefix} {
					if root == "" {
						continue
					}
					for _, name := range pythonVenvSensitiveFiles {
						p := filepath.Join(root, name)
						if info, lerr := os.Lstat(p); lerr == nil {
							if !info.Mode().IsRegular() {
								return nil, fmt.Errorf("SANDBOX_FAILED: unsupported non-regular %s in python_venv", name)
							}
						} else if !errors.Is(lerr, os.ErrNotExist) {
							return nil, fmt.Errorf("SANDBOX_FAILED: cannot inspect %s in python_venv: %w", name, lerr)
						}
						denySensitiveFiles = append(denySensitiveFiles, p)
					}
				}
				venvVirtualTarget := ""
				for _, cand := range []string{sandboxPythonVenv, sandboxPythonVenvFallback} {
					collides := false
					for _, m := range mappings {
						if hasPathPrefix(m.virtual, cand) || hasPathPrefix(cand, m.virtual) {
							collides = true
							break
						}
					}
					if !collides {
						venvVirtualTarget = cand
						break
					}
				}
				if venvVirtualTarget != "" {
					mappings = append(mappings, sbPathMap{virtual: venvVirtualTarget, real: venvDir, isDir: true})
				}
				pathDirs = append([]string{filepath.Join(venvDir, "bin")}, pathDirs...)
				pythonVenvPath = venvDir
			}
		}
		var gitCommonDir string
		if readOnly {
			env = append(env, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
			gitCommonDir = linkedWorktreeCommonDir(realWork)
		}

		// Sort path mappings longest virtual prefix first for deterministic translation.
		sort.SliceStable(mappings, func(i, j int) bool {
			return len(mappings[i].virtual) > len(mappings[j].virtual)
		})

		// Inspect agent-relay flags ONLY before "--" so wrapped child arguments
		// can never inject a --socket or --listen override into Seatbelt rules.
		translatedArgv := make([]string, len(argv))
		isRelayCmd := len(argv) >= 2 && argv[1] == llm.AgentRelayCommand
		isHostRelay := false
		if isRelayCmd {
			for i := 2; i < len(argv) && argv[i] != "--"; i++ {
				if argv[i] == "--no-relay" {
					isHostRelay = true
					break
				}
			}
		}
		relayPort := 0
		relayBindInSandbox := false
		if isRelayCmd && !isHostRelay {
			var err error
			relayPort, err = allocateLoopbackPort()
			if err != nil {
				return nil, fmt.Errorf("SANDBOX_FAILED: allocate loopback relay port: %w", err)
			}
			relayBindInSandbox = true
		}
		beforeDoubleDash := true
		for i := 0; i < len(argv); i++ {
			if argv[i] == "--" {
				beforeDoubleDash = false
				translatedArgv[i] = argv[i]
				continue
			}
			arg := translateVirtualPath(argv[i], mappings)
			if isRelayCmd && beforeDoubleDash {
				if relayBindInSandbox && i > 0 && argv[i-1] == "--listen" && relayPort > 0 {
					arg = "127.0.0.1:" + strconv.Itoa(relayPort)
				}
				if relayBindInSandbox && i > 0 && argv[i-1] == "--socket" {
					relaySocket = arg
				}
			}
			translatedArgv[i] = arg
		}

		// Translate env entries, extract host-bound loopback port if present,
		// merge toolchain pathDirs into PATH, and isolate TMPDIR/CLAUDE_CODE_TMPDIR.
		translatedEnv := make([]string, 0, len(env)+4)
		hasPath := false
		for _, entry := range env {
			tEntry := translateEnvEntry(entry, mappings)
			if strings.HasPrefix(tEntry, "ANTHROPIC_BASE_URL=") {
				if relayBindInSandbox && relayPort > 0 {
					tEntry = "ANTHROPIC_BASE_URL=http://127.0.0.1:" + strconv.Itoa(relayPort)
				} else if isHostRelay {
					if hostPort := parseLoopbackHTTPPort(strings.TrimPrefix(tEntry, "ANTHROPIC_BASE_URL=")); hostPort > 0 {
						relayPort = hostPort
					}
				}
			}
			if sandboxTmp != "" && strings.HasPrefix(tEntry, "TMPDIR=") {
				tEntry = "TMPDIR=" + sandboxTmp
			}
			if strings.HasPrefix(tEntry, "PATH=") {
				hasPath = true
				if len(pathDirs) > 0 {
					tEntry = "PATH=" + strings.Join(pathDirs, ":") + ":" + strings.TrimPrefix(tEntry, "PATH=")
				}
			}
			translatedEnv = append(translatedEnv, tEntry)
		}
		if sandboxTmp != "" {
			translatedEnv = append(translatedEnv,
				"CLAUDE_CODE_TMPDIR="+sandboxTmp,
				"TEMP="+sandboxTmp,
				"TMP="+sandboxTmp,
			)
		}
		if pythonVenvPath != "" {
			translatedEnv = appendAuthoritativePythonVenvEnv(translatedEnv, pythonVenvPath)
		}
		if !hasPath {
			defaultPath := []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"}
			translatedEnv = append(translatedEnv, "PATH="+strings.Join(append(pathDirs, defaultPath...), ":"))
		}

		// Ensure the executable binary itself is readable in the Seatbelt profile.
		if len(translatedArgv) > 0 && filepath.IsAbs(translatedArgv[0]) {
			if realBin, isDir, rerr := resolveRealPath(translatedArgv[0]); rerr == nil && !isDir {
				readFiles = append(readFiles, realBin)
			}
		}

		profile, err := buildDarwinSeatbeltProfile(darwinSeatbeltSpec{
			realWork:              realWork,
			readOnly:              readOnly,
			gitCommonDir:          gitCommonDir,
			readDirs:              readDirs,
			readFiles:             readFiles,
			verifiedCLIBinary:     verifiedCLIBinary,
			verifiedAgentSettings: verifiedAgentSettings,
			writeDirs:             writeDirs,
			writeFiles:            writeFiles,
			roOverlays:            roOverlays,
			controlledPaths:       k.cfg.Domains.ControlledPaths,
			denySensitiveFiles:    denySensitiveFiles,
			denyWriteDirs:         denyWriteDirs,
			relaySocket:           relaySocket,
			hasBrowser:            hasBrowser,
		})
		if err != nil {
			return nil, err
		}

		sbArgs := append([]string{"-p", profile, "--"}, translatedArgv...)
		cmd := exec.CommandContext(ctx, launcher, sbArgs...)
		cmd.Dir = realWork
		cmd.Env = translatedEnv
		return cmd, nil
	}
}

type darwinSeatbeltSpec struct {
	realWork              string
	readOnly              bool
	gitCommonDir          string
	readDirs              []string
	readFiles             []string
	verifiedCLIBinary     string
	verifiedAgentSettings string
	writeDirs             []string
	writeFiles            []string
	roOverlays            []sbPathMap
	controlledPaths       []string
	denySensitiveFiles    []string
	denyWriteDirs         []string
	relaySocket           string
	hasBrowser            bool
}

func buildDarwinSeatbeltProfile(spec darwinSeatbeltSpec) (string, error) {
	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	sb.WriteString("(deny default)\n")
	// Apple libsandbox exempts file-link, file-clone, process-info*, and select
	// system info ops from (deny default); deny them explicitly before scoping.
	sb.WriteString("(deny file-link)\n")
	sb.WriteString("(deny file-clone)\n")
	sb.WriteString("(deny process-info*)\n")
	sb.WriteString("(deny nvram* iokit-get-properties darwin-notification-post)\n")
	sb.WriteString("(allow process-exec)\n")
	sb.WriteString("(allow process-fork)\n")
	sb.WriteString("(allow signal (target same-sandbox))\n")
	sb.WriteString("(allow process-info* (target same-sandbox))\n")
	sb.WriteString("(allow sysctl-read)\n")
	// Strictly minimal Mach service allowlist: never allow LaunchServices,
	// launchd submit, Pasteboard, Spotlight (mds), SecurityServer, or AppleEvents.
	// Name resolution and TLS certificate evaluation need the resolver,
	// network configuration and trust daemons; keychain items stay unreachable.
	sb.WriteString("(allow mach-lookup\n")
	for _, svc := range []string{
		"com.apple.system.logger",
		"com.apple.logd",
		"com.apple.bsd.dirhelper",
		"com.apple.system.opendirectoryd.libinfo",
		"com.apple.system.notification_center",
		"com.apple.dnssd.service",
		"com.apple.SystemConfiguration.DNSConfiguration",
		"com.apple.SystemConfiguration.configd",
		"com.apple.networkd",
		"com.apple.trustd",
		"com.apple.trustd.agent",
		"com.apple.ocspd",
	} {
		sb.WriteString("  (global-name \"" + svc + "\")\n")
	}
	sb.WriteString(")\n")
	if spec.hasBrowser {
		sb.WriteString("(allow ipc-posix-shm*)\n")
	}
	sb.WriteString("(allow file-ioctl)\n")
	sb.WriteString("(allow file-map-executable)\n")

	// Narrowed system and package-runtime read-only directories:
	//  - System binaries/libs under /usr/{bin,sbin,lib,libexec,share,include}
	//    (never blanket /usr so /usr/local/{etc,var,tmp} stay outside read grants).
	//  - Immutable Homebrew package subtrees only on both /opt/homebrew and
	//    /usr/local (never mutable etc, var, or tmp).
	//  - Excludes /Library/Preferences, /Library/Keychains, and
	//    /Library/Application Support; resolver files are literal grants below.
	sysReadDirs := []string{
		"/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/usr/share", "/usr/include",
		"/bin", "/sbin", "/System",
		"/Library/Developer/CommandLineTools",
		"/Library/Frameworks",
		"/private/etc/ssl",
		"/private/var/db/timezone",
		"/private/var/db/dyld",
		"/dev/fd",
	}
	if info, err := os.Stat("/usr/standalone"); err == nil && info.IsDir() {
		sysReadDirs = append(sysReadDirs, "/usr/standalone")
	}
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		for _, sub := range []string{"bin", "sbin", "Cellar", "Caskroom", "opt", "Frameworks", "lib", "libexec", "include", "share"} {
			candidate := filepath.Join(prefix, sub)
			if info, err := os.Stat(candidate); err == nil && info.IsDir() {
				sysReadDirs = append(sysReadDirs, candidate)
			}
		}
	}
	if info, err := os.Stat("/Applications/Xcode.app/Contents/Developer"); err == nil && info.IsDir() {
		sysReadDirs = append(sysReadDirs, "/Applications/Xcode.app/Contents/Developer")
	}
	sysReadFiles := []string{
		"/",
		"/private/etc/localtime",
		"/private/etc/passwd",
		"/private/etc/group",
		"/private/etc/hosts",
		"/private/etc/resolv.conf",
		"/private/var/run/resolv.conf",
		"/private/etc/services",
		"/private/etc/protocols",
		"/dev/null",
		"/dev/zero",
		"/dev/random",
		"/dev/urandom",
		"/dev/tty",
		"/dev/dtracehelper",
		"/dev/stdin",
		"/dev/stdout",
		"/dev/stderr",
	}

	// 1. Metadata rules: allow stat/lstat traversal so runtimes (dyld, Node/Bun,
	//    Python, Go, Claude Code walking up for project markers) get clean ENOENT
	//    instead of EPERM on non-sensitive ancestors; file-read-data remains denied
	//    by default, and post-allow rules below deny even metadata on unrelated
	//    controlled trees and sensitive credential directories.
	sb.WriteString("(allow file-read-metadata)\n")

	// 2. Explicit read allowlist for narrowed system/toolchain/explicit mounts
	//    (placed BEFORE enclosing controlled_paths denies so an enclosing
	//    controlled root under /opt/homebrew or /Library cannot be bypassed).
	sb.WriteString("(allow file-read*\n")
	for _, f := range sysReadFiles {
		q, err := sbQuote(f)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (literal " + q + ")\n")
	}
	for _, d := range sysReadDirs {
		q, err := sbQuote(d)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (subpath " + q + ")\n")
	}
	for _, d := range spec.readDirs {
		q, err := sbQuote(d)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (subpath " + q + ")\n")
	}
	for _, f := range spec.readFiles {
		q, err := sbQuote(f)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (literal " + q + ")\n")
	}
	sb.WriteString(")\n")

	// 3. Deny controlled roots that enclose realWork BEFORE allowing realWork
	//    so sibling repos under the same controlled root stay unreadable,
	//    un-statable, and un-probeable. Re-allow literal file-read-metadata on
	//    ancestors between realCtrl and realWork so getcwd/realpath still work.
	//    Distinguish missing entries (still denied by canonical ancestor path
	//    so post-launch creation stays protected) from dangling symlinks and
	//    resolution errors (fail closed and refuse launch).
	var denyControlledAfter []string
	for _, rawCtrl := range spec.controlledPaths {
		realCtrl, err := resolveDarwinBoundaryPath(rawCtrl)
		if err != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish controlled boundary %q: %w", rawCtrl, err)
		}
		if hasPathPrefix(spec.realWork, realCtrl) {
			q, err := sbQuote(realCtrl)
			if err != nil {
				return "", err
			}
			sb.WriteString("(deny file-read* file-write* file-read-metadata file-test-existence (subpath " + q + "))\n")
			if spec.realWork != realCtrl {
				var ancestors []string
				for anc := filepath.Dir(spec.realWork); ; anc = filepath.Dir(anc) {
					ancestors = append(ancestors, anc)
					if anc == realCtrl || anc == "/" || anc == "." {
						break
					}
				}
				sort.Strings(ancestors)
				for _, anc := range ancestors {
					qa, err := sbQuote(anc)
					if err != nil {
						return "", err
					}
					sb.WriteString("(allow file-read-metadata (literal " + qa + "))\n")
				}
			}
		} else {
			denyControlledAfter = append(denyControlledAfter, realCtrl)
		}
	}

	// 4. Allow target realWork read (and write allowlist when writable).
	qWork, err := sbQuote(spec.realWork)
	if err != nil {
		return "", err
	}
	sb.WriteString("(allow file-read* file-read-metadata file-test-existence (subpath " + qWork + "))\n")
	// A read-only linked worktree reads its history from the repository
	// directory its verified gitdir names.
	var qGitCommon string
	if spec.readOnly && spec.gitCommonDir != "" {
		if qGitCommon, err = sbQuote(spec.gitCommonDir); err != nil {
			return "", err
		}
		sb.WriteString("(allow file-read* file-read-metadata file-test-existence (subpath " + qGitCommon + "))\n")
	}

	sb.WriteString("(allow file-write*\n")
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/dtracehelper", "/dev/tty"} {
		sb.WriteString("  (literal \"" + dev + "\")\n")
	}
	for _, d := range spec.writeDirs {
		q, err := sbQuote(d)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (subpath " + q + ")\n")
	}
	for _, f := range spec.writeFiles {
		q, err := sbQuote(f)
		if err != nil {
			return "", err
		}
		sb.WriteString("  (literal " + q + ")\n")
	}
	sb.WriteString(")\n")

	// 5. Post-allow highest-precedence denies (SBPL last-rule-wins):
	//    a) Unrelated controlled trees are completely unreadable & invisible.
	for _, realCtrl := range denyControlledAfter {
		q, err := sbQuote(realCtrl)
		if err != nil {
			return "", err
		}
		sb.WriteString("(deny file-read* file-write* file-read-metadata file-test-existence (subpath " + q + "))\n")
	}

	//    b) Mutable Homebrew configuration, state, and temporary directories on
	//       both installation prefixes stay explicitly denied (defense-in-depth).
	for _, prefix := range []string{"/opt/homebrew", "/usr/local"} {
		for _, mutable := range []string{"etc", "var", "tmp"} {
			mutPath := filepath.Join(prefix, mutable)
			if resolved, rerr := resolveDarwinBoundaryPath(mutPath); rerr == nil {
				mutPath = resolved
			}
			q, err := sbQuote(mutPath)
			if err != nil {
				return "", err
			}
			sb.WriteString("(deny file-read* file-write* file-read-metadata file-test-existence (subpath " + q + "))\n")
		}
	}

	//    c) Sensitive host credential directories are always denied.
	if hostHome, err := os.UserHomeDir(); err == nil && hostHome != "" {
		realHome, err := canonicalDir(hostHome)
		if err != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish host home boundary: %w", err)
		}
		for _, secretDir := range config.SensitiveHomeSubpaths() {
			fullSecret, serr := resolveDarwinBoundaryPath(filepath.Join(realHome, secretDir))
			if serr != nil {
				return "", fmt.Errorf("SANDBOX_FAILED: cannot establish credential boundary %q: %w", secretDir, serr)
			}
			q, err := sbQuote(fullSecret)
			if err != nil {
				return "", err
			}
			sb.WriteString("(deny file-read* file-write* file-read-metadata file-test-existence (subpath " + q + "))\n")
		}
		// Limit the ~/.claude credential-directory exception strictly to the
		// verified CLI executable mounted at llm.AgentCLITarget (never
		// arbitrary extra read mounts).
		claudeRoot, cerr := resolveDarwinBoundaryPath(filepath.Join(realHome, ".claude"))
		if cerr != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish claude boundary: %w", cerr)
		}
		if spec.verifiedCLIBinary != "" && hasPathPrefix(spec.verifiedCLIBinary, claudeRoot) {
			q, err := sbQuote(spec.verifiedCLIBinary)
			if err != nil {
				return "", err
			}
			sb.WriteString("(allow file-read* file-read-metadata file-test-existence (literal " + q + "))\n")
		}
		// Limit the ~/.config/persona-asset-kernel exception strictly to the
		// verified read-only agent settings file mounted at llm.AgentSettingsTarget
		// (never sibling config.yaml, writable mounts, or arbitrary read mounts).
		akConfigRoot, akErr := resolveDarwinBoundaryPath(filepath.Join(realHome, ".config", "persona-asset-kernel"))
		if akErr != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish kernel config boundary: %w", akErr)
		}
		if spec.verifiedAgentSettings != "" && hasPathPrefix(spec.verifiedAgentSettings, akConfigRoot) {
			q, err := sbQuote(spec.verifiedAgentSettings)
			if err != nil {
				return "", err
			}
			sb.WriteString("(allow file-read* file-read-metadata file-test-existence (literal " + q + "))\n")
		}
	}
	for _, f := range spec.denySensitiveFiles {
		resolved, ferr := resolveDarwinBoundaryPath(f)
		if ferr != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish sensitive file boundary %q: %w", f, ferr)
		}
		q, err := sbQuote(resolved)
		if err != nil {
			return "", err
		}
		sb.WriteString("(deny file-read* file-write* file-read-metadata file-test-existence (literal " + q + "))\n")
	}
	for _, d := range spec.denyWriteDirs {
		resolved, derr := resolveDarwinBoundaryPath(d)
		if derr != nil {
			return "", fmt.Errorf("SANDBOX_FAILED: cannot establish read-only directory boundary %q: %w", d, derr)
		}
		q, err := sbQuote(resolved)
		if err != nil {
			return "", err
		}
		sb.WriteString("(deny file-write* (subpath " + q + "))\n")
	}

	//    c) Read-only worktree mode forbids all writes under realWork.
	if spec.readOnly {
		sb.WriteString("(deny file-write* (subpath " + qWork + "))\n")
		if qGitCommon != "" {
			sb.WriteString("(deny file-write* (subpath " + qGitCommon + "))\n")
		}
	}

	//    d) Read-only overlay mounts inside a writable work directory (e.g. protected
	//       doc sections, _doc_meta.json, fixtures/) stay kernel-enforced read-only,
	//       and every ancestor directory up to realWork blocks rename/unlink so an
	//       attacker cannot mv a parent directory to bypass path-based deny rules.
	unlinkProtected := map[string]bool{}
	for _, ov := range spec.roOverlays {
		q, err := sbQuote(ov.real)
		if err != nil {
			return "", err
		}
		if ov.isDir {
			sb.WriteString("(deny file-write* (subpath " + q + "))\n")
		} else {
			sb.WriteString("(deny file-write* (literal " + q + "))\n")
		}
		for anc := filepath.Dir(ov.real); ; anc = filepath.Dir(anc) {
			unlinkProtected[anc] = true
			if anc == spec.realWork || anc == "/" || anc == "." {
				break
			}
		}
	}
	if len(unlinkProtected) > 0 {
		ancestors := make([]string, 0, len(unlinkProtected))
		for a := range unlinkProtected {
			if a != "/" && a != "." {
				ancestors = append(ancestors, a)
			}
		}
		sort.Strings(ancestors)
		for _, a := range ancestors {
			q, err := sbQuote(a)
			if err != nil {
				return "", err
			}
			sb.WriteString("(deny file-write-unlink (literal " + q + "))\n")
		}
	}

	//    e) Explicitly block macOS host-session / GUI / Spotlight helper binaries.
	//       Note: /usr/bin/security is left executable so Claude Code's startup
	//       keychain probe exits non-zero gracefully rather than throwing EPERM;
	//       keychain access remains blocked via denied com.apple.SecurityServer
	//       Mach lookup and denied Keychains directories.
	for _, tool := range []string{
		"/bin/launchctl",
		"/usr/bin/open",
		"/usr/bin/osascript",
		"/usr/bin/pbpaste",
		"/usr/bin/pbcopy",
		"/usr/bin/mdfind",
	} {
		sb.WriteString("(deny process-exec (literal \"" + tool + "\"))\n")
	}

	// 6. Network: the session shares the host network (TCP/UDP, DNS, TLS), as
	//    the L2 runs inside the internal compliance domain; the boundary is
	//    files, credentials and the outbound redaction gate, not the wire.
	//    Unix sockets stay closed except the system resolver, the in-sandbox
	//    relay socket and the session's own writable paths, so same-UID kernel
	//    control sockets (l1.sock, l2.sock) cannot be dialled by path.
	sb.WriteString("(allow network*)\n")
	sb.WriteString("(allow system-socket)\n")
	sb.WriteString("(deny network-outbound (remote unix-socket (subpath \"/\")))\n")
	sb.WriteString("(allow network-outbound (remote unix-socket (literal \"/private/var/run/mDNSResponder\")))\n")
	if spec.relaySocket != "" {
		qSock, err := sbQuote(spec.relaySocket)
		if err != nil {
			return "", err
		}
		sb.WriteString("(allow network-outbound (remote unix-socket (literal " + qSock + ")))\n")
	}
	for _, d := range spec.writeDirs {
		q, err := sbQuote(d)
		if err != nil {
			return "", err
		}
		sb.WriteString("(allow network-outbound (remote unix-socket (subpath " + q + ")))\n")
	}

	return sb.String(), nil
}
