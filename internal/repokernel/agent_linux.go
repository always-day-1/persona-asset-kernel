//go:build linux

package repokernel

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
)

func (k *Kernel) agentLauncherWithMode(work, workdir string, readOnly bool) func(context.Context, []llm.AgentMount, []string, []string) (*exec.Cmd, error) {
	return func(ctx context.Context, mounts []llm.AgentMount, argv, env []string) (*exec.Cmd, error) {
		launcher, err := k.executable("bwrap")
		if err != nil {
			return nil, err
		}
		limiter, err := trustedExecutable("prlimit")
		if err != nil {
			return nil, err
		}
		args := []string{
			"--fsize=" + gateFileSizeLimit + ":" + gateFileSizeLimit, "--nofile=" + gateOpenFilesLimit + ":" + gateOpenFilesLimit,
			"--core=0:0", "--", launcher,
			"--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--dev", "/dev", "--proc", "/proc",
		}
		if launcherSupports(launcher, "--size") {
			args = append(args, "--size", gateTmpfsBytes)
		}
		args = append(args, "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr")
		for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64"} {
			if target, err := os.Readlink(dir); err == nil {
				args = append(args, "--symlink", target, dir)
			} else if _, err := os.Stat(dir); err == nil {
				args = append(args, "--ro-bind", dir, dir)
			}
		}
		for _, file := range []string{"/etc/passwd", "/etc/group", "/etc/ld.so.cache", "/etc/localtime"} {
			if _, err := os.Stat(file); err == nil {
				args = append(args, "--ro-bind", file, file)
			}
		}
		var workOverlayMounts []llm.AgentMount
		for _, mount := range mounts {
			if strings.HasPrefix(mount.Target, "/work/") {
				workOverlayMounts = append(workOverlayMounts, mount)
				continue
			}
			bind := "--ro-bind"
			if mount.Writable {
				bind = "--bind"
			}
			args = append(args, bind, mount.Source, mount.Target)
		}
		pathDirs := []string{"/sdk/bin", "/opt/node/bin"}
		if sdk, err := k.goSDK(work, workdir); err == nil && k.runtimeDir(sdk) == nil {
			args = append(args, "--ro-bind", sdk, "/sdk")
			env = append(env, "GOROOT=/sdk", "GOCACHE=/tmp/gocache", "GOPATH=/tmp/gopath", "GOTOOLCHAIN=local",
				"GOENV=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GONOSUMDB=*", "GOTELEMETRY=off",
				"GOFLAGS=-buildvcs=false -mod=readonly")
			for _, candidate := range k.cfg.Gates.ModCacheDir {
				if k.runtimeDir(filepath.Join(candidate, "cache", "download")) == nil {
					args = append(args, "--ro-bind", candidate, "/modules")
					env = append(env, "GOMODCACHE=/modules")
					break
				}
			}
		}
		if nodeBin, err := k.cfg.Gates.ConfiguredTool("node", k.cfg.Domains.ControlledPaths); err == nil && nodeBin != "" {
			args = append(args, "--ro-bind", nodeBin, "/opt/node/bin/node")
		}
		if !readOnly {
			if strings.TrimSpace(k.cfg.Gates.BrowserBinary) != "" {
				if realBrowser, err := config.TrustedBrowserBinary(k.cfg.Gates.BrowserBinary, k.cfg.Domains.ControlledPaths); err == nil {
					args = append(args, "--ro-bind", filepath.Dir(realBrowser), "/browser")
					if _, err := os.Stat("/etc/fonts"); err == nil {
						args = append(args, "--ro-bind", "/etc/fonts", "/etc/fonts")
					}
					args = append(args, "--dir", "/dev/shm")
					env = append(env, "CHROME=/browser/"+filepath.Base(realBrowser))
				}
			}
			for target, src := range k.cfg.Gates.ExtraROMounts {
				if realSrc, err := config.TrustedExtraROMount(src, target, k.cfg.Domains.ControlledPaths); err == nil {
					args = append(args, "--ro-bind", realSrc, target)
				}
			}
			if toolchain, cargoHome := k.rustRuntime(); toolchain != "" {
				args = append(args, "--ro-bind", toolchain, sandboxRustToolchain)
				// Only the offline source caches cross; credentials.toml,
				// config.toml and installed binaries of the host CARGO_HOME stay out.
				for _, cache := range []string{"registry", "git"} {
					if cargoHome == "" {
						break
					}
					if real, err := config.TrustedRuntimeDir(filepath.Join(cargoHome, cache), k.cfg.Domains.ControlledPaths); err == nil {
						args = append(args, "--ro-bind", real, sandboxCargoHome+"/"+cache)
					}
				}
				// The default linker cc resolves through the alternatives
				// symlink farm on Debian-family hosts.
				if info, err := os.Stat("/etc/alternatives"); err == nil && info.IsDir() {
					args = append(args, "--ro-bind", "/etc/alternatives", "/etc/alternatives")
				}
				pathDirs = append(pathDirs, sandboxRustToolchain+"/bin")
				env = append(env, "CARGO_HOME="+sandboxCargoHome, "CARGO_TARGET_DIR="+sandboxCargoTarget,
					"CARGO_NET_OFFLINE=true", "RUSTC="+sandboxRustToolchain+"/bin/rustc",
					"RUSTDOC="+sandboxRustToolchain+"/bin/rustdoc")
			}
		}
		env = append(env, "PATH="+strings.Join(append(pathDirs, "/usr/local/bin", "/usr/bin", "/bin"), ":"))
		workBind := "--bind"
		if readOnly {
			workBind = "--ro-bind"
		}
		args = append(args, workBind, work, "/work")
		for _, mount := range workOverlayMounts {
			bind := "--ro-bind"
			if mount.Writable {
				bind = "--bind"
			}
			args = append(args, bind, mount.Source, mount.Target)
		}
		args = append(args, "--chdir", "/work", "--")
		cmd := exec.CommandContext(ctx, limiter, append(args, argv...)...)
		cmd.Dir, cmd.Env = "/", env
		return cmd, nil
	}
}
