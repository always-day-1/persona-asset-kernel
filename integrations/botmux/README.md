# BotMux Runtime Isolation Plugin

This directory ships the BotMux runtime plugin for `persona-asset-kernel`. Its L1 tool inventory stays locked to [`internal/mcp/server.go`](../../internal/mcp/server.go) and [`persona-extension.json`](../../persona-extension.json).

## Principle: `L1 ⊂ L2` precision control

Assets declared controlled go through the kernel; everything else stays reachable by default. When mounted through BotMux's `BOTMUX_RUNTIME_PLUGIN` hook (`beforeAgentSpawn`), the plugin wraps the unchanged CLI command (`codex`, `claude-code`, `antigravity`, `pi`) in:

```
bwrap --dev-bind / / --unshare-pid --proc /proc --die-with-parent <masks> -- <original bin> <original args + kernel MCP>
```

Kept: host network and DNS/TLS files, the real `HOME` (official security hooks, BotMux lifecycle hooks, transcripts and replies), BotMux MCP, model credentials, `PATH`, the working directory and every original argument (`--dangerously-*`, `--resume`, Pi extensions, Antigravity protocol flags, prompts starting with `-`).

Hidden, from [`config.json`](config.example.json):

| Key | Effect inside the sandbox |
|---|---|
| `controlled_paths` | Directories become read-only empty mounts; files read as nothing |
| `controlled_credential_paths` | Same masking; `~/` expands against the launch `HOME`; missing paths are skipped |
| `controlled_env_keys` | Removed from the environment (`BOTMUX_RUNTIME_PLUGIN` always is). Required BotMux channel, lifecycle, and routing keys (`PROTECTED_BOTMUX_ENV_KEYS`, including `BOTMUX_PI_INITIAL_PROMPT_FILE`, `BOTMUX_SESSION_READY_SIGNAL_*`, `BOTMUX_READY_COMMAND`, `BOTMUX_TURN_IDLE_COMMAND`, `BOTMUX_APPEND_SYSTEM_PROMPT`, and routing keys) are refused fail-closed if listed here |
| `controlled_domains`, `secrets` | Refused by the L1 preflight; the sandbox receives only salted digests |
| `enforce_levels` | Entries written as `{ "value", "level" }` apply only when their level is listed; plain strings always apply |
| `l1_path_guidance` | Optional boolean (default `true`). Injects the built-in minimal L1 path rules (omit `subpath` at root, forbid `.`/`./`/leading `/`/`~/`, use registered handles) across supported CLIs; set `false` to opt out |
| `instructions_file` | Optional absolute path to a trusted instructions file (for example `prompts/instructions.md`). Takes precedence over `l1_path_guidance` when set |

The plugin also hides its own `config.json` and every socket beside `l1.sock` (so `l2.sock` is unreachable), and refuses a launch whose working directory is controlled. A fresh PID namespace stops `/proc/<pid>/root` of host processes from bypassing the masks.

## L1 kernel access and path guidance

`l1.sock` is the only kernel entry. The plugin adds one MCP server named `asset_kernel` next to the CLI's own servers:

- `claude-code`: `--mcp-config` (merged with BotMux's strict MCP set). When `instructions_file` or `l1_path_guidance` is enabled, the plugin appends the L1 rules to an existing `--append-system-prompt` value (preserving BotMux's own routing prompt) or inserts `--append-system-prompt` if absent.
- `codex`: `-c mcp_servers.asset_kernel.*`, with `tool_timeout_sec` set from `call_timeout_seconds`. `codex` has no safe append-only system-prompt CLI flag (`-c developer_instructions=...` replaces instead of appending), so `beforeAgentSpawn` leaves `codex` prompt flags untouched and passes `ASSET_KERNEL_L1_INSTRUCTIONS` to `mcp.mjs` (which surfaces `instructions` on MCP `initialize` and canonicalises root/leading-`./` relative spellings); full prompt guidance may also be supplied via `AGENTS.md` or BotMux prompt configuration.
- `pi`: `--extension mcp.mjs`, one persistent connection for all calls; `isError`, `structuredContent` and RPC error codes pass through, and `KernelClient.call` canonicalises root `subpath` spellings just like the stdio bridge. Because BotMux pins `BOTMUX_APPEND_SYSTEM_PROMPT` to the host value after `beforeAgentSpawn`, L1 instructions for `pi` are passed in `ASSET_KERNEL_L1_INSTRUCTIONS` and appended by `mcp.mjs` during `before_agent_start`.
- `antigravity`: no per-process MCP or system-prompt append flag; register `node <plugin>/mcp.mjs` once in its MCP config file. `beforeAgentSpawn` passes the resolved L1 instructions in `ASSET_KERNEL_L1_INSTRUCTIONS` (consumed both by `mcp.mjs` on MCP `initialize` and by host/harness prompt delivery), alongside `ASSET_KERNEL_L1_SOCKET` and `ASSET_KERNEL_L1_POLICY`.

`mcp.mjs` run as a command is the stdio bridge. It checks the socket owner and mode `0600`, verifies `serverInfo.name` and the exact 10-tool allowlist before serving, skips blank lines, honours backpressure, canonicalises root `subpath`/`repo_ref` spellings, and preflights every `tools/call` with the same path rules as the Go server (CJK-adjacent absolute paths included) plus the configured domains and secrets. When the kernel restarts or closes an idle session, in-flight requests fail with `KERNEL_CONNECTION_LOST`, the bridge reconnects and replays the client's `initialize`; if the kernel stays away it exits `69`.

Default call timeout is 660 s, above the kernel's 600 s pool limit. A `worktree_agent` packet stays inside a 2,400 s budget (by default two 900 s sessions) plus gates; raise `call_timeout_seconds` to at least 2,400 when such pools are enabled.

## BotMux PR #5143 compatibility & conflict preflight

BotMux's runtime-plugin contract (`BOTMUX_RUNTIME_PLUGIN`) is **mutually exclusive** with both the built-in file sandbox and mandatory credential-only isolation, and requires an immutable load snapshot in the plugin directory (`.<base>.botmux-snap-<hash>.mjs`). Both install-time self-check (`--check`) and `beforeAgentSpawn` fail closed with exact file paths, bot names, and remediation when any of the following conflicts are present:

1. **Built-in file sandbox**:
   - `BOTMUX_SANDBOX` set to any active/invalid value (anything other than unset, `""`, `0`, or `false`) in the environment or `~/.botmux/.env`.
   - Any bot in `~/.botmux/bots.json` (or `BOTS_CONFIG`), or top-level `~/.botmux/config.json`, with `sandbox` set to anything other than `off`/`false`/absent, or legacy `readIsolation: true`.
2. **Mandatory credential-only isolation**:
   - Host device credential files `~/.botmux/device-auth/device.json` or legacy `~/.botmux/device.json` (checked with `lstat` no-follow, including under `dirname(SESSION_DATA_DIR)`).
   - Host marker file `~/.botmux/.device-credential-isolation`.
   - Active `protectedMcpPolicy` in `bots.json` / `config.json`, or `protectedMcpCapabilities` in `config.json` (any configured capability with a `secret.path` or `isolation.protectedHomePaths` activates credential-only isolation for every local bot).
3. **Snapshot binding & protected env channels**:
   - The plugin directory must belong to root or the current user, not be group/world-writable, and remain writable by the current user so BotMux can write its content-addressed `.botmux-snap-*` file. The plugin validates its actual loaded entry path via `import.meta.url` instead of assuming the basename is `index.mjs`.
   - `controlled_env_keys` must not include `BOTMUX_PI_INITIAL_PROMPT_FILE` or any other key in `PROTECTED_BOTMUX_ENV_KEYS`.

## Setup

1. Linux `bwrap` and Node.js >= 20 at non-symlinked paths whose file and parent directories are not group- or world-writable (sticky directories excepted); the direct parent must belong to root or the current user. Keep `integrations/botmux/` user-writable (e.g. mode `0700` or `0755`) so BotMux can create immutable load snapshots.
2. A running kernel with both sockets in one `0700` directory owned by the current user, for example `persona-asset-kernel mcp-serve --l1-socket /run/asset-kernel/private/l1.sock --l2-socket /run/asset-kernel/private/l2.sock`.
3. Copy [`config.example.json`](config.example.json) to `integrations/botmux/config.json` (mode `0600`, gitignored). Unknown keys are rejected so a typo cannot silently drop a mask. `node` defaults to the BotMux daemon's Node.js.
4. Run the preflight conflict check before enabling the plugin:

```bash
node integrations/botmux/index.mjs --check --config /abs/path/to/integrations/botmux/config.json
# Add --check-socket once persona-asset-kernel mcp-serve is running, or --json for machine output
```

5. Persist the absolute plugin path in `~/.botmux/.env` (`BOTMUX_RUNTIME_PLUGIN` belongs to BotMux's `DAEMON_ENV_KEYS` lifecycle snapshot so `botmux restart` preserves it):

```bash
BOTMUX_RUNTIME_PLUGIN=/abs/path/to/persona-asset-kernel/integrations/botmux/index.mjs
```

Unset, empty, or `off` keeps BotMux's direct launch.

## Fail-closed guarantees

The launch is refused, never degraded to a direct host run, when the config is missing, malformed, writable by others, has unknown keys, or tries to remove a protected BotMux channel/routing env key; when `bwrap`, Node.js, `mcp.mjs`, the loaded entry module, a parent directory or an optional `node_modules` tree is untrusted; when the launch has NUL bytes, is not a fresh local PTY/tmux launch or names another CLI; when a host built-in sandbox or credential-only isolation conflict is detected; when the working directory or a runtime file lies in a controlled path; or when `l1.sock` fails the path, mode, owner, handshake or tool-inventory check.

## Verification

```bash
# Unit tests plus real bwrap smoke tests (uses ~/.local/bin/bwrap or bwrap on PATH)
node --test integrations/botmux/integration.test.mjs

# Cross-language sync with the Go server registration and shared preflight cases
go test -race -count=1 ./internal/mcp/...
```

Residual risk: the sandbox keeps the host network and same-user IPC by design, so other local endpoints the user can reach (a terminal multiplexer socket, a user service bus) can start unsandboxed processes. Add such sockets to `controlled_credential_paths` where the policy requires it.
