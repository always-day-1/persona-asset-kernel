# BotMux Runtime Isolation Plugin

This directory ships the BotMux runtime plugin for `persona-asset-kernel`. Its L1 tool inventory stays locked to the exact 2-tool lightweight Sidecar surface (`list_assets`, `l2_worker_run`) in [`internal/mcp/sidecar.go`](../../internal/mcp/sidecar.go) and [`persona-extension.json`](../../persona-extension.json).

## Principle: `L1 ⊂ L2` precision control

Assets declared controlled go through the 2-tool Sidecar; everything else stays reachable by default. When mounted through BotMux's `BOTMUX_RUNTIME_PLUGIN` hook (`beforeAgentSpawn`), the plugin wraps the unchanged CLI command (`codex`, `claude-code`, `antigravity`, `pi`) in:

```
# Linux:
bwrap --dev-bind / / --unshare-pid --proc /proc --die-with-parent <masks> -- <original bin> <original args + kernel MCP>
# macOS:
/usr/bin/sandbox-exec -p <seatbelt profile> -- <original bin> <original args + kernel MCP>
```

Kept: host network and DNS/TLS files, the real `HOME` (official security hooks, BotMux lifecycle hooks, transcripts and replies), BotMux MCP, model credentials, `PATH`, the working directory and every original argument (`--dangerously-*`, `--resume`, Pi extensions, Antigravity protocol flags, prompts starting with `-`).

Hidden, from [`config.json`](config.example.json):

| Key | Effect inside the sandbox |
|---|---|
| `controlled_paths` | Directories become read-only empty mounts on Linux or denied subtrees on macOS (including paths not yet created); files read as nothing; dangling symlinks fail closed |
| `controlled_credential_paths` | Same masking; `~/` expands against the launch `HOME`; dangling symlinks fail closed; macOS Seatbelt denies missing paths before launch too |
| `l2_temp_root` | Optional dedicated private `0700` directory used by L2 for temporary code copies, doc workspaces, and agent scratch. Excluded from L1 before launch alongside `dirname(socket)`, `$ASSET_KERNEL_L2_TEMP_ROOT`, and `~/.cache/persona-asset-kernel/l2-tmp` |
| `controlled_env_keys` | Removed from the environment (`BOTMUX_RUNTIME_PLUGIN` always is). Required BotMux channel, lifecycle, and routing keys (`PROTECTED_BOTMUX_ENV_KEYS`, including `BOTMUX_PI_INITIAL_PROMPT_FILE`, `BOTMUX_SESSION_READY_SIGNAL_*`, `BOTMUX_READY_COMMAND`, `BOTMUX_TURN_IDLE_COMMAND`, `BOTMUX_APPEND_SYSTEM_PROMPT`, and routing keys) are refused fail-closed if listed here |
| `controlled_domains`, `secrets` | Refused by the L1 preflight; the sandbox receives only salted digests |
| `enforce_levels` | Entries written as `{ "value", "level" }` apply only when their level is listed; plain strings always apply |
| `l1_path_guidance` | Optional boolean (default `true`). Injects the built-in 2-tool Sidecar rules (`list_assets` / `l2_worker_run`, registered `asset_ref`, zero raw paths/URLs/credentials) across supported CLIs; set `false` to opt out |
| `instructions_file` | Optional absolute path to a trusted instructions file (for example `prompts/instructions.md`). Takes precedence over `l1_path_guidance` when set |

The plugin also hides its own `config.json`, every socket beside `l1.sock` (so `l2.sock` is unreachable), and the dedicated L2 temporary data roots (`dirname(socket)`, optional `l2_temp_root`, `$ASSET_KERNEL_L2_TEMP_ROOT`, and `~/.cache/persona-asset-kernel/l2-tmp`), and refuses a launch whose working directory is controlled. A fresh PID namespace stops `/proc/<pid>/root` of host processes from bypassing the masks.

## L1 Sidecar access and guidance

`l1.sock` is the only kernel entry. The plugin adds one MCP server named `asset_kernel` next to the CLI's own servers:

- `claude-code`: `--mcp-config` (merged with BotMux's strict MCP set). When `instructions_file` or `l1_path_guidance` is enabled, the plugin appends the Sidecar rules to an existing `--append-system-prompt` value (preserving BotMux's own routing prompt) or inserts `--append-system-prompt` if absent.
- `codex`: `-c mcp_servers.asset_kernel.*`, with `tool_timeout_sec` set from `call_timeout_seconds`. `codex` has no safe append-only system-prompt CLI flag, so `beforeAgentSpawn` leaves `codex` prompt flags untouched and passes `ASSET_KERNEL_L1_INSTRUCTIONS` to `mcp.mjs` (which surfaces `instructions` on MCP `initialize`).
- `pi`: `--extension mcp.mjs`, one persistent connection for all calls; `isError`, `structuredContent` and RPC error codes pass through. Because BotMux pins `BOTMUX_APPEND_SYSTEM_PROMPT` to the host value after `beforeAgentSpawn`, Sidecar instructions for `pi` are passed in `ASSET_KERNEL_L1_INSTRUCTIONS` and appended by `mcp.mjs` during `before_agent_start`.
- `antigravity`: no per-process MCP or system-prompt append flag; register `node <plugin>/mcp.mjs` once in its MCP config file. `beforeAgentSpawn` passes the resolved instructions in `ASSET_KERNEL_L1_INSTRUCTIONS`, alongside `ASSET_KERNEL_L1_SOCKET` and `ASSET_KERNEL_L1_POLICY`.

`mcp.mjs` run as a command is the stdio bridge. It checks the socket owner and mode `0600`, verifies `serverInfo.name` and the exact 2-tool allowlist (`['l2_worker_run', 'list_assets']`) before serving, skips blank lines, honours backpressure, validates `asset_ref` and `mode` (`research` | `doc` | `code`), and preflights every `tools/call` with the same path/host/credential rules as the Go server (CJK-adjacent absolute paths included) plus the configured domains and secrets.

Reliability semantics (WP-07, aligned with the Go bridge and kernel Scanner):

- **Progress keepalive**: any request carrying `params._meta.progressToken` gets `notifications/progress` every 60 s while it is in flight; the ticker stops on the final response or cancellation. Idle sessions emit nothing, so a 15-minute idle close is not masked. The interval is injectable via `ASSET_KERNEL_BRIDGE_PROGRESS_MS` for tests.
- **Reconnect**: the first connect failure exits `69` immediately. After a successful connect, a lost upstream is retried forever with exponential backoff capped at 5 s until stdin EOF, cancellation, or an explicit `ASSET_KERNEL_BRIDGE_RECONNECT_MAX_ELAPSED_MS` window. Reconnect replays the client `initialize` with a stable per-bridge `clientInfo.bridgeInstanceId`; the kernel keys the per-instance worker budget on that id, so a reconnect (including the server's 15-minute idle close) does not reset the session budget.
- **Transport error `-32010`**: a lost connection is reported as `-32010 KERNEL_TRANSPORT_CONNECTION_LOST` (never the policy code `-32001`) with `recoverable`, `retryable`, `safe_to_retry` and `retry_after_ms`. Only `initialize`, `tools/list` and `list_assets` are auto-retried once after reconnect; `l2_worker_run` is never replayed.
- **Frame cap**: Go bridge, Node bridge and kernel Scanner share `MAX_FRAME_BYTES = 8 MiB`. A 9–16 MiB frame is answered with `-32011 JSON_FRAME_TOO_LARGE` (`recoverable: true`) and the connection stays open, so an oversized frame cannot force a budget-resetting reconnect.

Default call timeout is 2400 s, above the kernel's default 1800 s session safety limit (`agent_max_session_seconds`) plus synthesis and redaction rewrites. `claude-code` launches also receive `CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT` (default 2700 s, strictly above the Codex `tool_timeout_sec=2400`), so the stdio idle timeout cannot cut a progressing call. Since 0.3.10 a progressing worker session is no longer cut at a fixed wall clock; it ends on its own, after the kernel's idle limit without progress, or at that safety limit. Raise `call_timeout_seconds` when a pool sets a longer `agent_max_session_seconds`, and never set it below the pool's safety limit.

## Host matrix and serial hosts

`index.mjs --check` is read-only and additionally reports the cross-host matrix (`hostMatrix` in `--json`): agy/Antigravity registration in `~/.gemini/config/mcp_config.json` and its `timeoutSeconds`, Codex `tool_timeout_sec`, the Claude Code idle timeout (plugin-injected and `settings.json` override), and the Persona extension manifest plus `l1.sock` presence/mode. All paths derive from `HOME`/`XDG_RUNTIME_DIR` so tests run against temp fixtures. For `agy`/`pi` the injected guidance appends a serial-dispatch rule (one call at a time, merge same-asset questions instead of fragmenting); `claude-code` and `codex` keep the parallel-dispatch guidance.

## BotMux PR #5143 compatibility & conflict preflight

BotMux's runtime-plugin contract (`BOTMUX_RUNTIME_PLUGIN`) is **mutually exclusive** with both the built-in file sandbox and mandatory credential-only isolation, and requires an immutable load snapshot in the plugin directory (`.<base>.botmux-snap-<hash>.mjs`). Both install-time self-check (`--check`) and `beforeAgentSpawn` fail closed with exact file paths, bot names, and remediation when any of the following conflicts are present:

1. **Built-in file sandbox**:
   - `BOTMUX_SANDBOX` set to any active/invalid value (anything other than unset, `""`, `0`, or `false`) in the environment or `~/.botmux/.env`.
   - Any bot in `~/.botmux/bots.json` (or `BOTS_CONFIG`), or top-level `~/.botmux/config.json`, with `sandbox` set to anything other than `off`/`false`/absent, or legacy `readIsolation: true`.
2. **Mandatory credential-only isolation**:
   - Host device credential files `~/.botmux/device-auth/device.json` or legacy `~/.botmux/device.json` (checked with `lstat` no-follow, including under `dirname(SESSION_DATA_DIR)`).
   - Host marker file `~/.botmux/.device-credential-isolation`.
   - Active `protectedMcpPolicy` in `bots.json` / `config.json`, or `protectedMcpCapabilities` in `config.json`.
3. **Snapshot binding & protected env channels**:
   - The plugin directory must belong to root or the current user, not be group/world-writable, and remain writable by the current user so BotMux can write its content-addressed `.botmux-snap-*` file. The plugin validates its actual loaded entry path via `import.meta.url` instead of assuming the basename is `index.mjs`.
   - `controlled_env_keys` must not include `BOTMUX_PI_INITIAL_PROMPT_FILE` or any other key in `PROTECTED_BOTMUX_ENV_KEYS`.

## Setup

1. Linux `bwrap` (or macOS `/usr/bin/sandbox-exec`, optional `sandbox_exec` config key) and Node.js >= 20 at non-symlinked paths whose file and parent directories are not group- or world-writable (sticky directories and macOS Homebrew admin dirs excepted); the direct parent must belong to root or the current user. Keep `integrations/botmux/` user-writable (e.g. mode `0700` or `0755`) so BotMux can create immutable load snapshots.
2. A running kernel listening on `l1.sock` in a `0700` directory owned by the current user, for example `persona-asset-kernel mcp-serve --l1-socket /run/asset-kernel/private/l1.sock`.
3. Copy [`config.example.json`](config.example.json) to `integrations/botmux/config.json` (mode `0600`, gitignored). Unknown keys are rejected so a typo cannot silently drop a mask. `node` defaults to the BotMux daemon's Node.js.
4. Run the preflight conflict check before enabling the plugin:

```bash
node integrations/botmux/index.mjs --check --config /abs/path/to/integrations/botmux/config.json
# Add --check-socket once persona-asset-kernel mcp-serve is running, or --json for machine output
```

5. Persist the absolute plugin path in `~/.botmux/.env`:

```bash
BOTMUX_RUNTIME_PLUGIN=/abs/path/to/persona-asset-kernel/integrations/botmux/index.mjs
```

Unset, empty, or `off` keeps BotMux's direct launch.

## Verification

```bash
# Unit tests plus real sandbox smoke tests (bwrap on Linux; /usr/bin/sandbox-exec on macOS)
node --test integrations/botmux/integration.test.mjs

# Cross-language sync with the Go server registration and shared preflight cases
go test -race -count=1 ./internal/mcp/...
```
