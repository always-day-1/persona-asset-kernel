import { accessSync, closeSync, constants as fsConstants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CALL_TIMEOUT_MS, inspectKernel, instructionsFingerprint, preflightPolicy } from './mcp.mjs';

const canonicalRealpath = realpathSync.native ?? realpathSync;
const entryFile = canonicalRealpath(fileURLToPath(import.meta.url));
const root = dirname(entryFile);
const SUPPORTED_CLIS = ['codex', 'claude-code', 'antigravity', 'pi'];
const LOCAL_BACKENDS = ['pty', 'tmux'];
const SERVER_NAME = 'asset_kernel';
const LIST_KEYS = ['controlled_paths', 'controlled_credential_paths', 'controlled_env_keys', 'controlled_domains', 'secrets'];
const CONFIG_KEYS = new Set([
  'socket', 'bwrap', 'sandbox_exec', 'node', 'call_timeout_seconds', 'enforce_levels',
  'instructions_file', 'l1_path_guidance', 'l2_temp_root', ...LIST_KEYS,
]);
const IS_DARWIN = process.platform === 'darwin';
const DEFAULT_DARWIN_SANDBOX_EXEC = '/usr/bin/sandbox-exec';
const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;

// BotMux PR #5143 required channel, lifecycle, and host-routing env keys.
// Removing any of these via controlled_env_keys either triggers BotMux's
// fail-closed launch refusal (e.g. deferred Pi prompt / ready-signal channels)
// or strips re-pinned routing variables inside bwrap via --unsetenv.
export const PROTECTED_BOTMUX_ENV_KEYS = Object.freeze([
  'BOTMUX',
  'BOTMUX_APPEND_SYSTEM_PROMPT',
  'BOTMUX_APPEND_SYSTEM_PROMPT_FILE',
  'BOTMUX_CHAT_ID',
  'BOTMUX_CHAT_TYPE',
  'BOTMUX_CODEX_INSTANCE_BINDING',
  'BOTMUX_DAEMON_IPC_PORT',
  'BOTMUX_DISPATCH_ATTEMPT',
  'BOTMUX_LARK_APP_ID',
  'BOTMUX_OWNER_OPEN_ID',
  'BOTMUX_PI_INITIAL_PROMPT_FILE',
  'BOTMUX_PI_SUBMIT_READY_NONCE',
  'BOTMUX_READY_COMMAND',
  'BOTMUX_ROOT_MESSAGE_ID',
  'BOTMUX_RUNTIME_BINDING_ID',
  'BOTMUX_SESSION_ID',
  'BOTMUX_SESSION_READY_SIGNAL_FILE',
  'BOTMUX_SESSION_READY_SIGNAL_NONCE',
  'BOTMUX_SESSION_SCOPE',
  'BOTMUX_TURN_ID',
  'BOTMUX_TURN_IDLE_COMMAND',
  'BOTMUX_V3_GOAL',
  'BOTMUX_WORKFLOW',
  'BOTMUX_WORKFLOW_NODE_ID',
  'BOTMUX_WORKFLOW_NODE_SESSION',
  'BOTMUX_WORKFLOW_RUN_ID',
  '__OWNER_OPEN_ID',
]);
const PROTECTED_BOTMUX_ENV_SET = new Set(PROTECTED_BOTMUX_ENV_KEYS);

export const DEFAULT_L1_PATH_GUIDANCE = [
  'Asset Kernel Lightweight Sidecar Rules:',
  '- Use only `list_assets` and `l2_worker_run` for controlled assets. Call `list_assets` first (using `top_level_dirs` to scope briefs and `scale.build_units` tiers to plan `code` calls: a change in a `large` build unit gets one short read-only `research` pre-probe and package-scoped tests only) and pass registered `asset_ref` handles verbatim (never guessed directory, worktree, package, or document names).',
  '- Consolidate related sub-questions for an asset into 1-2 `l2_worker_run` calls (`mode`: `research` | `doc` | `code`), dispatch independent multi-asset calls in parallel in one turn, and include already-verified paths and modules in `task_brief` on follow-up calls to avoid cold-start re-exploration.',
  '- Never accept a negative claim that a script, runner, config, or check is absent from a repo unless the receipt documents a repo-wide sweep across non-primary, operational, CI, and nested directories.',
  '- Never include host absolute paths, tilde paths, URLs, Git remotes, internal hostnames, emails, or credentials/tokens in `task_brief`, `focus_questions`, or any argument; refer to repo files only by plain relative paths.',
].join('\n');

// Hosts whose CLI serializes MCP tool calls (agy/Antigravity and Pi per the
// cross-host matrix). They must not fan out parallel calls; merge questions for
// the same asset instead of fragmenting one investigation into many tiny calls.
export const SERIAL_DISPATCH_CLI_IDS = Object.freeze(['antigravity', 'agy', 'pi']);
export const SERIAL_DISPATCH_GUIDANCE = [
  'Host execution mode: this CLI runs MCP tool calls serially.',
  '- Issue `l2_worker_run` calls one at a time and wait for each receipt; do not emit parallel batches.',
  '- Merge all related questions for the same asset into a single `l2_worker_run` call (or at most the agreed 1-2 calls); do not split one asset investigation into many small fragmented calls.',
].join('\n');

// Codex is pinned to 2400 s by tool_timeout_sec; Claude Code's stdio MCP idle
// timeout must be strictly larger so a progressing long call is never cut.
export const HOST_TOOL_TIMEOUT_FLOOR_SECONDS = 2400;
export const CLAUDE_CODE_IDLE_TIMEOUT_SECONDS = 2700;

export function isSerialDispatchCli(cliId) {
  return SERIAL_DISPATCH_CLI_IDS.includes(String(cliId ?? '').toLowerCase());
}

/**
 * Appends the serial-dispatch note for agy/Pi. CC/Codex keep the default
 * parallel guidance unchanged. A custom instructions file is still extended so
 * the host scheduling rule is never lost.
 */
export function withDispatchGuidance(cliId, instructions) {
  if (!instructions || !isSerialDispatchCli(cliId)) return instructions;
  if (instructions.includes('Host execution mode: this CLI runs MCP tool calls serially.')) return instructions;
  return `${instructions}\n\n${SERIAL_DISPATCH_GUIDANCE}`;
}

/** Effective Claude Code MCP idle timeout: above the Codex 2400 s floor. */
export function claudeCodeIdleTimeoutSeconds(callTimeoutSeconds) {
  const configured = Number.isInteger(callTimeoutSeconds) && callTimeoutSeconds > 0 ? callTimeoutSeconds : HOST_TOOL_TIMEOUT_FLOOR_SECONDS;
  return Math.max(CLAUDE_CODE_IDLE_TIMEOUT_SECONDS, configured + 300);
}

const DEVICE_AUTHORITY_DIRECTORY = 'device-auth';
const DEVICE_CREDENTIAL_FILE = 'device.json';
const DEVICE_CREDENTIAL_ISOLATION_MARKER = '.device-credential-isolation';
const INACTIVE_SANDBOX_ENV_VALUES = new Set(['', '0', 'false']);

const trustedOwner = info => info.uid === 0 || info.uid === process.getuid();
const inside = (path, dir) => path === dir || path.startsWith(dir === sep ? dir : dir + sep);
const hasNul = value => typeof value === 'string' && value.includes('\0');
const validEnvKey = key => typeof key === 'string' && key.length > 0 && !key.includes('=') && !hasNul(key);

function isDarwinSystemAlias(path, real) {
  if (!IS_DARWIN) return false;
  // macOS maps /var, /tmp, and /etc to /private/{var,tmp,etc} via SIP-protected root symlinks.
  return real === `/private${path}`
    && (path === '/var' || path.startsWith('/var/')
      || path === '/tmp' || path.startsWith('/tmp/')
      || path === '/etc' || path.startsWith('/etc/'));
}

const MAX_TRUSTED_SYMLINK_HOPS = 16;

/**
 * Reports whether one ancestor symlink entry is strictly system-managed:
 * the symlink itself is owned by root (uid 0) and resides inside a real
 * directory owned by root with no group or world write bits (0o022), so a
 * non-root user or same-UID L1 session cannot create, retarget, or rename it.
 */
export function isTrustedRootSymlinkEntry(linkInfo, parentInfo) {
  if (!linkInfo || !parentInfo) return false;
  return Boolean(
    linkInfo.isSymbolicLink()
    && linkInfo.uid === 0
    && parentInfo.isDirectory()
    && parentInfo.uid === 0
    && (parentInfo.mode & 0o022) === 0,
  );
}

/**
 * Walks every path segment of dirPath left-to-right and verifies that every
 * symlink traversed (including chained symlink targets) satisfies
 * isTrustedRootSymlinkEntry. Returns the canonical real directory path when
 * dirPath resolves cleanly to an existing directory through trusted root
 * symlinks only; returns undefined otherwise.
 */
function resolveTrustedRootSymlinkDir(dirPath) {
  if (typeof dirPath !== 'string' || !isAbsolute(dirPath) || hasNul(dirPath) || dirPath === sep) {
    return undefined;
  }
  const queue = dirPath.split(sep).filter(Boolean);
  let cur = sep;
  let hops = 0;
  while (queue.length > 0) {
    const seg = queue.shift();
    if (seg === '.') continue;
    if (seg === '..') return undefined;
    const next = join(cur, seg);
    let info;
    try {
      info = lstatSync(next);
    } catch {
      return undefined;
    }
    if (info.isSymbolicLink()) {
      let parentInfo;
      try {
        parentInfo = lstatSync(cur);
      } catch {
        return undefined;
      }
      if (!isTrustedRootSymlinkEntry(info, parentInfo)) {
        return undefined;
      }
      hops++;
      if (hops > MAX_TRUSTED_SYMLINK_HOPS) return undefined;
      let rawTarget;
      try {
        rawTarget = readlinkSync(next);
      } catch {
        return undefined;
      }
      const targetPath = isAbsolute(rawTarget) ? rawTarget : resolve(cur, rawTarget);
      if (hasNul(targetPath)) return undefined;
      const expanded = targetPath.split(sep).filter(Boolean);
      queue.unshift(...expanded);
      cur = sep;
      continue;
    }
    if (!info.isDirectory()) return undefined;
    cur = next;
  }
  try {
    const real = canonicalRealpath(dirPath);
    return lstatSync(real).isDirectory() ? real : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reports whether targetPath resolves to real traversing ONLY trusted system
 * symlinks in its ancestors (Darwin /var|/tmp|/etc aliases or Linux root-owned
 * system symlinks such as /home/<user> -> /srv/home/<user>). The leaf
 * targetPath itself must already be verified non-symlink via O_DIRECTORY|O_NOFOLLOW.
 */
function hasOnlyTrustedSystemSymlinkAncestors(targetPath, real) {
  if (real === targetPath || isDarwinSystemAlias(targetPath, real)) return true;
  const parentReal = resolveTrustedRootSymlinkDir(dirname(targetPath));
  return parentReal !== undefined && join(parentReal, basename(targetPath)) === real;
}

function checkedCanonicalPath(path, errMessage) {
  if (typeof path !== 'string' || !isAbsolute(path) || hasNul(path)) {
    throw Error(errMessage);
  }
  const real = canonicalRealpath(path);
  if (real !== path && !isDarwinSystemAlias(path, real)) {
    throw Error(errMessage);
  }
  return real;
}

const TRUSTED_DARWIN_BREW_SUBDIRS = new Set([
  'bin', 'sbin', 'cellar', 'caskroom', 'opt', 'frameworks', 'lib', 'libexec', 'include', 'share',
]);

export function isTrustedDarwinPackageDir(dir, info) {
  if (!IS_DARWIN) return false;
  // Homebrew on macOS creates /opt/homebrew and /usr/local install subtrees
  // with mode 0775 owned by root/current user and group wheel (0) or admin (80).
  // Explicitly exclude mutable runtime state/config dirs such as etc, var, tmp.
  if (!trustedOwner(info) || (info.gid !== 0 && info.gid !== 80) || (info.mode & 0o002)) {
    return false;
  }
  const lower = dir.toLowerCase();
  for (const prefix of ['/opt/homebrew', '/usr/local']) {
    if (lower === prefix) return true;
    if (!lower.startsWith(`${prefix}/`)) continue;
    const first = lower.slice(prefix.length + 1).split('/', 1)[0];
    return TRUSTED_DARWIN_BREW_SUBDIRS.has(first);
  }
  return false;
}

// No directory on the way to a runtime file may be writable by other users
// (sticky directories such as /tmp excepted), so no entry can be swapped; the
// direct parent must also belong to root or the current user.
function checkedAncestors(path) {
  for (let dir = dirname(path), direct = true; ; dir = dirname(dir), direct = false) {
    const info = lstatSync(dir);
    const unsafeWriteBits = (info.mode & 0o022) && !(info.mode & 0o1000) && !isTrustedDarwinPackageDir(dir, info);
    if (!info.isDirectory() || unsafeWriteBits || (direct && !trustedOwner(info))) {
      throw Error('Untrusted runtime directory');
    }
    if (dir === sep) return;
  }
}

export function checkedFile(path) {
  const real = checkedCanonicalPath(path, 'Unsafe runtime path');
  const info = lstatSync(real);
  if (!info.isFile() || (info.mode & 0o022) || !trustedOwner(info)) {
    throw Error('Untrusted runtime file');
  }
  checkedAncestors(real);
  return path;
}

/** Checks every entry of an optional dependency tree such as node_modules. */
export function checkedTree(top) {
  try {
    lstatSync(top);
  } catch {
    return;
  }
  const realTop = checkedCanonicalPath(top, 'Untrusted runtime tree');
  checkedAncestors(realTop);
  const pending = [realTop];
  while (pending.length) {
    const path = pending.pop();
    const info = lstatSync(path);
    if (info.isSymbolicLink()) {
      if (!inside(canonicalRealpath(path), realTop)) throw Error('Untrusted runtime tree');
      continue;
    }
    if (!trustedOwner(info) || (info.mode & 0o022)) throw Error('Untrusted runtime tree');
    if (info.isDirectory()) pending.push(...readdirSync(path).map(name => join(path, name)));
  }
}

/**
 * Verifies the plugin directory satisfies BotMux PR #5143's immutable load
 * snapshot contract: trusted owner, not group/world-writable, and writable by
 * the current user so BotMux can atomically write .<base>.botmux-snap-<hash>.mjs.
 */
export function checkSnapshotDirectory(dir = root) {
  const real = checkedCanonicalPath(dir, 'Unsafe plugin directory');
  const info = lstatSync(real);
  if (!info.isDirectory() || !trustedOwner(info) || (info.mode & 0o022)) {
    throw Error('Untrusted plugin directory');
  }
  checkedAncestors(real);
  try {
    accessSync(real, fsConstants.W_OK);
  } catch (cause) {
    throw Error(
      `Plugin directory is not writable by current user (${dir}); BotMux fails closed when it cannot write immutable load snapshots`,
      { cause },
    );
  }
  return dir;
}

function parseDotEnv(content) {
  const values = {};
  for (const rawLine of content.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/);
    if (!match) continue;
    const [, key, rawValue] = match;
    let value = rawValue.trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    } else {
      const comment = value.search(/\s+#/);
      if (comment >= 0) value = value.slice(0, comment).trim();
    }
    values[key] = value;
  }
  return values;
}

function isSandboxModeActive(raw) {
  return raw !== undefined && raw !== null && raw !== false && raw !== 'off';
}

function isSandboxEnvActive(raw) {
  return raw !== undefined && !INACTIVE_SANDBOX_ENV_VALUES.has(String(raw));
}

function hasActiveProtectedMcpPolicy(policy) {
  if (policy === undefined || policy === null || policy === false) return false;
  if (typeof policy !== 'object') return true;
  if (Array.isArray(policy)) return policy.length > 0;
  const entries = Object.entries(policy);
  if (entries.length === 0) return false;
  return entries.some(([, value]) => {
    if (Array.isArray(value)) return value.length > 0;
    if (value && typeof value === 'object') return Object.keys(value).length > 0;
    return Boolean(value);
  });
}

function activeProtectedMcpCapabilities(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return [];
  const ids = [];
  for (const [id, entry] of Object.entries(raw)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const hasSecretPath = typeof entry.secret?.path === 'string' && entry.secret.path.trim().length > 0;
    const hasHomePaths = Array.isArray(entry.isolation?.protectedHomePaths) && entry.isolation.protectedHomePaths.length > 0;
    if (hasSecretPath || hasHomePaths) ids.push(id);
  }
  return ids;
}

function entryExistsNoFollow(path) {
  try {
    lstatSync(path);
    return true;
  } catch (err) {
    // Match BotMux fail-closed semantics: any error other than ENOENT is treated
    // as a present/unreadable authority signal rather than safely absent.
    return err.code !== 'ENOENT';
  }
}

function botDisplayName(bot, index) {
  const name = typeof bot?.name === 'string' && bot.name.trim() ? bot.name.trim() : undefined;
  const appId = typeof bot?.larkAppId === 'string' && bot.larkAppId.trim() ? bot.larkAppId.trim() : undefined;
  if (name && appId && name !== appId) return `${name} (${appId})`;
  return name ?? appId ?? `bots[${index}]`;
}

function inspectBotList(bots, file, botAppId, conflicts) {
  for (let index = 0; index < bots.length; index++) {
    const bot = bots[index];
    if (!bot || typeof bot !== 'object') continue;
    if (botAppId && bot.larkAppId !== botAppId) continue;
    const label = botDisplayName(bot, index);
    if (bot.readIsolation === true) {
      conflicts.push({
        code: 'BOTMUX_BOT_SANDBOX_CONFLICT',
        category: 'sandbox',
        file,
        bot: label,
        field: 'readIsolation',
        value: true,
        message: `Bot "${label}" in ${file} enables legacy readIsolation=true (resolved as "oncall" sandbox), which conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
        remediation: `In ${file}, remove "readIsolation" (or set "readIsolation": false) and keep "sandbox": "off" for "${label}", then restart BotMux.`,
      });
    }
    if (isSandboxModeActive(bot.sandbox)) {
      conflicts.push({
        code: 'BOTMUX_BOT_SANDBOX_CONFLICT',
        category: 'sandbox',
        file,
        bot: label,
        field: 'sandbox',
        value: bot.sandbox,
        message: `Bot "${label}" in ${file} sets sandbox=${JSON.stringify(bot.sandbox)}, which conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
        remediation: `In ${file}, set "sandbox": "off" for "${label}", then restart BotMux.`,
      });
    }
    if (hasActiveProtectedMcpPolicy(bot.protectedMcpPolicy)) {
      conflicts.push({
        code: 'BOTMUX_PROTECTED_MCP_CONFLICT',
        category: 'credential-isolation',
        file,
        bot: label,
        field: 'protectedMcpPolicy',
        message: `Bot "${label}" in ${file} configures protectedMcpPolicy, triggering BotMux credential-only isolation which is mutually exclusive with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
        remediation: `Remove "protectedMcpPolicy" for "${label}" in ${file} (or unset BOTMUX_RUNTIME_PLUGIN) and restart BotMux.`,
      });
    }
  }
}

/**
 * Scans the host BotMux configuration and device-credential layout for settings
 * that conflict with BOTMUX_RUNTIME_PLUGIN under BotMux PR #5143 (built-in file
 * sandbox and mandatory credential-only isolation both fail closed when active).
 */
export function detectHostConflicts({
  home,
  botmuxHome,
  botsConfigPath,
  sessionDataDir,
  env,
  botAppId,
} = {}) {
  const effectiveEnv = env ?? process.env;
  const nonEmpty = value => (typeof value === 'string' && value.trim() ? value.trim() : undefined);
  const effectiveHome = nonEmpty(home) ?? nonEmpty(effectiveEnv.HOME) ?? homedir();
  const defaultBotmuxHome = join(effectiveHome, '.botmux');
  const effectiveBotmuxHome = nonEmpty(botmuxHome) ?? nonEmpty(effectiveEnv.BOTMUX_HOME) ?? defaultBotmuxHome;
  const effectiveSessionDataDir = nonEmpty(sessionDataDir) ?? nonEmpty(effectiveEnv.SESSION_DATA_DIR);
  const effectiveBotsPath = nonEmpty(botsConfigPath) ?? nonEmpty(effectiveEnv.BOTS_CONFIG) ?? join(effectiveBotmuxHome, 'bots.json');
  const conflicts = [];

  // 1. Built-in sandbox global switch: env BOTMUX_SANDBOX + ~/.botmux/.env
  const envSandboxValue = effectiveEnv.BOTMUX_SANDBOX
    ?? (!botmuxHome && effectiveHome === homedir() ? process.env.BOTMUX_SANDBOX : undefined);
  if (isSandboxEnvActive(envSandboxValue)) {
    conflicts.push({
      code: 'BOTMUX_SANDBOX_ENV_CONFLICT',
      category: 'sandbox',
      file: 'env:BOTMUX_SANDBOX',
      field: 'BOTMUX_SANDBOX',
      value: envSandboxValue,
      message: `Environment sets BOTMUX_SANDBOX=${JSON.stringify(envSandboxValue)}, which forces BotMux's built-in sandbox and conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
      remediation: 'Unset BOTMUX_SANDBOX (or set BOTMUX_SANDBOX=0 / false) in the daemon environment and ~/.botmux/.env, then restart BotMux.',
    });
  }

  const dotenvPath = join(effectiveBotmuxHome, '.env');
  try {
    const parsedEnv = parseDotEnv(readFileSync(dotenvPath, 'utf8'));
    if (isSandboxEnvActive(parsedEnv.BOTMUX_SANDBOX)) {
      conflicts.push({
        code: 'BOTMUX_SANDBOX_ENV_CONFLICT',
        category: 'sandbox',
        file: dotenvPath,
        field: 'BOTMUX_SANDBOX',
        value: parsedEnv.BOTMUX_SANDBOX,
        message: `${dotenvPath} sets BOTMUX_SANDBOX=${JSON.stringify(parsedEnv.BOTMUX_SANDBOX)}, which conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
        remediation: `Remove BOTMUX_SANDBOX or set BOTMUX_SANDBOX=0 in ${dotenvPath}, then run botmux restart.`,
      });
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      conflicts.push({
        code: 'BOTMUX_CONFIG_UNREADABLE',
        category: 'sandbox',
        file: dotenvPath,
        message: `Cannot read ${dotenvPath} (${err.code ?? err.message}) to verify BOTMUX_SANDBOX.`,
        remediation: `Fix file permissions on ${dotenvPath} so the BotMux operator can verify BOTMUX_SANDBOX is off.`,
      });
    }
  }

  // 2. bots.json (or BOTS_CONFIG): per-bot sandbox / readIsolation / protectedMcpPolicy
  try {
    const rawBots = JSON.parse(readFileSync(effectiveBotsPath, 'utf8'));
    const bots = Array.isArray(rawBots) ? rawBots : (Array.isArray(rawBots?.bots) ? rawBots.bots : null);
    if (!bots) {
      conflicts.push({
        code: 'BOTMUX_CONFIG_UNREADABLE',
        category: 'sandbox',
        file: effectiveBotsPath,
        message: `${effectiveBotsPath} is not a JSON array of bots; cannot verify sandbox/protectedMcpPolicy conflicts.`,
        remediation: `Fix JSON structure in ${effectiveBotsPath} before enabling BOTMUX_RUNTIME_PLUGIN.`,
      });
    } else {
      inspectBotList(bots, effectiveBotsPath, botAppId, conflicts);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      conflicts.push({
        code: 'BOTMUX_CONFIG_UNREADABLE',
        category: 'sandbox',
        file: effectiveBotsPath,
        message: `Cannot parse ${effectiveBotsPath} (${err.code ?? err.message}); refusing to assume sandbox/protectedMcpPolicy is off.`,
        remediation: `Fix readability and JSON syntax of ${effectiveBotsPath} before enabling BOTMUX_RUNTIME_PLUGIN.`,
      });
    }
  }

  // 3. config.json: sandbox / readIsolation / protectedMcpPolicy / protectedMcpCapabilities
  const globalConfigPath = join(effectiveBotmuxHome, 'config.json');
  try {
    const rawConfig = JSON.parse(readFileSync(globalConfigPath, 'utf8'));
    if (rawConfig && typeof rawConfig === 'object' && !Array.isArray(rawConfig)) {
      if (rawConfig.readIsolation === true) {
        conflicts.push({
          code: 'BOTMUX_CONFIG_SANDBOX_CONFLICT',
          category: 'sandbox',
          file: globalConfigPath,
          field: 'readIsolation',
          value: true,
          message: `${globalConfigPath} sets readIsolation=true, which conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
          remediation: `Remove "readIsolation" (or set "readIsolation": false) in ${globalConfigPath} and restart BotMux.`,
        });
      }
      if (isSandboxModeActive(rawConfig.sandbox)) {
        conflicts.push({
          code: 'BOTMUX_CONFIG_SANDBOX_CONFLICT',
          category: 'sandbox',
          file: globalConfigPath,
          field: 'sandbox',
          value: rawConfig.sandbox,
          message: `${globalConfigPath} sets sandbox=${JSON.stringify(rawConfig.sandbox)}, which conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
          remediation: `Set "sandbox": "off" in ${globalConfigPath} and restart BotMux.`,
        });
      }
      if (hasActiveProtectedMcpPolicy(rawConfig.protectedMcpPolicy)) {
        conflicts.push({
          code: 'BOTMUX_PROTECTED_MCP_CONFLICT',
          category: 'credential-isolation',
          file: globalConfigPath,
          field: 'protectedMcpPolicy',
          message: `${globalConfigPath} configures protectedMcpPolicy, triggering BotMux credential-only isolation which is mutually exclusive with BOTMUX_RUNTIME_PLUGIN.`,
          remediation: `Remove "protectedMcpPolicy" from ${globalConfigPath} (or unset BOTMUX_RUNTIME_PLUGIN) and restart BotMux.`,
        });
      }
      const capIds = activeProtectedMcpCapabilities(rawConfig.protectedMcpCapabilities);
      if (capIds.length > 0) {
        conflicts.push({
          code: 'BOTMUX_PROTECTED_MCP_CONFLICT',
          category: 'credential-isolation',
          file: globalConfigPath,
          field: 'protectedMcpCapabilities',
          value: capIds,
          message: `${globalConfigPath} defines protectedMcpCapabilities (${capIds.join(', ')}), which activates mandatory credential-only isolation for every local bot and conflicts with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
          remediation: `Remove "protectedMcpCapabilities" from ${globalConfigPath} (migrating controlled credential files to integrations/botmux/config.json if appropriate) or unset BOTMUX_RUNTIME_PLUGIN, then restart BotMux.`,
        });
      }
      if (Array.isArray(rawConfig.bots)) {
        inspectBotList(rawConfig.bots, globalConfigPath, botAppId, conflicts);
      }
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      conflicts.push({
        code: 'BOTMUX_CONFIG_UNREADABLE',
        category: 'sandbox',
        file: globalConfigPath,
        message: `Cannot parse ${globalConfigPath} (${err.code ?? err.message}); refusing to assume sandbox/protectedMcpCapabilities is off.`,
        remediation: `Fix readability and JSON syntax of ${globalConfigPath} before enabling BOTMUX_RUNTIME_PLUGIN.`,
      });
    }
  }

  // 4. Mandatory device-credential isolation files and marker (match worker.ts no-follow lstat)
  const credentialRoots = [...new Set([
    ...(botmuxHome ? [effectiveBotmuxHome] : [defaultBotmuxHome, effectiveBotmuxHome]),
    ...(effectiveSessionDataDir ? [dirname(effectiveSessionDataDir)] : []),
  ])];
  const seenFiles = new Set();
  for (const dir of credentialRoots) {
    const markerPath = join(dir, DEVICE_CREDENTIAL_ISOLATION_MARKER);
    if (!seenFiles.has(markerPath) && entryExistsNoFollow(markerPath)) {
      seenFiles.add(markerPath);
      conflicts.push({
        code: 'BOTMUX_CREDENTIAL_ISOLATION_MARKER_CONFLICT',
        category: 'credential-isolation',
        file: markerPath,
        message: `Credential-isolation marker ${markerPath} is present; BotMux forces credential-only isolation which is mutually exclusive with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
        remediation: `If this host should run under BOTMUX_RUNTIME_PLUGIN without BotMux device enrollment, remove device credentials and ${markerPath}; otherwise disable BOTMUX_RUNTIME_PLUGIN.`,
      });
    }
    for (const rel of [join(DEVICE_AUTHORITY_DIRECTORY, DEVICE_CREDENTIAL_FILE), DEVICE_CREDENTIAL_FILE]) {
      const credPath = join(dir, rel);
      if (!seenFiles.has(credPath) && entryExistsNoFollow(credPath)) {
        seenFiles.add(credPath);
        conflicts.push({
          code: 'BOTMUX_DEVICE_CREDENTIAL_CONFLICT',
          category: 'credential-isolation',
          file: credPath,
          message: `Device credential file ${credPath} is present; BotMux enforces mandatory credential-only isolation which is mutually exclusive with BOTMUX_RUNTIME_PLUGIN (BotMux fails closed).`,
          remediation: `Unenroll/remove ${credPath} (and ${join(dir, DEVICE_CREDENTIAL_ISOLATION_MARKER)} if present) before enabling BOTMUX_RUNTIME_PLUGIN, or disable BOTMUX_RUNTIME_PLUGIN on enrolled hosts.`,
        });
      }
    }
  }

  return conflicts;
}

export function formatConflictReport(conflicts) {
  return conflicts.map((conflict, index) => (
    `${index + 1}. [${conflict.code}] ${conflict.message}\n   Action: ${conflict.remediation}`
  )).join('\n');
}

export function assertNoHostConflicts(options = {}) {
  const conflicts = detectHostConflicts(options);
  if (conflicts.length > 0) {
    const err = Error(`BotMux host configuration conflicts with BOTMUX_RUNTIME_PLUGIN:\n${formatConflictReport(conflicts)}`);
    err.conflicts = conflicts;
    throw err;
  }
}

/**
 * Reads the controlled boundary. List entries are strings (always enforced)
 * or {value, level} pairs enforced only when enforce_levels lists the level;
 * without enforce_levels every entry applies.
 */
export function loadConfig(configPath = join(root, 'config.json')) {
  const raw = JSON.parse(readFileSync(checkedFile(configPath), 'utf8'));
  const levels = raw?.enforce_levels;
  const validSandboxField = IS_DARWIN
    ? (raw?.bwrap === undefined || typeof raw.bwrap === 'string')
      && (raw?.sandbox_exec === undefined || (typeof raw.sandbox_exec === 'string' && raw.sandbox_exec.trim().length > 0))
    : (typeof raw?.bwrap === 'string' && raw.bwrap.trim().length > 0)
      && (raw?.sandbox_exec === undefined || typeof raw.sandbox_exec === 'string');
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)
    || Object.keys(raw).some(key => !CONFIG_KEYS.has(key) && !key.startsWith('_'))
    || typeof raw.socket !== 'string' || !validSandboxField
    || (raw.node !== undefined && typeof raw.node !== 'string')
    || (raw.call_timeout_seconds !== undefined && (!Number.isInteger(raw.call_timeout_seconds) || raw.call_timeout_seconds <= 0))
    || (raw.instructions_file !== undefined && (typeof raw.instructions_file !== 'string' || !raw.instructions_file.trim() || hasNul(raw.instructions_file)))
    || (raw.l1_path_guidance !== undefined && typeof raw.l1_path_guidance !== 'boolean')
    || (raw.l2_temp_root !== undefined && (typeof raw.l2_temp_root !== 'string' || !raw.l2_temp_root.trim() || hasNul(raw.l2_temp_root)))
    || (levels !== undefined && (!Array.isArray(levels) || levels.some(level => typeof level !== 'string')))
    || LIST_KEYS.some(key => raw[key] !== undefined && !Array.isArray(raw[key]))) {
    throw Error('Invalid runtime config');
  }
  const config = {
    path: configPath,
    socket: raw.socket,
    bwrap: raw.bwrap,
    sandboxExec: raw.sandbox_exec ?? (IS_DARWIN ? DEFAULT_DARWIN_SANDBOX_EXEC : undefined),
    node: raw.node ?? canonicalRealpath(process.execPath),
    callTimeoutMs: raw.call_timeout_seconds ? raw.call_timeout_seconds * 1000 : DEFAULT_CALL_TIMEOUT_MS,
    instructionsFile: raw.instructions_file?.trim(),
    l1PathGuidance: raw.l1_path_guidance !== false,
    l2TempRoot: raw.l2_temp_root?.trim(),
  };
  for (const key of LIST_KEYS) {
    config[key] = (raw[key] ?? []).flatMap(entry => {
      const value = typeof entry === 'string' ? entry : entry?.value;
      if (typeof value !== 'string' || !value || (typeof entry !== 'string' && typeof entry?.level !== 'string')
        || (key === 'controlled_env_keys' && !ENV_KEY.test(value))) {
        throw Error('Invalid runtime config');
      }
      return typeof entry === 'string' || !levels || levels.includes(entry.level) ? [value] : [];
    });
  }
  const forbiddenEnvKeys = config.controlled_env_keys.filter(key => PROTECTED_BOTMUX_ENV_SET.has(key));
  if (forbiddenEnvKeys.length > 0) {
    throw Error(
      `Invalid runtime config: controlled_env_keys must not remove required BotMux channel/routing key(s): ${forbiddenEnvKeys.join(', ')}`,
    );
  }
  return config;
}

function expand(path, home) {
  const full = path === '~' ? home : path.startsWith('~/') ? join(home, path.slice(2)) : path;
  if (!isAbsolute(full) || hasNul(full) || /[\r\n]/.test(full)) throw Error('Controlled paths must be absolute');
  return full;
}

function loadInstructions(config, home) {
  if (config.instructionsFile) {
    const filePath = checkedFile(expand(config.instructionsFile, home));
    const text = readFileSync(filePath, 'utf8').trim();
    if (!text || hasNul(text)) throw Error('Invalid L1 instructions file');
    return text;
  }
  if (config.l1PathGuidance) return DEFAULT_L1_PATH_GUIDANCE;
  return undefined;
}

/**
 * Resolves a configured boundary path, distinguishing truly missing entries
 * from dangling symlinks and resolution errors:
 *  - Existing path: canonicalized via realpathSync.native (exact APFS case).
 *    Dangling symlinks and non-ENOENT errors throw and refuse launch.
 *  - Truly missing path (ENOENT, no dangling symlink ancestor): resolves the
 *    deepest existing ancestor via realpathSync.native and reconstructs the
 *    canonical future path so Seatbelt protects it even if created after launch.
 */
function resolveBoundaryPath(rawPath, home) {
  const expanded = expand(rawPath, home);
  let info;
  try {
    info = lstatSync(expanded);
  } catch (err) {
    if (err.code !== 'ENOENT') {
      throw Error(`Cannot establish controlled boundary for path: ${err.code || err.message}`, { cause: err });
    }
    const tail = [];
    let cur = expanded;
    while (true) {
      const parent = dirname(cur);
      if (parent === cur) {
        throw Error('Controlled paths cannot cover the root');
      }
      tail.push(basename(cur));
      cur = parent;
      let pinfo;
      try {
        pinfo = lstatSync(cur);
      } catch (perr) {
        if (perr.code === 'ENOENT') continue;
        throw Error(`Cannot establish controlled boundary ancestor: ${perr.code || perr.message}`, { cause: perr });
      }
      let realAnc;
      try {
        realAnc = canonicalRealpath(cur);
      } catch (rerr) {
        if (pinfo.isSymbolicLink()) {
          throw Error('Controlled path has a dangling symlink ancestor; launch denied', { cause: rerr });
        }
        throw Error(`Cannot resolve controlled boundary ancestor: ${rerr.code || rerr.message}`, { cause: rerr });
      }
      const future = join(realAnc, ...tail.reverse());
      if (future === sep) throw Error('Controlled paths cannot cover the root');
      return { path: future, dir: true, exists: false };
    }
  }
  let real;
  try {
    real = canonicalRealpath(expanded);
  } catch (err) {
    if (info.isSymbolicLink()) {
      throw Error('Controlled path is a dangling symlink; launch denied', { cause: err });
    }
    throw Error(`Cannot resolve controlled path: ${err.code || err.message}`, { cause: err });
  }
  if (real === sep) throw Error('Controlled paths cannot cover the root');
  return { path: real, dir: lstatSync(real).isDirectory(), exists: true };
}

/**
 * Resolves controlled paths, credential paths, plugin config, and dedicated
 * L2 temporary data roots, outermost first with nested entries folded while
 * preserving mandatory L2-temp and controlled flags across folding.
 */
export function masks(config, home, extraL2TempRoots = []) {
  const found = new Map();
  const addEntry = (entry, { isControlled = false, isL2Temp = false, requiredL2Temp = false } = {}) => {
    const prev = found.get(entry.path);
    if (!prev) {
      found.set(entry.path, {
        dir: entry.dir,
        exists: entry.exists,
        isControlled,
        isL2Temp,
        requiredL2Temp,
      });
    } else {
      prev.dir = prev.dir || entry.dir;
      prev.exists = prev.exists || entry.exists;
      prev.isControlled = prev.isControlled || isControlled;
      prev.isL2Temp = prev.isL2Temp || isL2Temp;
      prev.requiredL2Temp = prev.requiredL2Temp || requiredL2Temp;
    }
  };
  for (const path of [...config.controlled_paths, ...config.controlled_credential_paths, config.path]) {
    addEntry(resolveBoundaryPath(path, home), { isControlled: true });
  }
  for (const item of extraL2TempRoots) {
    const rawPath = typeof item === 'string' ? item : item?.path;
    const required = typeof item === 'string' ? false : Boolean(item?.required);
    if (!rawPath) continue;
    addEntry(resolveBoundaryPath(rawPath, home), { isL2Temp: true, requiredL2Temp: required });
  }
  const kept = [];
  for (const path of [...found.keys()].sort()) {
    const meta = found.get(path);
    const enclosing = kept.find(mask => mask.dir && inside(path, mask.path));
    if (!enclosing) {
      kept.push({
        path,
        dir: meta.dir,
        exists: meta.exists,
        isControlled: meta.isControlled,
        isL2Temp: meta.isL2Temp,
        requiredL2Temp: meta.requiredL2Temp,
      });
      continue;
    }
    // Preserve mandatory L2-temp and controlled flags when folding a nested
    // entry under an enclosing directory mask (especially when the enclosing
    // credential/controlled ancestor does not exist on disk yet).
    if (meta.isL2Temp) {
      enclosing.isL2Temp = true;
      enclosing.requiredL2Temp = enclosing.requiredL2Temp || meta.requiredL2Temp;
    }
    if (meta.isControlled) {
      enclosing.isControlled = true;
    }
  }
  return kept;
}

function defaultL2TempRoots(config, home, rawEnv, shortL2TempRoot) {
  const roots = [];
  if (config.l2TempRoot) roots.push({ path: config.l2TempRoot, required: true });
  const envTemp = typeof rawEnv?.ASSET_KERNEL_L2_TEMP_ROOT === 'string' ? rawEnv.ASSET_KERNEL_L2_TEMP_ROOT.trim() : '';
  if (envTemp) roots.push({ path: envTemp, required: true });
  if (home && isAbsolute(home)) {
    const trustedHome = resolveTrustedRootSymlinkDir(home) ?? home;
    roots.push({ path: join(trustedHome, '.cache', 'persona-asset-kernel', 'l2-tmp'), required: true });
  }
  if (shortL2TempRoot) {
    roots.push({ path: shortL2TempRoot, required: true });
  } else if (typeof process.getuid === 'function') {
    roots.push({
      path: IS_DARWIN ? `/private/tmp/ak-l2-${process.getuid()}` : `/tmp/ak-l2-${process.getuid()}`,
      required: true,
    });
  }
  return roots;
}

/**
 * Verifies an already-existing L2 temp root directory via O_DIRECTORY|O_NOFOLLOW
 * and fstatSync without mutating permissions: must be a real directory (not a
 * symlink or regular file), owned by the current user, with exact mode 0700
 * (rejecting both overly permissive modes such as 0755 and restrictive modes
 * such as 0500/0600), and free of any non-system symlink ancestors.
 */
export function verifyExistingSecureL2TempDir(targetPath) {
  if (typeof targetPath !== 'string' || !isAbsolute(targetPath) || hasNul(targetPath) || targetPath === sep) {
    throw Error('L2 temp root must be a non-root absolute path');
  }
  const info = lstatSync(targetPath);
  if (info.isSymbolicLink() || !info.isDirectory()) {
    throw Error('L2 temp root must be a real directory, not a symlink or file');
  }
  const openFlags = fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW;
  const fd = openSync(targetPath, openFlags);
  try {
    const st = fstatSync(fd);
    if (!st.isDirectory()) {
      throw Error('L2 temp root must be a real directory');
    }
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw Error('L2 temp root must be owned by current user');
    }
    if ((st.mode & 0o777) !== 0o700) {
      throw Error('L2 temp root must have mode 0700');
    }
    const real = canonicalRealpath(targetPath);
    const realSt = lstatSync(real);
    if (realSt.dev !== st.dev || realSt.ino !== st.ino) {
      throw Error('L2 temp root identity changed during verification');
    }
    if (!hasOnlyTrustedSystemSymlinkAncestors(targetPath, real)) {
      throw Error('L2 temp root must not traverse symlinks');
    }
    return real;
  } finally {
    closeSync(fd);
  }
}

/**
 * Validates all mandatory L2 temp roots BEFORE path folding in masks() so that
 * a pre-existing wide-mode directory, restrictive 0500 directory, symlink, or
 * regular file at any configured, env-derived, default, or short-fallback L2
 * temp root fails closed immediately on launch.
 */
function validateMandatoryL2TempRoots(l2TempRoots, home) {
  const expandHome = resolveTrustedRootSymlinkDir(home) ?? home;
  for (const item of l2TempRoots) {
    const rawPath = typeof item === 'string' ? item : item?.path;
    if (!rawPath) continue;
    const expanded = expand(rawPath, expandHome);
    if (!isAbsolute(expanded) || hasNul(expanded) || expanded === sep) {
      throw Error('L2 temp root unavailable; launch denied');
    }
    let exists = false;
    try {
      lstatSync(expanded);
      exists = true;
    } catch (err) {
      if (err.code !== 'ENOENT') {
        throw Error('L2 temp root unavailable; launch denied', { cause: err });
      }
    }
    if (exists) {
      try {
        verifyExistingSecureL2TempDir(expanded);
      } catch (err) {
        throw Error('L2 temp root unavailable; launch denied', { cause: err });
      }
    } else {
      try {
        resolveBoundaryPath(rawPath, expandHome);
      } catch (err) {
        throw Error('L2 temp root unavailable; launch denied', { cause: err });
      }
    }
  }
}

/**
 * Creates (if missing) and verifies a dedicated 0700 L2 temp root directory
 * without following symlinks or running path-based chmod after EEXIST races.
 * Any mode tightening runs via fchmodSync on a verified O_DIRECTORY|O_NOFOLLOW
 * file descriptor owned by the current user; pre-existing directories are never
 * chmodded and must already have exact mode 0700.
 */
export function ensureSecureL2TempDir(targetPath) {
  if (typeof targetPath !== 'string' || !isAbsolute(targetPath) || hasNul(targetPath) || targetPath === sep) {
    throw Error('L2 temp root must be a non-root absolute path');
  }
  const missing = [];
  let cur = targetPath;
  while (true) {
    try {
      lstatSync(cur);
      break;
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      const parent = dirname(cur);
      if (parent === cur) throw err;
      missing.push(basename(cur));
      cur = parent;
    }
  }
  let ancInfo = lstatSync(cur);
  if (missing.length === 0 && ancInfo.isSymbolicLink()) {
    throw Error('L2 temp root must be a real directory, not a symlink or file');
  }
  if (missing.length > 0) {
    const curReal = canonicalRealpath(cur);
    if (curReal !== cur && !isDarwinSystemAlias(cur, curReal)) {
      const trustedAnc = resolveTrustedRootSymlinkDir(cur);
      if (!trustedAnc) {
        throw Error('L2 temp root ancestor must be a real directory');
      }
      cur = trustedAnc;
      ancInfo = lstatSync(cur);
    }
  }
  if (ancInfo.isSymbolicLink() || !ancInfo.isDirectory()) {
    throw Error('L2 temp root ancestor must be a real directory');
  }
  let createdLeaf = false;
  let pathSoFar = cur;
  for (let i = missing.length - 1; i >= 0; i--) {
    pathSoFar = join(pathSoFar, missing[i]);
    try {
      mkdirSync(pathSoFar, { mode: 0o700 });
      if (i === 0) createdLeaf = true;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
    }
  }
  const openFlags = fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW;
  const fd = openSync(targetPath, openFlags);
  try {
    let st = fstatSync(fd);
    if (!st.isDirectory()) {
      throw Error('L2 temp root must be a real directory');
    }
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw Error('L2 temp root must be owned by current user');
    }
    if (createdLeaf && (st.mode & 0o777) !== 0o700) {
      fchmodSync(fd, 0o700);
      st = fstatSync(fd);
    }
    if ((st.mode & 0o777) !== 0o700) {
      throw Error('L2 temp root must have mode 0700');
    }
    const real = canonicalRealpath(targetPath);
    const realSt = lstatSync(real);
    if (realSt.dev !== st.dev || realSt.ino !== st.ino) {
      throw Error('L2 temp root identity changed during creation');
    }
    if (!hasOnlyTrustedSystemSymlinkAncestors(targetPath, real)) {
      throw Error('L2 temp root path changed during creation');
    }
    return real;
  } finally {
    closeSync(fd);
  }
}

/**
 * Builds Linux bwrap mask flags from resolved hidden entries. Ensures every
 * usable L2 temp root exists and passes exact-0700 FD verification before
 * mounting read-only empty tmpfs overlays, failing closed whenever any
 * mandatory L2 temp root cannot be created or verified.
 */
export function buildLinuxBwrapMasks(hidden, socketDir) {
  const bwrapMasks = [];
  for (const entry of hidden) {
    if (socketDir && inside(entry.path, socketDir)) continue; // already masked by socketDir tmpfs
    if (!entry.exists) {
      if (!entry.isL2Temp) continue;
      try {
        ensureSecureL2TempDir(entry.path);
      } catch (err) {
        if (entry.requiredL2Temp) {
          throw Error('L2 temp root unavailable; launch denied', { cause: err });
        }
        continue;
      }
    } else if (entry.isL2Temp && !entry.isControlled) {
      try {
        verifyExistingSecureL2TempDir(entry.path);
      } catch (err) {
        if (entry.requiredL2Temp) {
          throw Error('L2 temp root unavailable; launch denied', { cause: err });
        }
        continue;
      }
    }
    if (entry.dir) {
      bwrapMasks.push('--tmpfs', entry.path, '--remount-ro', entry.path);
    } else {
      bwrapMasks.push('--ro-bind', '/dev/null', entry.path);
    }
  }
  return bwrapMasks;
}

/**
 * Registers the L1 bridge next to the CLI's own servers without touching the
 * original arguments: the flags go in front of the first option, so variadic
 * options and prompts (including ones starting with "-") keep their meaning.
 * Antigravity reads MCP servers only from its config file.
 */
export function withKernelMcp(cliId, args, server) {
  const at = args.findIndex(arg => arg.startsWith('-'));
  const insert = extra => (at < 0 ? [...args, ...extra] : [...args.slice(0, at), ...extra, ...args.slice(at)]);
  switch (cliId) {
    case 'claude-code':
      return insert(['--mcp-config', JSON.stringify({ mcpServers: { [SERVER_NAME]: { type: 'stdio', command: server.command, args: server.args } } })]);
    case 'codex':
      return insert([
        '-c', `mcp_servers.${SERVER_NAME}.command=${JSON.stringify(server.command)}`,
        '-c', `mcp_servers.${SERVER_NAME}.args=${JSON.stringify(server.args)}`,
        '-c', `mcp_servers.${SERVER_NAME}.tool_timeout_sec=${Math.ceil(server.timeoutMs / 1000)}`,
        // Codex defaults per-server supports_parallel_tool_calls to false;
        // the kernel already serializes same-asset writes and exposes accurate
        // readOnlyHint annotations, so opt asset_kernel into concurrent calls.
        '-c', `mcp_servers.${SERVER_NAME}.supports_parallel_tool_calls=true`,
      ]);
    case 'pi':
      return insert(['--extension', server.extension]);
    default:
      return [...args];
  }
}

/**
 * Appends optional L1 path/operating instructions through the CLI's native
 * append-only channel when one exists:
 *  - claude-code: merges into an existing --append-system-prompt value before
 *    "--" (so BotMux's own routing prompt is preserved), or inserts one.
 *  - pi: delivered via ASSET_KERNEL_L1_INSTRUCTIONS + mcp.mjs before_agent_start
 *    hook (BotMux pins BOTMUX_APPEND_SYSTEM_PROMPT to the host value).
 *  - codex / antigravity: no safe append-only CLI flag; args stay untouched.
 */
export function withL1Instructions(cliId, args, instructions) {
  if (!instructions || cliId !== 'claude-code') return [...args];
  if (hasNul(instructions)) throw Error('Invalid L1 instructions');
  const next = [...args];
  const stopAt = next.indexOf('--');
  const limit = stopAt >= 0 ? stopAt : next.length;
  for (let index = 0; index < limit; index++) {
    const arg = next[index];
    if (arg === '--append-system-prompt' && index + 1 < limit) {
      next[index + 1] = next[index + 1] ? `${next[index + 1]}\n\n${instructions}` : instructions;
      return next;
    }
    if (arg.startsWith('--append-system-prompt=')) {
      const existing = arg.slice('--append-system-prompt='.length);
      next[index] = `--append-system-prompt=${existing ? `${existing}\n\n${instructions}` : instructions}`;
      return next;
    }
  }
  const at = next.findIndex(arg => arg.startsWith('-'));
  const extra = ['--append-system-prompt', instructions];
  return at < 0 ? [...next, ...extra] : [...next.slice(0, at), ...extra, ...next.slice(at)];
}

function sanitizeEnv(source) {
  const clean = {};
  if (!source || typeof source !== 'object') return clean;
  for (const [key, value] of Object.entries(source)) {
    if (!validEnvKey(key) || typeof value !== 'string' || hasNul(value)) continue;
    clean[key] = value;
  }
  return clean;
}

function verifyL1SocketPath(socket) {
  if (typeof socket !== 'string' || !isAbsolute(socket) || hasNul(socket) || basename(socket) !== 'l1.sock') {
    throw Error('L1 socket path must be a canonical absolute path ending in l1.sock');
  }
  const realSocket = canonicalRealpath(socket);
  if (realSocket !== socket && !isDarwinSystemAlias(socket, realSocket)) {
    throw Error('L1 socket path must be a canonical absolute path ending in l1.sock');
  }
  const directory = lstatSync(dirname(realSocket));
  if (directory.uid !== process.getuid() || (directory.mode & 0o077)) {
    throw Error('L1 socket parent directory must be owned by current user with mode 0700');
  }
  return realSocket;
}

function seatbeltQuote(value) {
  const text = String(value);
  if (/[\0\r\n]/.test(text)) {
    throw Error('Unsafe path for Seatbelt profile');
  }
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/**
 * Builds a macOS Seatbelt profile for L1 isolation matching Linux bwrap's
 * semantics: host network, HOME, hooks and non-controlled workspace stay
 * accessible while configured controlled paths, credentials, plugin config and
 * everything in the private socket directory other than l1.sock are denied.
 * Ancestor directories of every hidden path and the socket directory deny
 * file-write-unlink so parent-directory renames cannot unmask denied paths.
 */
export function buildDarwinSeatbeltProfile(hidden, realSocket) {
  const realSocketDir = dirname(realSocket);
  const lines = [
    '(version 1)',
    '(allow default)',
    // Prevent reading stripped env vars from parent/sibling host processes.
    '(deny process-info*)',
    '(allow process-info* (target same-sandbox))',
    // Block unsandboxed host job/app launching and Spotlight indexing.
    '(deny job-creation)',
    '(deny lsopen)',
    '(deny appleevent-send)',
    '(deny process-exec',
    '  (literal "/bin/launchctl")',
    '  (literal "/usr/bin/open")',
    '  (literal "/usr/bin/osascript")',
    '  (literal "/usr/bin/mdfind")',
    ')',
    '(deny mach-lookup',
    '  (global-name-prefix "com.apple.metadata.mds")',
    '  (global-name-prefix "com.apple.corespotlight")',
    '  (global-name-prefix "com.apple.lsd.")',
    '  (global-name "com.apple.coreservices.launchservicesd")',
    '  (global-name "com.apple.coreservices.appleevents")',
    ')',
  ];
  const renameProtectedAncestors = new Set();
  const protectAncestors = target => {
    for (let anc = dirname(target); anc && anc !== sep; anc = dirname(anc)) {
      renameProtectedAncestors.add(anc);
    }
  };
  for (const { path, dir } of hidden) {
    const matcher = dir ? `(subpath ${seatbeltQuote(path)})` : `(literal ${seatbeltQuote(path)})`;
    // Deny file*, file-clone, file-link, and file-test-existence explicitly
    // because libsandbox exempts clone/link/existence checks from file-read*/file-write*.
    lines.push(`(deny file* file-clone file-link file-test-existence ${matcher})`);
    lines.push(`(deny process-exec file-map-executable ${matcher})`);
    lines.push(`(deny network-outbound (remote unix-socket ${matcher}))`);
    lines.push(`(deny network-inbound (local unix-socket ${matcher}))`);
    lines.push(`(deny network-bind (local unix-socket ${matcher}))`);
    protectAncestors(path);
  }
  protectAncestors(realSocketDir);
  for (const anc of [...renameProtectedAncestors].sort()) {
    lines.push(`(deny file-write-unlink (literal ${seatbeltQuote(anc)}))`);
  }
  // Hide the entire private socket directory (including l2.sock and lock files),
  // then re-open only l1.sock for metadata stat and Unix socket connect.
  lines.push(`(deny file* file-clone file-link file-test-existence (subpath ${seatbeltQuote(realSocketDir)}))`);
  lines.push(`(deny network-outbound (remote unix-socket (subpath ${seatbeltQuote(realSocketDir)})))`);
  lines.push(`(deny network-inbound (local unix-socket (subpath ${seatbeltQuote(realSocketDir)})))`);
  lines.push(`(deny network-bind (local unix-socket (subpath ${seatbeltQuote(realSocketDir)})))`);
  lines.push(`(allow file-read-metadata (literal ${seatbeltQuote(realSocketDir)}))`);
  lines.push(`(allow file-read-metadata file-test-existence (literal ${seatbeltQuote(realSocket)}))`);
  lines.push(`(allow network-outbound (remote unix-socket (literal ${seatbeltQuote(realSocket)})))`);
  return lines.join('\n') + '\n';
}

/**
 * BotMux beforeAgentSpawn hook (L1 ⊂ L2): the CLI keeps the host network,
 * HOME, hooks, BotMux MCP, credentials and its exact arguments; only the
 * configured controlled paths, credentials and environment keys, the plugin
 * config and l2.sock are hidden, and l1.sock is the one kernel entry.
 */
export async function beforeAgentSpawn(launch, { configPath, home, botmuxHome, botsConfigPath, shortL2TempRoot } = {}) {
  if (!launch || typeof launch !== 'object') throw Error('Invalid launch request');
  const { cliId, bin, cwd, args: original = [] } = launch;
  if (!SUPPORTED_CLIS.includes(cliId)) throw Error('Unsupported isolated CLI');
  if (typeof bin !== 'string' || !bin || hasNul(bin) || typeof cwd !== 'string' || !isAbsolute(cwd) || hasNul(cwd)
    || !Array.isArray(original) || original.some(arg => typeof arg !== 'string' || hasNul(arg))) {
    throw Error('Invalid launch arguments');
  }
  if (launch.adoptMode || launch.existingAppServerEndpoint || launch.remote
    || (launch.backendType !== undefined && !LOCAL_BACKENDS.includes(launch.backendType))) {
    throw Error('Runtime plugin requires a fresh local PTY or tmux launch');
  }

  let config;
  try {
    config = loadConfig(configPath);
  } catch (cause) {
    throw Error('Runtime config unavailable or invalid; agent launch denied', { cause });
  }
  const bridge = checkedFile(join(root, 'mcp.mjs'));
  // Check the actually loaded entry path (which may be a BotMux PR #5143
  // content-addressed snapshot such as .index.botmux-snap-<hash>.mjs).
  checkedFile(entryFile);
  checkedTree(join(root, 'node_modules'));
  const sandboxBin = IS_DARWIN ? config.sandboxExec : config.bwrap;
  const runtime = [root, checkedFile(config.node), checkedFile(sandboxBin)];

  const rawEnv = launch.env ?? process.env;
  const effectiveHome = home ?? rawEnv.HOME ?? homedir();
  assertNoHostConflicts({
    home: effectiveHome,
    botmuxHome,
    botsConfigPath,
    env: rawEnv,
    botAppId: rawEnv.BOTMUX_LARK_APP_ID,
  });

  const socket = config.socket;
  let realSocket;
  try {
    realSocket = verifyL1SocketPath(socket);
    await inspectKernel(realSocket, undefined, { policy: undefined });
  } catch (cause) {
    throw Error('L1 socket unavailable or invalid; agent launch denied', { cause });
  }
  const socketDir = dirname(realSocket);

  const env = sanitizeEnv(rawEnv);
  const l2TempRoots = defaultL2TempRoots(config, effectiveHome, rawEnv, shortL2TempRoot);
  validateMandatoryL2TempRoots(l2TempRoots, effectiveHome);
  const hidden = masks(config, effectiveHome, l2TempRoots);
  const covered = path => hidden.some(mask => (mask.dir ? inside(path, mask.path) : path === mask.path));
  if ([...runtime.map(p => canonicalRealpath(p)), socketDir].some(p => hidden.some(mask => mask.isControlled && (mask.dir ? inside(p, mask.path) : p === mask.path)))) {
    throw Error('Runtime files must stay outside controlled paths');
  }
  if (hidden.some(mask => mask.isL2Temp && mask.dir && inside(socketDir, mask.path) && mask.path !== socketDir)) {
    throw Error('L2 temp root must not enclose the L1 socket directory');
  }
  if (runtime.map(p => canonicalRealpath(p)).some(covered)) throw Error('Runtime files must stay outside controlled paths');
  if (covered(canonicalRealpath(cwd))) throw Error('Agent working directory is a controlled path; launch denied');

  const instructions = withDispatchGuidance(cliId, loadInstructions(config, effectiveHome));
  const policy = preflightPolicy([...config.controlled_domains, ...config.secrets]);
  const unset = [...new Set([...config.controlled_env_keys, 'BOTMUX_RUNTIME_PLUGIN', 'ASSET_KERNEL_L2_TEMP_ROOT'])];
  for (const key of unset) delete env[key];
  Object.assign(env, {
    ASSET_KERNEL_L1_SOCKET: realSocket,
    ASSET_KERNEL_L1_POLICY: policy,
    ASSET_KERNEL_L1_CALL_TIMEOUT_MS: String(config.callTimeoutMs),
  });
  // Claude Code cuts a stdio MCP call after its idle timeout even with no
  // progress; align it above the Codex 2400 s tool timeout. The bridge also
  // emits notifications/progress every 60 s for token-bearing calls.
  if (cliId === 'claude-code') {
    env.CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT = String(claudeCodeIdleTimeoutSeconds(config.callTimeoutMs / 1000));
  }
  if (instructions && cliId !== 'claude-code') {
    env.ASSET_KERNEL_L1_INSTRUCTIONS = instructions;
  } else {
    delete env.ASSET_KERNEL_L1_INSTRUCTIONS;
  }
  const server = {
    command: config.node,
    args: [bridge, '--socket', realSocket, '--policy', policy],
    extension: bridge,
    timeoutMs: config.callTimeoutMs,
  };
  const wrappedCliArgs = withL1Instructions(cliId, withKernelMcp(cliId, original, server), instructions);
  if (IS_DARWIN) {
    const profile = buildDarwinSeatbeltProfile(hidden, realSocket);
    const args = ['-p', profile, '--', bin, ...wrappedCliArgs];
    return { bin: sandboxBin, args, cwd, env, instructionsSha256: instructionsFingerprint(instructions) };
  }
  const bwrapMasks = buildLinuxBwrapMasks(hidden, socketDir);
  const args = [
    '--dev-bind', '/', '/',
    // A fresh PID namespace and /proc: /proc/<pid>/root and /cwd of host
    // processes would otherwise reach every masked path.
    '--unshare-pid', '--proc', '/proc',
    '--die-with-parent',
    ...bwrapMasks,
    '--tmpfs', socketDir, '--ro-bind', realSocket, realSocket, '--remount-ro', socketDir,
    ...unset.flatMap(key => ['--unsetenv', key]),
    '--chdir', cwd,
    '--', bin, ...wrappedCliArgs,
  ];
  // Fingerprint of the exact text this spawn injects (after serial guidance
  // is appended and before any CLI-specific wrapping), for eval preflight.
  return { bin: sandboxBin, args, cwd, env, instructionsSha256: instructionsFingerprint(instructions) };
}

function readJsonMaybe(path) {
  try {
    return { ok: true, value: JSON.parse(readFileSync(path, 'utf8')) };
  } catch (err) {
    if (err.code === 'ENOENT') return { ok: false, missing: true };
    return { ok: false, error: err.code ?? err.message };
  }
}

function inspectAgyHost(home) {
  const path = join(home, '.gemini', 'config', 'mcp_config.json');
  const host = {
    id: 'agy', label: 'Antigravity (agy)', configPath: path,
    registered: false, timeoutSeconds: null, timeoutOk: false,
    status: 'missing', findings: [],
  };
  const parsed = readJsonMaybe(path);
  if (parsed.missing) {
    host.findings.push({
      code: 'AGY_ASSET_KERNEL_NOT_REGISTERED',
      severity: 'warn',
      message: `agy MCP config ${path} does not exist; asset_kernel is not registered for agy.`,
      remediation: 'Register node <plugin>/mcp.mjs as the asset_kernel MCP server in ~/.gemini/config/mcp_config.json with "timeoutSeconds": 2400 or higher.',
    });
    return host;
  }
  if (!parsed.ok) {
    host.status = 'warn';
    host.findings.push({ code: 'AGY_CONFIG_UNREADABLE', severity: 'warn', message: `Cannot parse ${path} (${parsed.error}).`, remediation: 'Fix the agy MCP config JSON syntax.' });
    return host;
  }
  const servers = parsed.value?.mcpServers ?? parsed.value?.mcp_servers ?? {};
  const entry = servers && typeof servers === 'object' ? (servers.asset_kernel ?? servers['asset-kernel']) : null;
  if (!entry || typeof entry !== 'object') {
    host.findings.push({
      code: 'AGY_ASSET_KERNEL_NOT_REGISTERED',
      severity: 'warn',
      message: `${path} has no asset_kernel / asset-kernel MCP server entry.`,
      remediation: 'Add the asset_kernel entry pointing at integrations/botmux/mcp.mjs with timeoutSeconds >= 2400.',
    });
    return host;
  }
  host.registered = true;
  const timeout = Number(entry.timeoutSeconds);
  host.timeoutSeconds = Number.isInteger(timeout) && timeout > 0 ? timeout : null;
  host.timeoutOk = host.timeoutSeconds !== null && host.timeoutSeconds >= HOST_TOOL_TIMEOUT_FLOOR_SECONDS;
  if (!host.timeoutOk) {
    host.status = 'warn';
    host.findings.push({
      code: 'AGY_TIMEOUT_TOO_LOW',
      severity: 'warn',
      message: `agy asset_kernel timeoutSeconds is ${host.timeoutSeconds ?? 'unset'}; long worker calls need at least ${HOST_TOOL_TIMEOUT_FLOOR_SECONDS}s.`,
      remediation: `Set "timeoutSeconds": ${HOST_TOOL_TIMEOUT_FLOOR_SECONDS} or higher on the asset_kernel entry in ${path}.`,
    });
  } else {
    host.status = 'ok';
  }
  return host;
}

function parseCodexConfig(text) {
  let section = null;
  let sectionTimeout = null;
  let globalTimeout = null;
  let sectionParallel = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    const sectionMatch = /^\[([^\]]+)\]/.exec(line);
    if (sectionMatch) {
      section = sectionMatch[1].trim();
      continue;
    }
    const isAssetKernelSection = section && /mcp_servers\.(?:asset[-_]kernel)/i.test(section);
    const timeoutMatch = /^tool_timeout_sec\s*=\s*(\d+(?:\.\d+)?)/.exec(line);
    if (timeoutMatch) {
      const value = Number(timeoutMatch[1]);
      if (isAssetKernelSection) sectionTimeout = value;
      else if (!section) globalTimeout = value;
      continue;
    }
    const parallelMatch = /^supports_parallel_tool_calls\s*=\s*(true|false)\b/.exec(line);
    if (parallelMatch && isAssetKernelSection) {
      sectionParallel = parallelMatch[1] === 'true';
    }
  }
  return { sectionTimeout, globalTimeout, sectionParallel };
}

function inspectCodexHost(home, callTimeoutSeconds) {
  const path = join(home, '.codex', 'config.toml');
  const host = {
    id: 'codex', label: 'Codex', configPath: path,
    registered: null, timeoutSeconds: null, timeoutOk: false,
    managedTimeoutSeconds: Number.isInteger(callTimeoutSeconds) ? callTimeoutSeconds : null,
    // BotMux injects supports_parallel_tool_calls=true on the CLI for every
    // asset_kernel launch; the static value is reported for manual configs.
    managedParallelToolCalls: true,
    parallelToolCalls: null,
    status: 'ok', findings: [],
  };
  let staticTimeout = null;
  try {
    const text = readFileSync(path, 'utf8');
    const parsed = parseCodexConfig(text);
    staticTimeout = parsed.sectionTimeout ?? parsed.globalTimeout;
    host.staticTimeoutSeconds = staticTimeout;
    host.parallelToolCalls = parsed.sectionParallel;
  } catch (err) {
    if (err.code !== 'ENOENT') {
      host.status = 'warn';
      host.findings.push({ code: 'CODEX_CONFIG_UNREADABLE', severity: 'warn', message: `Cannot read ${path} (${err.code ?? err.message}).`, remediation: 'Fix Codex config readability.' });
    }
  }
  // BotMux pins mcp_servers.asset_kernel.tool_timeout_sec on the CLI from the
  // plugin call timeout; that managed value takes precedence over static TOML.
  host.timeoutSeconds = host.managedTimeoutSeconds ?? staticTimeout;
  host.timeoutOk = host.timeoutSeconds !== null && host.timeoutSeconds >= HOST_TOOL_TIMEOUT_FLOOR_SECONDS;
  if (!host.timeoutOk) {
    host.status = 'warn';
    host.findings.push({
      code: 'CODEX_TIMEOUT_TOO_LOW',
      severity: 'warn',
      message: `Codex asset kernel tool timeout is ${host.timeoutSeconds ?? 'unset'}s; align it to at least ${HOST_TOOL_TIMEOUT_FLOOR_SECONDS}s.`,
      remediation: 'Set call_timeout_seconds to at least 2400 in the BotMux plugin config or tool_timeout_sec in ~/.codex/config.toml.',
    });
  }
  return host;
}

function inspectClaudeCodeHost(home, callTimeoutSeconds, env) {
  const host = {
    id: 'claude-code', label: 'Claude Code',
    injectedIdleTimeoutSeconds: claudeCodeIdleTimeoutSeconds(callTimeoutSeconds),
    settingsPath: join(home, '.claude', 'settings.json'),
    settingsTimeoutSeconds: null,
    timeoutOk: false, status: 'ok', findings: [],
  };
  const settingsPaths = [join(home, '.claude', 'settings.json'), join(home, '.claude', 'settings.local.json')];
  for (const path of settingsPaths) {
    const parsed = readJsonMaybe(path);
    if (!parsed.ok) continue;
    const value = parsed.value?.env?.CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT;
    if (value !== undefined) {
      const seconds = Number(value);
      host.settingsTimeoutSeconds = Number.isInteger(seconds) ? seconds : null;
      host.settingsPath = path;
      break;
    }
  }
  const envValue = Number(env?.CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT);
  if (Number.isInteger(envValue) && envValue > 0) host.envIdleTimeoutSeconds = envValue;
  const effective = host.envIdleTimeoutSeconds ?? host.settingsTimeoutSeconds ?? host.injectedIdleTimeoutSeconds;
  host.timeoutSeconds = effective;
  host.timeoutOk = effective >= HOST_TOOL_TIMEOUT_FLOOR_SECONDS && effective > HOST_TOOL_TIMEOUT_FLOOR_SECONDS;
  if (!host.timeoutOk) {
    host.status = 'warn';
    host.findings.push({
      code: 'CC_IDLE_TIMEOUT_TOO_LOW',
      severity: 'warn',
      message: `Claude Code MCP idle timeout is ${effective}s; it must be strictly above the Codex ${HOST_TOOL_TIMEOUT_FLOOR_SECONDS}s tool timeout.`,
      remediation: `Let BotMux inject CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT (default ${host.injectedIdleTimeoutSeconds}s), or raise it in settings.json env.`,
    });
  }
  return host;
}

function inspectPersonaHost(home, env, pluginSocketPath) {
  const extRoot = join(home, '.persona', 'extensions', 'installed', 'asset-kernel');
  const host = {
    id: 'persona', label: 'Persona', extensionPath: extRoot,
    installedVersions: [], extensionOk: false,
    socketPath: null, socketPresent: false, socketMode: null, socketOk: false,
    status: 'warn', findings: [],
  };
  let versions = [];
  try {
    versions = readdirSync(extRoot).filter(name => {
      try { return lstatSync(join(extRoot, name, 'persona-extension.json')).isFile(); } catch { return false; }
    }).sort();
  } catch (err) {
    if (err.code !== 'ENOENT') {
      host.findings.push({ code: 'PERSONA_EXTENSION_UNREADABLE', severity: 'warn', message: `Cannot read ${extRoot} (${err.code ?? err.message}).`, remediation: 'Check Persona extension directory permissions.' });
    }
  }
  host.installedVersions = versions;
  host.extensionOk = versions.length > 0;
  if (!host.extensionOk) {
    host.findings.push({
      code: 'PERSONA_EXTENSION_MISSING',
      severity: 'warn',
      message: `No installed asset-kernel Persona extension manifest under ${extRoot}.`,
      remediation: 'Install the asset-kernel extension (persona-extension.json) for the Persona host.',
    });
  }

  const runtimeDir = env?.XDG_RUNTIME_DIR || join('/run/user', String(process.getuid()));
  const candidates = [
    env?.ASSET_KERNEL_L1_SOCKET,
    pluginSocketPath,
    join(runtimeDir, 'persona-asset-kernel', 'l1.sock'),
  ].filter(value => typeof value === 'string' && value);
  for (const candidate of candidates) {
    try {
      const info = lstatSync(candidate);
      if (!info.isSocket()) continue;
      host.socketPath = candidate;
      host.socketPresent = true;
      host.socketMode = info.mode & 0o777;
      host.socketOk = (info.mode & 0o777) === 0o600;
      break;
    } catch { /* try next candidate */ }
  }
  if (!host.socketPresent) {
    host.findings.push({
      code: 'PERSONA_L1_SOCKET_MISSING',
      severity: 'warn',
      message: `No reachable asset-kernel l1.sock among ${candidates.join(', ') || 'no candidates'}.`,
      remediation: 'Start the resident asset-kernel daemon so l1.sock is created, or set ASSET_KERNEL_L1_SOCKET.',
    });
  } else if (!host.socketOk) {
    host.findings.push({
      code: 'PERSONA_SOCKET_UNSAFE',
      severity: 'warn',
      message: `${host.socketPath} has mode ${host.socketMode.toString(8)}; the bridge requires 0600.`,
      remediation: 'Restart the daemon with a 0700 runtime directory and a 0600 l1.sock.',
    });
  }
  if (host.extensionOk && host.socketOk) host.status = 'ok';
  return host;
}

/**
 * Read-only cross-host matrix: agy registration/timeoutSeconds, Codex timeout,
 * Claude Code idle timeout and Persona extension/socket. Every path is derived
 * from the injected home/env so tests run entirely against temp HOME fixtures.
 */
export function inspectHostMatrix({ home, env = process.env, callTimeoutSeconds = null, socketPath = null } = {}) {
  const effectiveHome = typeof home === 'string' && home.trim() ? home : (env?.HOME ?? homedir());
  const hosts = [
    inspectAgyHost(effectiveHome),
    inspectCodexHost(effectiveHome, callTimeoutSeconds),
    inspectClaudeCodeHost(effectiveHome, callTimeoutSeconds, env),
    inspectPersonaHost(effectiveHome, env, socketPath),
  ];
  const findings = hosts.flatMap(host => host.findings.map(finding => ({ host: host.id, ...finding })));
  return {
    home: effectiveHome,
    minTimeoutSeconds: HOST_TOOL_TIMEOUT_FLOOR_SECONDS,
    hosts,
    findings,
    healthy: hosts.every(host => host.status === 'ok'),
  };
}

export function formatHostMatrix(matrix) {
  const lines = ['Host matrix (read-only):'];
  for (const host of matrix.hosts) {
    const label = { ok: 'OK', warn: 'WARN', missing: 'MISSING' }[host.status] ?? host.status;
    const timeout = host.timeoutSeconds ?? host.injectedIdleTimeoutSeconds ?? '-';
    lines.push(`- [${label}] ${host.label}: timeout=${timeout}s`);
    for (const finding of host.findings) lines.push(`    * ${finding.code}: ${finding.message}`);
  }
  if (matrix.findings.length === 0) lines.push('- All hosts registered with aligned timeouts and reachable assets.');
  return lines.join('\n');
}

/**
 * Install/startup preflight self-check for operators: validates plugin config,
 * trust chain, BotMux PR #5143 snapshot directory writability, host sandbox
 * and credential-isolation conflicts, and (optionally) l1.sock reachability.
 */
export async function runPreflightCheck({
  configPath = join(root, 'config.json'),
  home,
  botmuxHome,
  botsConfigPath,
  sessionDataDir,
  env = process.env,
  checkSocket = false,
} = {}) {
  const effectiveHome = home ?? env.HOME ?? homedir();
  const effectiveBotmuxHome = botmuxHome ?? env.BOTMUX_HOME ?? join(effectiveHome, '.botmux');
  const errors = [];
  let config;

  try {
    checkSnapshotDirectory(root);
  } catch (err) {
    errors.push(err.message);
  }

  try {
    checkedFile(entryFile);
    checkedFile(join(root, 'mcp.mjs'));
    checkedTree(join(root, 'node_modules'));
  } catch (err) {
    errors.push(err.message);
  }

  let instructionsText;
  try {
    config = loadConfig(configPath);
    checkedFile(config.node);
    checkedFile(IS_DARWIN ? config.sandboxExec : config.bwrap);
    instructionsText = loadInstructions(config, effectiveHome);
  } catch (err) {
    errors.push(err.message);
  }

  const conflicts = detectHostConflicts({
    home: effectiveHome,
    botmuxHome: effectiveBotmuxHome,
    botsConfigPath,
    sessionDataDir,
    env,
  });

  if (checkSocket && config) {
    try {
      const realSocket = verifyL1SocketPath(config.socket);
      await inspectKernel(realSocket, undefined, { policy: undefined });
    } catch (err) {
      errors.push(`L1 socket check failed: ${err.message}`);
    }
  }

  const hostMatrix = inspectHostMatrix({
    home: effectiveHome,
    env,
    callTimeoutSeconds: config ? Math.round(config.callTimeoutMs / 1000) : null,
    socketPath: config?.socket ?? null,
  });

  return {
    ok: errors.length === 0 && conflicts.length === 0,
    configPath,
    botmuxHome: effectiveBotmuxHome,
    errors,
    conflicts,
    hostMatrix,
    // Prompt provenance for eval preflight (route 9 T6): the loaded base
    // text and the fingerprint after the serial-CLI guidance append.
    instructionsSha256: instructionsFingerprint(instructionsText),
    instructionsBytes: instructionsText ? Buffer.byteLength(instructionsText, 'utf8') : 0,
    serialInstructionsSha256: instructionsText
      ? instructionsFingerprint(withDispatchGuidance('pi', instructionsText))
      : null,
  };
}

function invokedDirectly() {
  try {
    return !!process.argv[1] && canonicalRealpath(process.argv[1]) === entryFile;
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const args = process.argv.slice(2);
  let check = false;
  let json = false;
  const options = {};
  for (let index = 0; index < args.length; index++) {
    const flag = args[index];
    if (flag === '--check') check = true;
    else if (flag === '--json') json = true;
    else if (flag === '--check-socket') options.checkSocket = true;
    else if (flag === '--config' && args[index + 1]) options.configPath = args[++index];
    else if (flag === '--botmux-home' && args[index + 1]) options.botmuxHome = args[++index];
    else if (flag === '--bots-config' && args[index + 1]) options.botsConfigPath = args[++index];
    else {
      process.stderr.write('usage: index.mjs --check [--config <path>] [--botmux-home <dir>] [--bots-config <path>] [--check-socket] [--json]\n');
      process.exit(64);
    }
  }
  if (!check) {
    process.stderr.write('usage: index.mjs --check [--config <path>] [--botmux-home <dir>] [--bots-config <path>] [--check-socket] [--json]\n');
    process.exit(64);
  }
  const result = await runPreflightCheck(options);
  if (json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else if (result.ok) {
    process.stdout.write(`BotMux asset-kernel preflight OK (config=${result.configPath}, botmuxHome=${result.botmuxHome})\n`);
    process.stdout.write(formatHostMatrix(result.hostMatrix) + '\n');
  } else {
    if (result.errors.length > 0) {
      process.stderr.write('Runtime plugin errors:\n' + result.errors.map(e => `- ${e}`).join('\n') + '\n');
    }
    if (result.conflicts.length > 0) {
      process.stderr.write('BotMux host conflicts:\n' + formatConflictReport(result.conflicts) + '\n');
    }
    process.stderr.write(formatHostMatrix(result.hostMatrix) + '\n');
  }
  process.exit(result.ok ? 0 : 1);
}
