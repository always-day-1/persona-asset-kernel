import { accessSync, constants as fsConstants, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CALL_TIMEOUT_MS, inspectKernel, preflightPolicy } from './mcp.mjs';

const entryFile = realpathSync(fileURLToPath(import.meta.url));
const root = dirname(entryFile);
const SUPPORTED_CLIS = ['codex', 'claude-code', 'antigravity', 'pi'];
const LOCAL_BACKENDS = ['pty', 'tmux'];
const SERVER_NAME = 'asset_kernel';
const LIST_KEYS = ['controlled_paths', 'controlled_credential_paths', 'controlled_env_keys', 'controlled_domains', 'secrets'];
const CONFIG_KEYS = new Set([
  'socket', 'bwrap', 'node', 'call_timeout_seconds', 'enforce_levels',
  'instructions_file', 'l1_path_guidance', ...LIST_KEYS,
]);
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

const DEVICE_AUTHORITY_DIRECTORY = 'device-auth';
const DEVICE_CREDENTIAL_FILE = 'device.json';
const DEVICE_CREDENTIAL_ISOLATION_MARKER = '.device-credential-isolation';
const INACTIVE_SANDBOX_ENV_VALUES = new Set(['', '0', 'false']);

const trustedOwner = info => info.uid === 0 || info.uid === process.getuid();
const inside = (path, dir) => path === dir || path.startsWith(dir === sep ? dir : dir + sep);
const hasNul = value => typeof value === 'string' && value.includes('\0');
const validEnvKey = key => typeof key === 'string' && key.length > 0 && !key.includes('=') && !hasNul(key);

// No directory on the way to a runtime file may be writable by other users
// (sticky directories such as /tmp excepted), so no entry can be swapped; the
// direct parent must also belong to root or the current user.
function checkedAncestors(path) {
  for (let dir = dirname(path), direct = true; ; dir = dirname(dir), direct = false) {
    const info = lstatSync(dir);
    if (!info.isDirectory() || ((info.mode & 0o022) && !(info.mode & 0o1000)) || (direct && !trustedOwner(info))) {
      throw Error('Untrusted runtime directory');
    }
    if (dir === sep) return;
  }
}

export function checkedFile(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || hasNul(path) || realpathSync(path) !== path) {
    throw Error('Unsafe runtime path');
  }
  const info = lstatSync(path);
  if (!info.isFile() || (info.mode & 0o022) || !trustedOwner(info)) {
    throw Error('Untrusted runtime file');
  }
  checkedAncestors(path);
  return path;
}

/** Checks every entry of an optional dependency tree such as node_modules. */
export function checkedTree(top) {
  try {
    lstatSync(top);
  } catch {
    return;
  }
  checkedAncestors(top);
  const pending = [top];
  while (pending.length) {
    const path = pending.pop();
    const info = lstatSync(path);
    if (info.isSymbolicLink()) {
      if (!inside(realpathSync(path), top)) throw Error('Untrusted runtime tree');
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
  if (typeof dir !== 'string' || !isAbsolute(dir) || hasNul(dir) || realpathSync(dir) !== dir) {
    throw Error('Unsafe plugin directory');
  }
  const info = lstatSync(dir);
  if (!info.isDirectory() || !trustedOwner(info) || (info.mode & 0o022)) {
    throw Error('Untrusted plugin directory');
  }
  checkedAncestors(dir);
  try {
    accessSync(dir, fsConstants.W_OK);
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
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)
    || Object.keys(raw).some(key => !CONFIG_KEYS.has(key) && !key.startsWith('_'))
    || typeof raw.socket !== 'string' || typeof raw.bwrap !== 'string'
    || (raw.node !== undefined && typeof raw.node !== 'string')
    || (raw.call_timeout_seconds !== undefined && (!Number.isInteger(raw.call_timeout_seconds) || raw.call_timeout_seconds <= 0))
    || (raw.instructions_file !== undefined && (typeof raw.instructions_file !== 'string' || !raw.instructions_file.trim() || hasNul(raw.instructions_file)))
    || (raw.l1_path_guidance !== undefined && typeof raw.l1_path_guidance !== 'boolean')
    || (levels !== undefined && (!Array.isArray(levels) || levels.some(level => typeof level !== 'string')))
    || LIST_KEYS.some(key => raw[key] !== undefined && !Array.isArray(raw[key]))) {
    throw Error('Invalid runtime config');
  }
  const config = {
    path: configPath,
    socket: raw.socket,
    bwrap: raw.bwrap,
    node: raw.node ?? realpathSync(process.execPath),
    callTimeoutMs: raw.call_timeout_seconds ? raw.call_timeout_seconds * 1000 : DEFAULT_CALL_TIMEOUT_MS,
    instructionsFile: raw.instructions_file?.trim(),
    l1PathGuidance: raw.l1_path_guidance !== false,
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
  if (!isAbsolute(full) || hasNul(full)) throw Error('Controlled paths must be absolute');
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

/** Existing controlled paths by real path, outermost first, nested ones folded. */
function masks(config, home) {
  const found = new Map();
  for (const path of [...config.controlled_paths, ...config.controlled_credential_paths, config.path]) {
    let real;
    try {
      real = realpathSync(expand(path, home));
    } catch (err) {
      if (err.code === 'ENOENT') continue; // nothing to hide yet
      throw err;
    }
    if (real === sep) throw Error('Controlled paths cannot cover the root');
    found.set(real, lstatSync(real).isDirectory());
  }
  const kept = [];
  for (const path of [...found.keys()].sort()) {
    if (!kept.some(mask => mask.dir && inside(path, mask.path))) kept.push({ path, dir: found.get(path) });
  }
  return kept;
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

/**
 * BotMux beforeAgentSpawn hook (L1 ⊂ L2): the CLI keeps the host network,
 * HOME, hooks, BotMux MCP, credentials and its exact arguments; only the
 * configured controlled paths, credentials and environment keys, the plugin
 * config and l2.sock are hidden, and l1.sock is the one kernel entry.
 */
export async function beforeAgentSpawn(launch, { configPath, home, botmuxHome, botsConfigPath } = {}) {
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
  const runtime = [root, checkedFile(config.node), checkedFile(config.bwrap)];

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
  try {
    if (!isAbsolute(socket) || hasNul(socket) || basename(socket) !== 'l1.sock' || realpathSync(socket) !== socket) throw Error();
    const directory = lstatSync(dirname(socket));
    if (directory.uid !== process.getuid() || (directory.mode & 0o077)) throw Error();
    await inspectKernel(socket, undefined, { policy: undefined });
  } catch (cause) {
    throw Error('L1 socket unavailable or invalid; agent launch denied', { cause });
  }
  const socketDir = dirname(socket);

  const env = sanitizeEnv(rawEnv);
  const hidden = masks(config, effectiveHome);
  const covered = path => hidden.some(mask => (mask.dir ? inside(path, mask.path) : path === mask.path));
  if ([...runtime, socketDir].some(covered)) throw Error('Runtime files must stay outside controlled paths');
  if (covered(realpathSync(cwd))) throw Error('Agent working directory is a controlled path; launch denied');

  const instructions = loadInstructions(config, effectiveHome);
  const policy = preflightPolicy([...config.controlled_domains, ...config.secrets]);
  const unset = [...new Set([...config.controlled_env_keys, 'BOTMUX_RUNTIME_PLUGIN'])];
  for (const key of unset) delete env[key];
  Object.assign(env, {
    ASSET_KERNEL_L1_SOCKET: socket,
    ASSET_KERNEL_L1_POLICY: policy,
    ASSET_KERNEL_L1_CALL_TIMEOUT_MS: String(config.callTimeoutMs),
  });
  if (instructions && cliId !== 'claude-code') {
    env.ASSET_KERNEL_L1_INSTRUCTIONS = instructions;
  } else {
    delete env.ASSET_KERNEL_L1_INSTRUCTIONS;
  }
  const server = {
    command: config.node,
    args: [bridge, '--socket', socket, '--policy', policy],
    extension: bridge,
    timeoutMs: config.callTimeoutMs,
  };
  const wrappedCliArgs = withL1Instructions(cliId, withKernelMcp(cliId, original, server), instructions);
  const args = [
    '--dev-bind', '/', '/',
    // A fresh PID namespace and /proc: /proc/<pid>/root and /cwd of host
    // processes would otherwise reach every masked path.
    '--unshare-pid', '--proc', '/proc',
    '--die-with-parent',
    ...hidden.flatMap(({ path, dir }) => (dir ? ['--tmpfs', path, '--remount-ro', path] : ['--ro-bind', '/dev/null', path])),
    '--tmpfs', socketDir, '--ro-bind', socket, socket, '--remount-ro', socketDir,
    ...unset.flatMap(key => ['--unsetenv', key]),
    '--chdir', cwd,
    '--', bin, ...wrappedCliArgs,
  ];
  return { bin: config.bwrap, args, cwd, env };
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

  try {
    config = loadConfig(configPath);
    checkedFile(config.node);
    checkedFile(config.bwrap);
    loadInstructions(config, effectiveHome);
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
      if (!isAbsolute(config.socket) || hasNul(config.socket) || basename(config.socket) !== 'l1.sock'
        || realpathSync(config.socket) !== config.socket) {
        throw Error('L1 socket path must be a canonical absolute path ending in l1.sock');
      }
      const directory = lstatSync(dirname(config.socket));
      if (directory.uid !== process.getuid() || (directory.mode & 0o077)) {
        throw Error('L1 socket parent directory must be owned by current user with mode 0700');
      }
      await inspectKernel(config.socket, undefined, { policy: undefined });
    } catch (err) {
      errors.push(`L1 socket check failed: ${err.message}`);
    }
  }

  return {
    ok: errors.length === 0 && conflicts.length === 0,
    configPath,
    botmuxHome: effectiveBotmuxHome,
    errors,
    conflicts,
  };
}

function invokedDirectly() {
  try {
    return !!process.argv[1] && realpathSync(process.argv[1]) === entryFile;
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
  } else {
    if (result.errors.length > 0) {
      process.stderr.write('Runtime plugin errors:\n' + result.errors.map(e => `- ${e}`).join('\n') + '\n');
    }
    if (result.conflicts.length > 0) {
      process.stderr.write('BotMux host conflicts:\n' + formatConflictReport(result.conflicts) + '\n');
    }
  }
  process.exit(result.ok ? 0 : 1);
}
