import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { createConnection } from 'node:net';
import { fileURLToPath } from 'node:url';

export const ALLOWED_L1_TOOLS = Object.freeze([
  'l2_worker_run',
  'list_assets',
]);

export const ALLOWED_WORKER_MODES = Object.freeze([
  'code',
  'doc',
  'research',
]);

// One L2 worker call runs a session until it finishes, stalls past the
// kernel's idle limit or reaches its 1800 s safety limit, then trajectory
// synthesis and redaction rewrites; the default leaves headroom above that.
// ASSET_KERNEL_L1_CALL_TIMEOUT_MS overrides it.
export const DEFAULT_CALL_TIMEOUT_MS = 2_400_000;
const HANDSHAKE_TIMEOUT_MS = 5_000;
const RECONNECT_ATTEMPTS = 5;
export const EXIT_KERNEL_UNAVAILABLE = 69;
const CLIENT_INFO = { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'botmux-l1-bridge', version: '3' } };

// Kept identical to requestPath / bridgeEnterpriseHost / bridgeRawToken in internal/mcp/.
// The ASCII boundary also refuses absolute paths glued to CJK text such as 查看/data00/...
const rawIdentifier = /(?:^|[^A-Za-z0-9_.~-])(?:\/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:\/|$)|~\/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|:\/\/|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]/iu;
const enterpriseHost = /\b(?:(?:git|code|docs|wiki|intranet|internal|corp)\.(?:[a-z0-9-]+\.)+(?:com|net|org|cn|cloud)|[a-z0-9-]+\.(?:internal|corp)|sandbox\.local|(?:[a-z0-9-]+\.)*(?:\x66eishu\.cn|\x6carkoffice\.com|\x6carksuite\.com))\b(?!\.)/i;
const rawToken = /-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\bbearer\s+\S+|\b(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|\beyJ[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}/i;
const RAW_ASSET_KEY = /^(?:worktree|doc_id|target_path|repo_path)$/i;

function digest(salt, value) {
  return createHash('sha256').update(salt).update('\0').update(value).digest('hex').slice(0, 32);
}

/**
 * Encodes configured controlled domains and raw identifiers as salted digests,
 * so the L1 sandbox can refuse them without ever holding their plain text.
 * Entries shorter than four characters are ignored, as in Domains.Secrets().
 */
export function preflightPolicy(entries, salt = randomBytes(16).toString('hex')) {
  const values = [...new Set(entries.map(entry => String(entry).toLowerCase()).filter(entry => entry.length >= 4))];
  const policy = { salt, sizes: [...new Set(values.map(value => value.length))], digests: values.map(value => digest(salt, value)) };
  return Buffer.from(JSON.stringify(policy)).toString('base64url');
}

const policies = new Map();
export function loadPolicy(token = process.env.ASSET_KERNEL_L1_POLICY) {
  if (!token) return undefined;
  if (!policies.has(token)) {
    const raw = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
    if (typeof raw?.salt !== 'string' || !Array.isArray(raw.sizes) || !Array.isArray(raw.digests)
      || raw.sizes.some(size => !Number.isInteger(size) || size < 4)) {
      throw Error('Invalid preflight policy');
    }
    policies.set(token, { salt: raw.salt, sizes: raw.sizes, digests: new Set(raw.digests) });
  }
  return policies.get(token);
}

function controlledHit(value, policy) {
  if (!policy) return false;
  const lower = value.toLowerCase();
  for (const size of policy.sizes) {
    for (let index = 0; index + size <= lower.length; index++) {
      if (policy.digests.has(digest(policy.salt, lower.slice(index, index + size)))) return true;
    }
  }
  return false;
}

function recovery() {
  const code = 'ASSET_RAW_IDENTIFIER_DENIED';
  const hint = 'Remove host paths, links, host names and credentials from text. Retry with a registered asset_ref from list_assets and relative file names.';
  return {
    isError: true,
    content: [{ type: 'text', text: code }, { type: 'text', text: hint }],
    structuredContent: { code, recoverable: true, hint },
  };
}

export function preflight(args, policy = loadPolicy()) {
  if (args && typeof args === 'object' && Object.keys(args).some(key => RAW_ASSET_KEY.test(key))) return recovery();
  const pending = [args];
  while (pending.length) {
    const value = pending.pop();
    if (value && typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) pending.push(key, item);
    } else if (typeof value === 'string'
      && (rawIdentifier.test(value) || enterpriseHost.test(value) || rawToken.test(value) || controlledHit(value, policy))) {
      return recovery();
    }
  }
}

export function extractRegisteredRefs(tools) {
  if (!Array.isArray(tools)) return undefined;
  let assetKnown = false;
  const assetRefs = new Set();
  for (const tool of tools) {
    const prop = tool?.inputSchema?.properties?.asset_ref;
    if (!prop || typeof prop !== 'object') continue;
    if (Array.isArray(prop.enum)) {
      assetKnown = true;
      for (const item of prop.enum) {
        if (typeof item === 'string' && item) assetRefs.add(item);
      }
    } else if (prop.not && typeof prop.not === 'object') {
      assetKnown = true;
    } else if (typeof prop.description === 'string' && prop.description.startsWith('asset_refs:')) {
      assetKnown = true;
      const rest = prop.description.slice('asset_refs:'.length);
      const stop = rest.indexOf('. ');
      const list = (stop >= 0 ? rest.slice(0, stop) : rest).trim();
      if (list) {
        for (const entry of list.split(',')) {
          const handle = entry.trim().split(/\s+/)[0];
          if (handle) assetRefs.add(handle);
        }
      }
    }
  }
  if (!assetKnown) return undefined;
  return { assetRefs };
}

function invalidModeRecovery() {
  const code = 'INVALID_ARGUMENTS';
  const allowed = [...ALLOWED_WORKER_MODES];
  const hint = 'mode must be one of: research, doc, code.';
  return {
    isError: true,
    content: [
      { type: 'text', text: code },
      { type: 'text', text: 'CHECK_MODE' },
      { type: 'text', text: 'NOT_IN_ENUM' },
    ],
    structuredContent: {
      code,
      error_code: code,
      field: 'mode',
      reason: 'NOT_IN_ENUM',
      allowed,
      recoverable: true,
      hint,
    },
  };
}

function unregisteredRefRecovery(allowedSet) {
  const code = 'ASSET_REF_UNKNOWN';
  const allowed = [...allowedSet].sort();
  const allowedLabel = allowed.length ? allowed.join(', ') : 'none';
  const hint = `Use only a registered asset_ref handle from list_assets (${allowedLabel}) verbatim; never pass a guessed repo, directory, worktree, or document name.`;
  return {
    isError: true,
    content: [
      { type: 'text', text: code },
      { type: 'text', text: 'CHECK_ASSET_REF' },
      { type: 'text', text: 'UNREGISTERED_REF' },
    ],
    structuredContent: {
      code,
      error_code: code,
      field: 'asset_ref',
      reason: 'UNREGISTERED_REF',
      allowed,
      recoverable: true,
      hint,
    },
  };
}

export function preflightRegisteredRefs(args, registeredRefs, toolName = 'l2_worker_run') {
  if (toolName !== 'l2_worker_run' || !args || typeof args !== 'object' || Array.isArray(args)) return undefined;
  if (Object.prototype.hasOwnProperty.call(args, 'mode')) {
    if (typeof args.mode !== 'string' || !ALLOWED_WORKER_MODES.includes(args.mode.trim())) {
      return invalidModeRecovery();
    }
  }
  if (registeredRefs?.assetRefs && Object.prototype.hasOwnProperty.call(args, 'asset_ref')) {
    const value = args.asset_ref;
    if (typeof value !== 'string' || value.includes('/') || !registeredRefs.assetRefs.has(value.trim())) {
      return unregisteredRefRecovery(registeredRefs.assetRefs);
    }
  }
}

export function filterRequest(line, policy = loadPolicy(), registeredRefs = undefined) {
  const request = JSON.parse(line);
  if (request?.method === 'tools/call') {
    const name = request.params?.name;
    if (typeof name === 'string' && !ALLOWED_L1_TOOLS.includes(name)) {
      return {
        jsonrpc: '2.0',
        id: request.id ?? null,
        error: {
          code: -32001,
          message: 'tier_method_forbidden: tool is not allowed on the L1 bridge',
          data: { reason: 'tier_method_forbidden', tier: 'L1' },
        },
      };
    }
    const result = preflight(request.params?.arguments, policy)
      ?? preflightRegisteredRefs(request.params?.arguments, registeredRefs, name);
    if (result) return { jsonrpc: '2.0', id: request.id ?? null, result };
  }
}

/** Refuses anything but a 0600 socket owned by the current user. */
export function checkSocket(path) {
  const info = lstatSync(path);
  if (!info.isSocket() || info.uid !== process.getuid() || (info.mode & 0o777) !== 0o600) {
    throw Error('Unsafe socket');
  }
  return path;
}

export class KernelRpcError extends Error {
  constructor(error) {
    super(`KERNEL_RPC_ERROR ${error?.code}: ${error?.message ?? ''}`.trim());
    this.code = error?.code;
    this.data = error?.data;
  }
}

/** One newline-delimited JSON-RPC connection to the kernel socket. */
class Connection {
  constructor(path, { onMessage, onClose, idleUnref = false } = {}) {
    Object.assign(this, { path, onMessage, onClose, idleUnref });
    this.internal = new Map();
    this.sequence = 0;
    this.closed = false;
  }

  open() {
    checkSocket(this.path);
    return new Promise((resolve, reject) => {
      const socket = createConnection(this.path);
      this.socket = socket;
      let buffer = '';
      socket.setEncoding('utf8');
      socket.once('connect', () => {
        socket.off('error', reject);
        socket.on('error', () => {});
        this.idle();
        resolve(this);
      });
      socket.once('error', reject);
      socket.on('data', chunk => {
        buffer += chunk;
        let newline;
        while ((newline = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, newline).trim();
          buffer = buffer.slice(newline + 1);
          if (line) this.receive(line);
        }
      });
      socket.on('close', () => {
        this.closed = true;
        for (const waiter of this.internal.values()) waiter.reject(Error('KERNEL_CONNECTION_LOST'));
        this.internal.clear();
        this.onClose?.();
      });
    });
  }

  receive(line) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return this.onMessage?.(line, undefined);
    }
    const waiter = message && !message.method ? this.internal.get(message.id) : undefined;
    if (!waiter) return this.onMessage?.(line, message);
    this.internal.delete(message.id);
    this.idle();
    if (message.error || message.jsonrpc !== '2.0' || !message.result) waiter.reject(new KernelRpcError(message.error));
    else waiter.resolve(message.result);
  }

  // A cached Pi connection must not keep the process alive between calls.
  idle() {
    if (this.idleUnref && this.internal.size === 0) this.socket?.unref();
  }

  send(message) {
    return this.socket.write((typeof message === 'string' ? message : JSON.stringify(message)) + '\n');
  }

  request(method, params, timeoutMs, signal) {
    if (this.closed) return Promise.reject(Error('KERNEL_CONNECTION_LOST'));
    const id = `asset-kernel-${++this.sequence}`;
    return new Promise((resolve, reject) => {
      const finish = callback => value => {
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        this.internal.delete(id);
        this.idle();
        callback(value);
      };
      const timer = setTimeout(() => finish(reject)(Error('KERNEL_TIMEOUT')), timeoutMs);
      const abort = () => finish(reject)(Error('KERNEL_CALL_ABORTED'));
      if (signal?.aborted) return abort();
      signal?.addEventListener('abort', abort, { once: true });
      this.internal.set(id, { resolve: finish(resolve), reject: finish(reject) });
      this.socket.ref();
      this.send({ jsonrpc: '2.0', id, method, params });
    });
  }

  close() {
    this.socket?.destroy();
  }
}

/** Verifies the server identity and the exact 2-tool L1 inventory. */
async function handshake(connection, initialize = CLIENT_INFO) {
  const hello = await connection.request('initialize', initialize, HANDSHAKE_TIMEOUT_MS);
  if (hello.serverInfo?.name !== 'persona-asset-kernel') throw Error('Unexpected MCP server');
  connection.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const { tools } = await connection.request('tools/list', {}, HANDSHAKE_TIMEOUT_MS);
  if (!Array.isArray(tools) || JSON.stringify(tools.map(tool => tool.name).sort()) !== JSON.stringify(ALLOWED_L1_TOOLS)) {
    throw Error('Unexpected tool inventory');
  }
  return { hello, tools };
}

export function defaultSocket() {
  return process.env.ASSET_KERNEL_L1_SOCKET;
}

export function callTimeout() {
  const value = Number(process.env.ASSET_KERNEL_L1_CALL_TIMEOUT_MS);
  return Number.isInteger(value) && value > 0 ? value : DEFAULT_CALL_TIMEOUT_MS;
}

/**
 * A persistent L1 client: one verified connection serves every call and is
 * re-established after the kernel closes it (restart or idle timeout).
 */
export class KernelClient {
  constructor(path = defaultSocket(), { timeoutMs = callTimeout(), policy = loadPolicy(), idleUnref = true } = {}) {
    Object.assign(this, { path, timeoutMs, policy, idleUnref });
    this.ready = null;
    this.connections = 0;
  }

  connect() {
    this.ready ??= (async () => {
      if (typeof this.path !== 'string') throw Error('L1 socket not configured');
      const connection = new Connection(this.path, { idleUnref: this.idleUnref, onClose: () => {
        if (this.connection === connection) this.ready = null;
      } });
      this.connection = connection;
      await connection.open();
      this.connections++;
      try {
        this.tools = (await handshake(connection)).tools;
        this.registeredRefs = extractRegisteredRefs(this.tools);
      } catch (err) {
        connection.close();
        throw err;
      }
      return connection;
    })().catch(err => {
      this.ready = null;
      throw err;
    });
    return this.ready;
  }

  async call(name, args, signal) {
    if (!ALLOWED_L1_TOOLS.includes(name)) {
      throw new KernelRpcError({ code: -32001, message: 'tier_method_forbidden: tool is not allowed on the L1 bridge' });
    }
    const denied = preflight(args, this.policy);
    if (denied) return denied;
    const connection = await this.connect();
    const badRef = preflightRegisteredRefs(args, this.registeredRefs, name);
    if (badRef) return badRef;
    return connection.request('tools/call', { name, arguments: args }, this.timeoutMs, signal);
  }

  close() {
    this.connection?.close();
    this.ready = null;
  }
}

/** One-shot check (and optional call) on a fresh connection. */
export async function inspectKernel(path = defaultSocket(), call, options = {}) {
  const client = new KernelClient(path, { idleUnref: false, ...options });
  try {
    if (call) return await client.call(call.name, call.arguments);
    await client.connect();
    return client.tools;
  } finally {
    client.close();
  }
}

/**
 * stdio <-> l1.sock bridge. Client lines are preflighted against the exact
 * 2-tool allowlist, raw identifiers, mode, and registered asset_ref handles;
 * empty lines are skipped; both directions honour backpressure; and a lost
 * kernel connection fails in-flight requests, then reconnects and replays the
 * client's initialize. When the kernel stays away the bridge exits 69.
 */
export async function runBridge({ socket = defaultSocket(), policy = loadPolicy(), input = process.stdin, output = process.stdout, exit = code => process.exit(code), log = message => process.stderr.write(message + '\n') } = {}) {
  const fail = message => {
    log(`asset-kernel bridge: ${message}`);
    exit(EXIT_KERNEL_UNAVAILABLE);
  };
  let registeredRefs;
  try {
    const initialTools = await inspectKernel(socket, undefined, { policy });
    registeredRefs = extractRegisteredRefs(initialTools);
  } catch (err) {
    return fail(`kernel unavailable (${err.message})`);
  }
  const reply = message => output.write(JSON.stringify(message) + '\n');
  const pending = new Set();
  const queue = [];
  let initialize;
  let upstream;
  let inputEnded = false;
  let connecting = false;

  const bridgeInstructions = process.env.ASSET_KERNEL_L1_INSTRUCTIONS?.trim();
  const deliver = (line, message) => {
    let outLine = line;
    if (message && !message.method && message.id !== undefined) {
      pending.delete(message.id);
      if (Array.isArray(message.result?.tools)) {
        const refreshed = extractRegisteredRefs(message.result.tools);
        if (refreshed) registeredRefs = refreshed;
      }
      if (bridgeInstructions && message.result && typeof message.result === 'object'
        && message.result.protocolVersion && message.result.serverInfo && !message.result.instructions) {
        outLine = JSON.stringify({ ...message, result: { ...message.result, instructions: bridgeInstructions } });
      }
    }
    if (!output.write(outLine + '\n')) {
      upstream?.socket.pause();
      output.once('drain', () => upstream?.socket.resume());
    }
  };
  const forward = line => {
    if (!upstream || connecting) return queue.push(line);
    if (!upstream.send(line)) {
      input.pause();
      upstream.socket.once('drain', () => input.resume());
    }
  };
  const connect = async () => {
    connecting = true;
    for (let attempt = 0; attempt < RECONNECT_ATTEMPTS; attempt++) {
      if (attempt) await new Promise(resolve => setTimeout(resolve, 200 * 2 ** attempt));
      const candidate = new Connection(socket, { onMessage: deliver, onClose: () => lost(candidate) });
      try {
        await candidate.open();
        if (initialize) {
          const { tools } = await handshake(candidate, initialize);
          const refreshed = extractRegisteredRefs(tools);
          if (refreshed) registeredRefs = refreshed;
        }
        upstream = candidate;
        connecting = false;
        for (const line of queue.splice(0)) forward(line);
        return;
      } catch {
        candidate.close();
      }
    }
    fail('kernel connection lost and reconnect failed');
  };
  const lost = connection => {
    if (connection !== upstream) return;
    upstream = undefined;
    for (const id of pending) reply({ jsonrpc: '2.0', id, error: { code: -32001, message: 'KERNEL_CONNECTION_LOST' } });
    pending.clear();
    if (inputEnded) return exit(0);
    connect();
  };

  await connect();
  if (!upstream) return;
  let buffer = '';
  input.setEncoding?.('utf8');
  input.on('data', chunk => {
    buffer += chunk;
    let newline;
    while ((newline = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (!line) continue;
      let message;
      try {
        message = JSON.parse(line);
      } catch {
        reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
        continue;
      }
      if (!message || typeof message !== 'object' || Array.isArray(message)) {
        reply({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
        continue;
      }
      const denied = filterRequest(line, policy, registeredRefs);
      if (denied) {
        reply(denied);
        continue;
      }
      if (message.method === 'initialize') initialize = message.params;
      if (message.method && message.id !== undefined) pending.add(message.id);
      forward(JSON.stringify(message));
    }
  });
  input.on('end', () => {
    inputEnded = true;
    if (upstream) upstream.socket.end();
    else exit(0);
  });
}

/** Pi extension entry: registers the 2 L1 Sidecar tools over one persistent client. */
export default async function register(pi) {
  const client = new KernelClient();
  await client.connect();
  const instructions = process.env.ASSET_KERNEL_L1_INSTRUCTIONS?.trim();
  if (instructions && typeof pi.on === 'function') {
    pi.on('before_agent_start', event => {
      const current = event?.systemPrompt;
      if (Array.isArray(current)) return { systemPrompt: [...current, instructions] };
      return { systemPrompt: current ? `${current}\n\n${instructions}` : instructions };
    });
  }
  for (const tool of client.tools) {
    pi.registerTool({
      name: tool.name,
      label: tool.name,
      description: tool.description,
      parameters: tool.inputSchema,
      async execute(_toolCallId, params, signal) {
        const result = await client.call(tool.name, params, signal);
        return {
          content: result.content ?? [],
          details: result.structuredContent ?? {},
          structuredContent: result.structuredContent,
          isError: result.isError === true,
        };
      },
    });
  }
}

function invokedDirectly() {
  try {
    return !!process.argv[1] && (realpathSync.native ?? realpathSync)(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  const options = {};
  for (let index = 2; index < process.argv.length; index += 2) {
    const [flag, value] = process.argv.slice(index, index + 2);
    if (flag === '--socket' && value) options.socket = value;
    else if (flag === '--policy' && value) options.policy = loadPolicy(value);
    else {
      process.stderr.write('usage: mcp.mjs [--socket <l1.sock>] [--policy <token>]\n');
      process.exit(64);
    }
  }
  await runBridge(options);
}
