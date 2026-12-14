import { createHash, randomBytes } from 'node:crypto';
import { lstatSync, realpathSync } from 'node:fs';
import { createConnection } from 'node:net';
import { fileURLToPath } from 'node:url';

export const ALLOWED_L1_TOOLS = Object.freeze([
  'assertion_register',
  'doc_exec_packet',
  'doc_meta',
  'doc_outline',
  'repo_bundle_close',
  'repo_exec_packet',
  'repo_outline',
  'repo_review_packet',
  'repo_tree',
  'repo_verify_gate',
]);

// One kernel call may run a 600 s model request plus gates; the default
// leaves headroom above that. ASSET_KERNEL_L1_CALL_TIMEOUT_MS overrides it.
export const DEFAULT_CALL_TIMEOUT_MS = 660_000;
const HANDSHAKE_TIMEOUT_MS = 5_000;
const RECONNECT_ATTEMPTS = 5;
export const EXIT_KERNEL_UNAVAILABLE = 69;
const CLIENT_INFO = { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'botmux-l1-bridge', version: '2' } };

// Kept identical to requestPath in internal/mcp/server.go: the ASCII boundary
// also refuses absolute paths glued to CJK text such as 查看/data00/...
const rawIdentifier = /(?:^|[^A-Za-z0-9_.~-])(?:\/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:\/|$)|~\/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|:\/\/|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]/iu;
const enterpriseHost = /\b(?:(?:git|code|docs|wiki|intranet|internal|corp)\.(?:[a-z0-9-]+\.)+(?:com|net|org|cn|cloud)|[a-z0-9-]+\.(?:internal|corp)|sandbox\.local|(?:[a-z0-9-]+\.)*(?:\x66eishu\.cn|\x6carkoffice\.com|\x6carksuite\.com))\b(?!\.)/i;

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
  const hint = 'Remove paths, links and host names from text. Retry with repo_ref or doc_ref and relative file names.';
  return {
    isError: true,
    content: [{ type: 'text', text: code }, { type: 'text', text: hint }],
    structuredContent: { code, recoverable: true, hint },
  };
}

export function preflight(args, policy = loadPolicy()) {
  if (args && typeof args === 'object' && Object.keys(args).some(key => /^(?:worktree|doc_id)$/i.test(key))) return recovery();
  const pending = [args];
  while (pending.length) {
    const value = pending.pop();
    if (value && typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) pending.push(key, item);
    } else if (typeof value === 'string'
      && (rawIdentifier.test(value) || enterpriseHost.test(value) || controlledHit(value, policy))) {
      return recovery();
    }
  }
}

// The root of a tree is spelled by omitting subpath. A peer that writes "",
// ".", "./", or "/" means that same root, and a benign leading "./" on a
// relative path means that same relative path; the boundary rule refuses a "."
// path segment, so those spellings are canonicalised before the frame is
// written rather than costing a round trip. A value carrying "..", an empty
// segment, an interior "." segment, or a .git segment is returned untouched
// so it still fails closed downstream.
const ROOT_SPELLINGS = new Set(['', '.']);

function canonicalRelative(value) {
  let trimmed = value.trim();
  if (trimmed === '/') return '';
  trimmed = trimmed.replace(/\/+$/, '').replace(/\/\.$/, '');
  while (trimmed.startsWith('./')) trimmed = trimmed.slice(2);
  if (ROOT_SPELLINGS.has(trimmed)) return '';
  const parts = trimmed.split('/');
  if (parts.some(part => part === '' || part === '.' || part === '..' || part.toLowerCase() === '.git')) return value;
  return trimmed;
}

export function canonicalizeRootPaths(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return args;
  if (typeof args.subpath === 'string') {
    const canonical = canonicalRelative(args.subpath);
    if (canonical === '') delete args.subpath;
    else args.subpath = canonical;
  }
  if (typeof args.repo_ref === 'string') {
    const slash = args.repo_ref.indexOf('/');
    if (slash >= 0) {
      const handle = args.repo_ref.slice(0, slash);
      const canonical = canonicalRelative(args.repo_ref.slice(slash + 1));
      args.repo_ref = canonical === '' ? handle : `${handle}/${canonical}`;
    }
  }
  return args;
}

export function extractRegisteredRefs(tools) {
  if (!Array.isArray(tools)) return undefined;
  let repoKnown = false;
  let docKnown = false;
  const repoRefs = new Set();
  const docRefs = new Set();
  for (const tool of tools) {
    const props = tool?.inputSchema?.properties;
    if (!props || typeof props !== 'object') continue;
    for (const [field, target, mark] of [
      ['repo_ref', repoRefs, () => { repoKnown = true; }],
      ['doc_ref', docRefs, () => { docKnown = true; }],
    ]) {
      const prop = props[field];
      if (!prop || typeof prop !== 'object') continue;
      if (Array.isArray(prop.enum)) {
        mark();
        for (const item of prop.enum) {
          if (typeof item === 'string' && item) target.add(item);
        }
      } else if (prop.not && typeof prop.not === 'object') {
        mark();
      } else if (typeof prop.description === 'string') {
        const prefix = `${field}s:`;
        if (prop.description.startsWith(prefix)) {
          mark();
          const rest = prop.description.slice(prefix.length);
          const stop = rest.indexOf('. ');
          const list = (stop >= 0 ? rest.slice(0, stop) : rest).trim();
          if (list) {
            for (const entry of list.split(',')) {
              const handle = entry.trim().split(/\s+/)[0];
              if (handle) target.add(handle);
            }
          }
        }
      }
    }
  }
  if (!repoKnown && !docKnown) return undefined;
  return {
    repoRefs: repoKnown ? repoRefs : null,
    docRefs: docKnown ? docRefs : null,
  };
}

function unregisteredRefRecovery(field, allowedSet) {
  const code = 'ASSET_REF_UNKNOWN';
  const checkCode = field === 'doc_ref' ? 'CHECK_DOC_REF' : 'CHECK_REPO_REF';
  const allowed = [...allowedSet].sort();
  const allowedLabel = allowed.length ? allowed.join(', ') : 'none';
  const hint = field === 'repo_ref'
    ? `Use only a registered repo_ref handle from allowed (${allowedLabel}); never pass a guessed repo, directory, worktree, or package name. Put subdirectories and files in subpath or paths.`
    : `Use only a registered doc_ref handle from allowed (${allowedLabel}) verbatim.`;
  return {
    isError: true,
    content: [
      { type: 'text', text: code },
      { type: 'text', text: checkCode },
      { type: 'text', text: 'UNREGISTERED_REF' },
    ],
    structuredContent: {
      code,
      error_code: code,
      field,
      reason: 'UNREGISTERED_REF',
      allowed,
      recoverable: true,
      hint,
    },
  };
}

export function preflightRegisteredRefs(args, registeredRefs) {
  if (!registeredRefs || !args || typeof args !== 'object' || Array.isArray(args)) return undefined;
  if (registeredRefs.repoRefs && Object.prototype.hasOwnProperty.call(args, 'repo_ref')) {
    const value = args.repo_ref;
    if (typeof value !== 'string') return unregisteredRefRecovery('repo_ref', registeredRefs.repoRefs);
    const slash = value.indexOf('/');
    const handle = slash >= 0 ? value.slice(0, slash) : value;
    if (!registeredRefs.repoRefs.has(handle)) return unregisteredRefRecovery('repo_ref', registeredRefs.repoRefs);
  }
  if (registeredRefs.docRefs && Object.prototype.hasOwnProperty.call(args, 'doc_ref')) {
    const value = args.doc_ref;
    if (typeof value !== 'string' || value.includes('/') || !registeredRefs.docRefs.has(value)) {
      return unregisteredRefRecovery('doc_ref', registeredRefs.docRefs);
    }
  }
}

export function filterRequest(line, policy = loadPolicy(), registeredRefs = undefined) {
  const request = JSON.parse(line);
  if (request?.method === 'tools/call') {
    const result = preflight(request.params?.arguments, policy)
      ?? preflightRegisteredRefs(request.params?.arguments, registeredRefs);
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

/** Verifies the server identity and the exact L1 tool inventory. */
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
    const denied = preflight(args, this.policy);
    if (denied) return denied;
    const prepared = args && typeof args === 'object' && !Array.isArray(args)
      ? canonicalizeRootPaths({ ...args })
      : args;
    const connection = await this.connect();
    const badRef = preflightRegisteredRefs(prepared, this.registeredRefs);
    if (badRef) return badRef;
    return connection.request('tools/call', { name, arguments: prepared }, this.timeoutMs, signal);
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
 * stdio <-> l1.sock bridge. Client lines are preflighted, empty lines are
 * skipped, both directions honour backpressure, and a lost kernel connection
 * fails in-flight requests, then reconnects and replays the client's
 * initialize. When the kernel stays away the bridge exits 69.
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
        // A replacement connection replays the client's own initialize and
        // re-verifies the server before queued traffic resumes.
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
      if (message.method === 'tools/call') canonicalizeRootPaths(message.params?.arguments);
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

/** Pi extension entry: registers the L1 tools over one persistent client. */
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
    return !!process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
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
