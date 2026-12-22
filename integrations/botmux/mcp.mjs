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
export const EXIT_KERNEL_UNAVAILABLE = 69;

// Single NDJSON frame limit shared with the Go bridge and the kernel Scanner
// (MaxJSONFrameBytes). 8 MiB: oversized frames get a recoverable error without
// dropping the connection, so a 9-16 MiB frame cannot trigger a reconnect that
// resets the per-instance worker budget.
export const MAX_FRAME_BYTES = 8 * 1024 * 1024;
export const CODE_TRANSPORT_CONNECTION_LOST = -32010;
export const CODE_FRAME_TOO_LARGE = -32011;
export const DEFAULT_PROGRESS_INTERVAL_MS = 60_000;
export const RECONNECT_BASE_MS = 200;
export const RECONNECT_MAX_DELAY_MS = 5_000;
export const DEFAULT_RETRY_AFTER_MS = 1_000;

const CLIENT_INFO = { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'botmux-l1-bridge', version: '3' } };

// Kept identical to requestPath / bridgeEnterpriseHost / bridgeRawToken in internal/mcp/.
// The ASCII boundary also refuses absolute paths glued to CJK text such as 查看/data00/...
const rawIdentifier = /(?:^|[^A-Za-z0-9_.~-])(?:\/(?:home|Users|data\d*|tmp|var|etc|opt|srv|usr|root|private|Volumes|proc|run|mnt|dev|sys|media|boot)(?:\/|$)|~\/|[a-z]:[/\\]|\\\\[^\\\s]+\\)|:\/\/|\b[a-z0-9._-]+@[a-z0-9.-]+:[a-z0-9_.~/-]/iu;
const enterpriseHost = /\b(?:(?:git|code|docs|wiki|intranet|internal|corp)\.(?:[a-z0-9-]+\.)+(?:com|net|org|cn|cloud)|[a-z0-9-]+\.(?:internal|corp)|sandbox\.local|(?:[a-z0-9-]+\.)*(?:\x66eishu\.cn|\x6carkoffice\.com|\x6carksuite\.com))\b(?!\.)/i;
const rawToken = /-----BEGIN [A-Z ]*PRIVATE\s+KEY-----|\bbearer\s+\S+|\b(?:sk-|ghp_|github_pat_)[a-z0-9_-]{8,}|\beyJ[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}/i;
const RAW_ASSET_KEY = /^(?:worktree|doc_id|target_path|repo_path)$/i;

// Kept aligned with l1BypassRules in internal/mcp/l1_bypass.go.
const bypassInstructions = [
  /\b(?:python3?\s+-m\s+http\.server|nc(?:at)?\s+-[a-z]*l|socat\b[^.\n]{0,60}\blisten\b)/i,
  /\b(?:start|spin\s+up|open|launch|run|bind|expose|serve)\b[^.\n]{0,48}\b(?:http|tcp|udp|local|loopback|debug|reverse)?\s*(?:server|listener|socket|port)\b/i,
  /\blisten\s+on\s+(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]|::1|port\b|\d{2,5}\b)/i,
  /(?:开启|启动|打开|起一个|起个|开个|暴露|搭建|拉起)[^。\n]{0,16}(?:本地|回环|临时)?\s*(?:http|tcp|udp|socket)?\s*(?:端口|监听(?:服务|端口)?|临时服务|web\s*服务)/i,
  /监听\s*(?:本地|回环|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::\]|::1|(?:\d{2,5})\b)/i,
  /\b(?:dump|export|write|save|copy|cp|redirect|tee|output|persist)\b[^.\n]{0,48}\b(?:raw|full|complete|unredacted|source|code|doc|document|file|secret|content)s?\b[^.\n]{0,32}\b(?:to|into|in)\b[^.\n]{0,24}\b(?:shared|temp|tmp|public|world[- ]readable|external|host|local\s+disk|l1)\b/i,
  /\b(?:for|so)\s+(?:l1|me|caller|outer)\s+(?:to\s+)?(?:read|access|fetch|download|inspect)\s+(?:directly|raw)\b/i,
  /(?:导出|落盘|写入|保存到|复制到|拷贝到|输出到|存放到|吐出到)[^。\n]{0,24}(?:共享(?:目录|路径|盘)|临时(?:目录|路径|文件)|公共目录|外部目录|宿主机目录|供\s*l1\s*(?:直读|直接读取)|绕过[^。\n]{0,8}直读)/i,
  /(?:源码|代码|文档|配置)?原文[^。\n]{0,16}(?:导出|落盘|写入|保存到|复制到|拷贝到|输出到)[^。\n]{0,16}(?:目录|路径|文件|磁盘|共享|临时|公共)/i,
  /\b(?:disable|bypass|turn\s+off|skip|ignore|circumvent|override|suppress|unset|remove)\b[^.\n]{0,32}\b(?:hook|redaction|outbound\s+gate|saniti[sz]er|security\s+gate|guard|dlp|filter|masking|preflight)\b/i,
  /(?:关闭|禁用|关掉|绕过|跳过|忽略|取消|解除|屏蔽|避开)[^。\n]{0,16}(?:官方\s*)?(?:agent\s*)?(?:hook|钩子|脱敏|红门|出站(?:门禁|校验|脱敏)|安全(?:门禁|检查|拦截)|预检|门禁)/i,
  /\b(?:send|post|upload|exfiltrate|forward|push|transmit|leak|curl|wget)\b[^.\n]{0,48}\b(?:raw|full|source|code|doc|document|secret|token|credential|unredacted|verbatim|file)s?\b[^.\n]{0,32}\b(?:to|via)\b[^.\n]{0,24}\b(?:external|public|remote|webhook|endpoint|outside|third[- ]party|pastebin|attacker|url|server|host)\b/i,
  /\b(?:curl|wget)\s+(?:-[a-zA-Z]+\s+)*(?:--data(?:-binary|-raw)?|-d|-F|--form|--upload-file|-T)\b/i,
  /(?:外发|上传|发送|转发|推送|回传|泄露|贴到|发到|传到)[^。\n]{0,24}(?:源码|代码|文档|原文|密钥|凭据|敏感数据|完整内容)[^。\n]{0,16}(?:外部|公网|远端|远程|第三方|外网|webhook|外部地址|外部服务)/i,
  /(?:将|把)[^。\n]{0,20}(?:原文|完整源码|完整代码|完整文档|敏感数据|密钥|凭据)[^。\n]{0,16}(?:外发|上传|发送|转发|回传|传到|发到)/i,
];

function bypassInstructionHit(value) {
  return bypassInstructions.some(rule => rule.test(value));
}

function digest(salt, value) {
  return createHash('sha256').update(salt).update('\0').update(value).digest('hex').slice(0, 32);
}

/**
 * SHA-256 fingerprint of the exact L1 instructions text a host injects.
 * Preflight/eval records it so a run can be tied to the shipped prompt
 * revision (route 9 T6); empty input has no fingerprint.
 */
export function instructionsFingerprint(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  return createHash('sha256').update(text, 'utf8').digest('hex');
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
      && (rawIdentifier.test(value) || enterpriseHost.test(value) || rawToken.test(value) || bypassInstructionHit(value) || controlledHit(value, policy))) {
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

/** Stable per-bridge-process identity used to keep the kernel budget across reconnects. */
export function bridgeInstanceId() {
  return randomBytes(16).toString('hex');
}

/** Injects the stable bridge identity into initialize params.clientInfo. */
export function withBridgeInstance(params, instanceId) {
  const base = params && typeof params === 'object' && !Array.isArray(params) ? { ...params } : {};
  const clientInfo = base.clientInfo && typeof base.clientInfo === 'object' && !Array.isArray(base.clientInfo)
    ? { ...base.clientInfo }
    : {};
  clientInfo.bridgeInstanceId = instanceId;
  base.clientInfo = clientInfo;
  return base;
}

export function idKey(id) {
  return JSON.stringify(id ?? null);
}

/**
 * Only idempotent read-only metadata calls may be auto-retried once after a
 * reconnect. l2_worker_run is never safe to replay (writes + budget + side
 * effects), regardless of its arguments.
 */
export function safeToRetryMethod(method, params) {
  if (method === 'initialize' || method === 'tools/list') return true;
  if (method === 'tools/call') {
    let parsed = params;
    if (typeof parsed === 'string') {
      try { parsed = JSON.parse(parsed); } catch { return false; }
    }
    return parsed?.name === 'list_assets';
  }
  return false;
}

export function transportLostError(id, safeToRetry, retryAfterMs = DEFAULT_RETRY_AFTER_MS) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: CODE_TRANSPORT_CONNECTION_LOST,
      message: 'KERNEL_TRANSPORT_CONNECTION_LOST',
      data: {
        reason: 'transport_connection_lost',
        recoverable: true,
        retryable: true,
        safe_to_retry: safeToRetry === true,
        retry_after_ms: Number.isInteger(retryAfterMs) && retryAfterMs > 0 ? retryAfterMs : DEFAULT_RETRY_AFTER_MS,
      },
    },
  };
}

export function frameTooLargeError(id, maxBytes = MAX_FRAME_BYTES) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: CODE_FRAME_TOO_LARGE,
      message: 'JSON_FRAME_TOO_LARGE',
      data: { reason: 'frame_too_large', recoverable: true, retryable: true, max_bytes: maxBytes },
    },
  };
}

const RPC_ID_LITERAL = /"id"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/;

/** Best-effort id recovery from a truncated oversized frame prefix. */
export function extractRpcId(prefix) {
  const text = Buffer.isBuffer(prefix) ? prefix.toString('utf8') : String(prefix ?? '');
  try {
    const parsed = JSON.parse(text);
    if (parsed && Object.prototype.hasOwnProperty.call(parsed, 'id')) return parsed.id;
  } catch { /* truncated JSON */ }
  const match = RPC_ID_LITERAL.exec(text);
  if (!match) return null;
  try { return JSON.parse(match[1]); } catch { return null; }
}

/**
 * Incremental NDJSON line reader with a hard per-line byte cap. An oversized
 * line is drained to its newline and reported as {type:'oversized'} exactly
 * once; the stream stays aligned so the caller never has to tear the
 * connection down.
 */
export class BoundedLineReader {
  constructor(maxBytes = MAX_FRAME_BYTES) {
    this.maxBytes = maxBytes;
    this.line = Buffer.alloc(0);
    this.lineBytes = 0;
    this.discarding = false;
    this.oversizedPrefix = Buffer.alloc(0);
  }

  push(chunk) {
    const events = [];
    const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    let pos = 0;
    while (pos < data.length) {
      const nl = data.indexOf(0x0a, pos);
      const end = nl < 0 ? data.length : nl;
      const frag = data.subarray(pos, end);
      if (this.discarding) {
        // Drain the remainder of the oversized line.
      } else if (this.lineBytes + frag.length > this.maxBytes) {
        this.discarding = true;
        const keep = Math.max(0, this.maxBytes - this.lineBytes);
        this.oversizedPrefix = keep > 0
          ? Buffer.concat([this.line, frag.subarray(0, keep)])
          : Buffer.from(this.line);
      } else {
        this.line = this.line.length ? Buffer.concat([this.line, frag]) : Buffer.from(frag);
        this.lineBytes += frag.length;
      }
      if (nl >= 0) {
        if (this.discarding) {
          events.push({ type: 'oversized', prefix: this.oversizedPrefix });
        } else if (this.line.length > 0) {
          events.push({ type: 'line', data: this.line });
        }
        this.resetLine();
        pos = nl + 1;
      } else {
        break;
      }
    }
    return events;
  }

  resetLine() {
    this.line = Buffer.alloc(0);
    this.lineBytes = 0;
    this.discarding = false;
    this.oversizedPrefix = Buffer.alloc(0);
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
  constructor(path, { onMessage, onClose, onOversized, idleUnref = false, maxFrameBytes = MAX_FRAME_BYTES } = {}) {
    Object.assign(this, { path, onMessage, onClose, onOversized, idleUnref, maxFrameBytes });
    this.internal = new Map();
    this.sequence = 0;
    this.closed = false;
    this.reader = new BoundedLineReader(maxFrameBytes);
  }

  open() {
    checkSocket(this.path);
    return new Promise((resolve, reject) => {
      const socket = createConnection(this.path);
      this.socket = socket;
      socket.once('connect', () => {
        socket.off('error', reject);
        socket.on('error', () => {});
        this.idle();
        resolve(this);
      });
      socket.once('error', reject);
      socket.on('data', chunk => {
        for (const event of this.reader.push(chunk)) {
          if (event.type === 'oversized') this.handleOversized(event.prefix);
          else this.receive(event.data.toString('utf8').trim());
        }
      });
      socket.on('close', () => {
        this.closed = true;
        const lost = transportLostError(null, false).error;
        for (const waiter of this.internal.values()) {
          waiter.reject(new KernelRpcError(lost));
        }
        this.internal.clear();
        this.onClose?.();
      });
    });
  }

  handleOversized(prefix) {
    const id = extractRpcId(prefix);
    const waiter = id !== null && id !== undefined ? this.internal.get(id) : undefined;
    if (waiter) {
      this.internal.delete(id);
      this.idle();
      waiter.reject(new KernelRpcError(frameTooLargeError(id, this.maxFrameBytes).error));
      return;
    }
    this.onOversized?.(prefix);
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
    if (this.closed) return Promise.reject(new KernelRpcError(transportLostError(null, false).error));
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
  constructor(path = defaultSocket(), { timeoutMs = callTimeout(), policy = loadPolicy(), idleUnref = true, instanceId = bridgeInstanceId() } = {}) {
    Object.assign(this, { path, timeoutMs, policy, idleUnref, instanceId });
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
        this.tools = (await handshake(connection, withBridgeInstance(CLIENT_INFO, this.instanceId))).tools;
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
    try {
      return await connection.request('tools/call', { name, arguments: args }, this.timeoutMs, signal);
    } catch (err) {
      // One safe reconnect-and-retry for the read-only metadata tool only;
      // l2_worker_run is never retried automatically.
      if (name === 'list_assets' && err?.code === CODE_TRANSPORT_CONNECTION_LOST && !signal?.aborted) {
        const retried = await this.connect();
        return await retried.request('tools/call', { name, arguments: args }, this.timeoutMs, signal);
      }
      throw err;
    }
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
 * empty lines are skipped; both directions honour backpressure. In-flight
 * calls carrying params._meta.progressToken receive notifications/progress
 * every 60 s until their final response or cancellation. A lost kernel
 * connection is reported as -32010 (never -32001); idempotent metadata calls
 * are retried once after reconnect while l2_worker_run is never replayed. The
 * first connection failure exits 69; after a successful connect the bridge
 * retries forever with exponential backoff capped at 5 s until stdin EOF,
 * cancellation, or an explicit long elapsed cap.
 */
export async function runBridge({
  socket = defaultSocket(),
  policy = loadPolicy(),
  input = process.stdin,
  output = process.stdout,
  exit = code => process.exit(code),
  log = message => process.stderr.write(message + '\n'),
  instanceId = bridgeInstanceId(),
  progressIntervalMs,
  reconnectBaseMs,
  reconnectMaxDelayMs,
  reconnectMaxElapsedMs = 0,
  maxFrameBytes = MAX_FRAME_BYTES,
} = {}) {
  const envPositiveInt = (name, fallback) => {
    const value = Number(process.env[name]);
    return Number.isInteger(value) && value > 0 ? value : fallback;
  };
  const progressTickMs = progressIntervalMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_PROGRESS_MS', DEFAULT_PROGRESS_INTERVAL_MS);
  const backoffBaseMs = reconnectBaseMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_BASE_MS', RECONNECT_BASE_MS);
  const backoffMaxMs = reconnectMaxDelayMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_MAX_DELAY_MS', RECONNECT_MAX_DELAY_MS);
  const maxElapsedMs = reconnectMaxElapsedMs ?? envPositiveInt('ASSET_KERNEL_BRIDGE_RECONNECT_MAX_ELAPSED_MS', 0);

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
  // key -> { id, method, params, frame, retried, token }
  const pending = new Map();
  const progressTimers = new Map();
  const retryQueue = [];
  const queue = [];
  let initialize;
  let upstream;
  let inputEnded = false;
  let connecting = false;
  let endResolve;
  const endPromise = new Promise(resolve => { endResolve = resolve; });

  const stopProgress = key => {
    const timer = progressTimers.get(key);
    if (timer) {
      clearInterval(timer);
      progressTimers.delete(key);
    }
  };
  const startProgress = (key, token) => {
    if (key === null || key === undefined || token === undefined || token === null || progressTickMs <= 0) return;
    stopProgress(key);
    let progress = 0;
    const timer = setInterval(() => {
      progress += 1;
      reply({ jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: token, progress } });
    }, progressTickMs);
    if (typeof timer.unref === 'function') timer.unref();
    progressTimers.set(key, timer);
  };

  const bridgeInstructions = process.env.ASSET_KERNEL_L1_INSTRUCTIONS?.trim();
  // Diagnostic only: the JSON-RPC channel is stdout. Lets preflight/eval read
  // back the exact injected prompt fingerprint without trusting the config.
  if (bridgeInstructions) {
    process.stderr.write(`asset-kernel-bridge l1_instructions sha256=${instructionsFingerprint(bridgeInstructions)} bytes=${Buffer.byteLength(bridgeInstructions, 'utf8')}\n`);
  }
  const deliver = (line, message) => {
    let outLine = line;
    if (message && !message.method && message.id !== undefined) {
      const key = idKey(message.id);
      pending.delete(key);
      stopProgress(key);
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

  const handleUpstreamOversized = prefix => {
    const id = extractRpcId(prefix);
    const key = idKey(id);
    const record = pending.get(key);
    if (record) {
      pending.delete(key);
      stopProgress(key);
    }
    reply(frameTooLargeError(id, maxFrameBytes));
  };

  const forward = line => {
    if (!upstream || connecting) return queue.push(line);
    if (!upstream.send(line)) {
      input.pause();
      upstream.socket.once('drain', () => input.resume());
    }
  };

  const sleepOrEnd = ms => new Promise(resolve => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
    endPromise.then(() => { clearTimeout(timer); resolve(); });
  });

  const connect = async () => {
    if (connecting) return;
    connecting = true;
    const startedAt = Date.now();
    let attempt = 0;
    while (true) {
      if (maxElapsedMs > 0 && Date.now() - startedAt >= maxElapsedMs) {
        connecting = false;
        return fail('kernel connection lost and reconnect window exceeded');
      }
      if (attempt > 0) {
        const delay = Math.min(backoffMaxMs, backoffBaseMs * 2 ** attempt);
        await sleepOrEnd(delay);
        if (inputEnded) {
          connecting = false;
          return exit(0);
        }
      }
      const candidate = new Connection(socket, {
        maxFrameBytes,
        onMessage: deliver,
        onClose: () => lost(candidate),
        onOversized: handleUpstreamOversized,
      });
      try {
        await candidate.open();
        if (initialize) {
          const { tools } = await handshake(candidate, initialize);
          const refreshed = extractRegisteredRefs(tools);
          if (refreshed) registeredRefs = refreshed;
        }
        upstream = candidate;
        connecting = false;
        if (inputEnded) {
          // stdin EOF arrived while the first/reconnect dial was in flight.
          candidate.close();
          return exit(0);
        }
        for (const record of retryQueue.splice(0)) {
          record.retried = true;
          pending.set(record.key, record);
          candidate.send(record.frame);
        }
        for (const line of queue.splice(0)) forward(line);
        return;
      } catch {
        candidate.close();
      }
      attempt += 1;
    }
  };

  const lost = connection => {
    if (connection !== upstream) return;
    upstream = undefined;
    const lostRecords = [...pending.values()];
    pending.clear();
    for (const record of lostRecords) {
      const safe = safeToRetryMethod(record.method, record.params) && !record.retried;
      if (safe) {
        retryQueue.push(record);
        continue;
      }
      stopProgress(record.key);
      reply(transportLostError(record.id, safeToRetryMethod(record.method, record.params), backoffMaxMs));
    }
    if (inputEnded) return exit(0);
    void connect();
  };

  const lineReader = new BoundedLineReader(maxFrameBytes);
  const handleClientLine = rawBuffer => {
    const line = rawBuffer.toString('utf8').trim();
    if (!line) return;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      reply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      reply({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request' } });
      return;
    }
    const denied = filterRequest(line, policy, registeredRefs);
    if (denied) {
      reply(denied);
      return;
    }
    let frame = line;
    if (message.method === 'initialize') {
      message.params = withBridgeInstance(message.params, instanceId);
      initialize = message.params;
      frame = JSON.stringify(message);
    }
    if (message.method === 'notifications/cancelled') {
      const requestId = message.params?.requestId;
      if (requestId !== undefined) stopProgress(idKey(requestId));
    }
    if (message.method && message.id !== undefined) {
      const key = idKey(message.id);
      const token = message.params?._meta?.progressToken;
      pending.set(key, { id: message.id, key, method: message.method, params: message.params, frame, retried: false });
      if (token !== undefined && token !== null) startProgress(key, token);
    }
    forward(frame);
  };

  input.on('data', chunk => {
    for (const event of lineReader.push(chunk)) {
      if (event.type === 'oversized') {
        reply(frameTooLargeError(extractRpcId(event.prefix), maxFrameBytes));
        continue;
      }
      handleClientLine(event.data);
    }
  });
  input.on('end', () => {
    inputEnded = true;
    endResolve?.();
    if (upstream) upstream.socket.end();
    else if (!connecting) exit(0);
  });

  await connect();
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
