import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  DEFAULT_L1_PATH_GUIDANCE,
  PROTECTED_BOTMUX_ENV_KEYS,
  assertNoHostConflicts,
  beforeAgentSpawn,
  checkSnapshotDirectory,
  checkedFile,
  checkedTree,
  detectHostConflicts,
  loadConfig,
  runPreflightCheck,
  withKernelMcp,
  withL1Instructions,
} from './index.mjs';
import register, {
  ALLOWED_L1_TOOLS, DEFAULT_CALL_TIMEOUT_MS, EXIT_KERNEL_UNAVAILABLE, KernelClient, filterRequest, inspectKernel,
  canonicalizeRootPaths, extractRegisteredRefs, loadPolicy, preflight, preflightPolicy, preflightRegisteredRefs,
} from './mcp.mjs';

test('root paths are canonicalised and traversal is left to fail closed', () => {
  // A peer that spells the root as "", "." or "./" means the tree root, which
  // is spelled by omitting subpath. Canonicalising costs nothing and keeps a
  // legitimate root listing off the boundary rule for a "." path segment.
  for (const subpath of ['', '.', './', '/', ' . ']) {
    const args = canonicalizeRootPaths({ repo_ref: 'r0', subpath });
    assert.equal('subpath' in args, false, `root spelled ${JSON.stringify(subpath)} still carries subpath`);
  }
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0', subpath: 'src/' }), { repo_ref: 'r0', subpath: 'src' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0', subpath: './src/' }), { repo_ref: 'r0', subpath: 'src' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0', subpath: './internal/pkg' }), { repo_ref: 'r0', subpath: 'internal/pkg' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0', subpath: 'src/.' }), { repo_ref: 'r0', subpath: 'src' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/' }), { repo_ref: 'r0' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/.' }), { repo_ref: 'r0' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/./src/' }), { repo_ref: 'r0/src' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/src/' }), { repo_ref: 'r0/src' });
  // Everything that is not a root spelling is handed on exactly as written, so
  // the kernel and the boundary rule still refuse it.
  for (const subpath of ['..', '../x', 'src/../..', '.git', 'src/.git', '/etc/passwd', 'a//b']) {
    assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0', subpath }), { repo_ref: 'r0', subpath }, subpath);
  }
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/..' }), { repo_ref: 'r0/..' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/.git' }), { repo_ref: 'r0/.git' });
  assert.deepEqual(canonicalizeRootPaths({ repo_ref: 'r0/.github/workflows' }), { repo_ref: 'r0/.github/workflows' });
});

const here = dirname(fileURLToPath(import.meta.url));
const bridgePath = join(here, 'mcp.mjs');
const node = realpathSync(process.execPath);
const EXPECTED_L1_TOOLS = [
  'assertion_register', 'doc_exec_packet', 'doc_meta', 'doc_outline', 'repo_bundle_close',
  'repo_exec_packet', 'repo_outline', 'repo_review_packet', 'repo_tree', 'repo_verify_gate',
];
const cases = JSON.parse(readFileSync(join(here, 'preflight-cases.json'), 'utf8'));

function findBwrap() {
  const candidates = [process.env.BOTMUX_TEST_BWRAP, join(process.env.HOME ?? '', '.local/bin/bwrap'), ...(process.env.PATH ?? '').split(delimiter).map(dir => join(dir, 'bwrap'))];
  for (const candidate of candidates) {
    if (candidate && existsSync(candidate)) return realpathSync(candidate);
  }
}
const bwrap = findBwrap();

/** A line-delimited mock kernel on a 0600 socket that records traffic. */
function startKernel(path, { serverName = 'persona-asset-kernel', tools = EXPECTED_L1_TOOLS, mode = 0o600 } = {}) {
  const state = { connections: 0, initialize: [], calls: [], sockets: new Set() };
  const server = createServer(conn => {
    state.connections++;
    state.sockets.add(conn);
    conn.on('close', () => state.sockets.delete(conn));
    let buffer = '';
    conn.on('data', chunk => {
      buffer += chunk;
      let newline;
      while ((newline = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, newline);
        buffer = buffer.slice(newline + 1);
        if (!line.trim()) continue;
        const req = JSON.parse(line);
        const send = message => conn.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, ...message }) + '\n');
        if (req.method === 'initialize') {
          state.initialize.push(req.params);
          send({ result: { protocolVersion: '2024-11-05', serverInfo: { name: serverName, version: '0.2.0' } } });
        } else if (req.method === 'tools/list') {
          send({ result: { tools: tools.map(name => ({ name, description: name, inputSchema: { type: 'object' } })) } });
        } else if (req.method === 'tools/call') {
          state.calls.push(req.params);
          if (req.params.name === 'repo_tree') send({ error: { code: -32003, message: 'CONTROL_PLANE_LEAK_BLOCKED' } });
          else if (req.params.name === 'doc_meta') {
            send({ result: { isError: true, content: [{ type: 'text', text: 'ASSET_REF_UNKNOWN' }], structuredContent: { error_code: 'ASSET_REF_UNKNOWN' } } });
          } else if (req.params.arguments?.hold) {
            // never answers: lets a test cut the connection mid-call
          } else {
            send({ result: { isError: false, content: [{ type: 'text', text: 'ok' }], structuredContent: { echo: req.params.arguments } } });
          }
        }
      }
    });
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(path, () => {
      chmodSync(path, mode);
      state.close = () => new Promise(done => {
        for (const socket of state.sockets) socket.destroy();
        server.close(() => done());
      });
      resolve(state);
    });
  });
}

function fixture() {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-plugin-test-'));
  const sockDir = join(dir, 'private');
  mkdirSync(sockDir, { mode: 0o700 });
  return { dir, socket: join(sockDir, 'l1.sock'), l2: join(sockDir, 'l2.sock') };
}

function writeConfig(dir, config) {
  const path = join(dir, 'config.json');
  writeFileSync(path, JSON.stringify(config), { mode: 0o600 });
  return path;
}

/** A spawned stdio bridge with a line reader. */
function startBridge(args) {
  const child = spawn(node, [bridgePath, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
  const lines = [];
  const waiters = [];
  let buffer = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buffer += chunk;
    let newline;
    while ((newline = buffer.indexOf('\n')) >= 0) {
      lines.push(JSON.parse(buffer.slice(0, newline)));
      buffer = buffer.slice(newline + 1);
      waiters.splice(0).forEach(wake => wake());
    }
  });
  const exited = new Promise(resolve => child.once('exit', code => resolve(code)));
  return {
    child,
    exited,
    send: message => child.stdin.write((typeof message === 'string' ? message : JSON.stringify(message)) + '\n'),
    async next(match = () => true, timeoutMs = 10_000) {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const index = lines.findIndex(match);
        if (index >= 0) return lines.splice(index, 1)[0];
        if (Date.now() > deadline) throw Error('bridge reply timeout');
        await new Promise(resolve => {
          waiters.push(resolve);
          setTimeout(resolve, 100);
        });
      }
    },
    lines,
  };
}

const initialize = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'cli-under-test', version: '1' } } };

test('module exports expose the sorted 10-tool L1 allowlist and a 660 s default', () => {
  assert.deepEqual([...ALLOWED_L1_TOOLS], EXPECTED_L1_TOOLS);
  assert.ok(Object.isFrozen(ALLOWED_L1_TOOLS));
  assert.ok(DEFAULT_CALL_TIMEOUT_MS >= 660_000);
  assert.equal(existsSync(join(here, 'launch.mjs')), false);
  const source = readFileSync(join(here, 'index.mjs'), 'utf8');
  for (const banned of ['--unshare-all', '--clearenv', '/home/agent', '--setting-sources', '--new-session']) {
    assert.ok(!source.includes(`'${banned}'`), banned);
  }
});

test('both L1 entry points accept prose, routes and dotted file names', () => {
  for (const intent of cases.allow) {
    const params = { name: 'doc_exec_packet', arguments: { doc_ref: 'draft', intent } };
    assert.equal(preflight(params.arguments, undefined), undefined, intent);
    assert.equal(filterRequest(JSON.stringify({ method: 'tools/call', id: 1, params }), undefined), undefined, intent);
  }
});

test('both L1 entry points refuse nested raw identifiers before socket access', async () => {
  for (const key of ['worktree', 'Doc_ID']) {
    const result = await inspectKernel('/missing', { name: 'doc_meta', arguments: { [key]: 'opaque' } });
    assert.equal(result.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED');
  }
  for (const value of cases.deny) {
    const params = { name: 'doc_exec_packet', arguments: { doc_ref: 'draft', intent: 'edit', nested: [value] } };
    const result = await inspectKernel('/missing', params);
    assert.equal(result.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED', value);
    assert.equal(result.structuredContent.recoverable, true);
    assert.match(result.structuredContent.hint, /repo_ref.*doc_ref/);
    assert.ok(!JSON.stringify(result).includes(value));
    assert.deepEqual(filterRequest(JSON.stringify({ method: 'tools/call', id: 2, params }), undefined), { jsonrpc: '2.0', id: 2, result });
  }
});

test('configured controlled domains and secrets are refused from salted digests only', () => {
  const token = preflightPolicy(['Docs.Controlled.Example', 'tokSecretABC123', 'abc']);
  const decoded = Buffer.from(token, 'base64url').toString('utf8');
  assert.ok(!/controlled|toksecret/i.test(decoded), 'plain text must not reach the sandbox');
  const policy = loadPolicy(token);
  for (const unsafe of ['see docs.controlled.example/page', '查看DOCS.CONTROLLED.EXAMPLE', 'id=toksecretabc123', '文档tokSecretABC123']) {
    assert.equal(preflight({ repo_ref: 'demo', intent: unsafe }, policy)?.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED', unsafe);
  }
  assert.equal(preflight({ repo_ref: 'demo', intent: 'abc is too short to be a secret' }, policy), undefined);
  assert.equal(preflight({ repo_ref: 'demo', intent: 'controlled example docs' }, policy), undefined);
});

test('KernelClient reuses one connection, passes isError and RPC codes, and reconnects after a restart', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let kernel = await startKernel(socket);
  const client = new KernelClient(socket, { policy: undefined, idleUnref: false });
  t.after(() => client.close());
  for (let index = 0; index < 3; index++) {
    assert.equal((await client.call('repo_outline', { repo_ref: 'demo' })).isError, false);
  }
  assert.equal(kernel.connections, 1, 'Pi calls must share one handshake');
  const failed = await client.call('doc_meta', { doc_ref: 'missing' });
  assert.equal(failed.isError, true);
  assert.equal(failed.structuredContent.error_code, 'ASSET_REF_UNKNOWN');
  await assert.rejects(client.call('repo_tree', { repo_ref: 'demo' }), err => err.code === -32003 && /CONTROL_PLANE_LEAK_BLOCKED/.test(err.message));

  const held = client.call('repo_exec_packet', { repo_ref: 'demo', hold: true });
  await new Promise(resolve => setTimeout(resolve, 100));
  await kernel.close();
  await assert.rejects(held, /KERNEL_CONNECTION_LOST/);
  rmSync(socket, { force: true });
  kernel = await startKernel(socket);
  t.after(() => kernel.close());
  assert.equal((await client.call('repo_outline', { repo_ref: 'demo' })).isError, false);
  assert.equal(client.connections, 2);
});

test('KernelClient refuses unsafe sockets, foreign servers and tool drift', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const options of [{ mode: 0o644 }, { serverName: 'other' }, { tools: [...EXPECTED_L1_TOOLS, 'repo_slice'] }]) {
    const kernel = await startKernel(socket, options);
    await assert.rejects(inspectKernel(socket), /Unsafe socket|Unexpected MCP server|Unexpected tool inventory/);
    await kernel.close();
    rmSync(socket, { force: true });
  }
});

test('Pi extension registers L1 tools over one persistent connection and keeps isError', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const kernel = await startKernel(socket);
  t.after(() => kernel.close());
  const saved = process.env.ASSET_KERNEL_L1_SOCKET;
  process.env.ASSET_KERNEL_L1_SOCKET = socket;
  t.after(() => { process.env.ASSET_KERNEL_L1_SOCKET = saved; });
  const tools = new Map();
  await register({ registerTool: tool => tools.set(tool.name, tool) });
  assert.deepEqual([...tools.keys()].sort(), EXPECTED_L1_TOOLS);
  const ok = await tools.get('repo_outline').execute('call-1', { repo_ref: 'demo' });
  assert.equal(ok.isError, false);
  const failed = await tools.get('doc_meta').execute('call-2', { doc_ref: 'missing' });
  assert.equal(failed.isError, true);
  assert.deepEqual(failed.details, { error_code: 'ASSET_REF_UNKNOWN' });
  const denied = await tools.get('doc_outline').execute('call-3', { doc_ref: 'a', intent: '查看/data00/x' });
  assert.equal(denied.isError, true);
  assert.equal(denied.details.code, 'ASSET_RAW_IDENTIFIER_DENIED');
  await assert.rejects(tools.get('repo_tree').execute('call-4', { repo_ref: 'demo' }), err => err.code === -32003);
  assert.equal(kernel.connections, 1);
});

test('stdio bridge skips blank lines, preflights, replays initialize after a restart and exits 69 when the kernel is gone', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let kernel = await startKernel(socket);
  const bridge = startBridge(['--socket', socket, '--policy', preflightPolicy(['docs.controlled.example'])]);
  t.after(() => bridge.child.kill());
  bridge.send('');
  bridge.send('   ');
  bridge.send(initialize);
  assert.equal((await bridge.next(m => m.id === 1)).result.serverInfo.name, 'persona-asset-kernel');
  bridge.send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  bridge.send('{not json');
  assert.equal((await bridge.next(m => m.error?.code === -32700)).id, null);
  bridge.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'repo_outline', arguments: { repo_ref: 'demo', intent: '查看/data00/work' } } });
  assert.equal((await bridge.next(m => m.id === 2)).result.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED');
  bridge.send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'repo_outline', arguments: { repo_ref: 'demo', intent: 'open docs.controlled.example' } } });
  assert.equal((await bridge.next(m => m.id === 3)).result.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED');
  bridge.send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'repo_outline', arguments: { repo_ref: 'demo' } } });
  assert.equal((await bridge.next(m => m.id === 4)).result.isError, false);
  assert.equal(bridge.lines.length, 0, 'blank lines must not produce replies');
  assert.equal(kernel.calls.length, 1, 'refused calls never reach the kernel');

  bridge.send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'repo_exec_packet', arguments: { repo_ref: 'demo', hold: true } } });
  await new Promise(resolve => setTimeout(resolve, 200));
  await kernel.close();
  assert.equal((await bridge.next(m => m.id === 5)).error.message, 'KERNEL_CONNECTION_LOST');
  rmSync(socket, { force: true });
  kernel = await startKernel(socket);
  bridge.send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'repo_outline', arguments: { repo_ref: 'demo' } } });
  assert.equal((await bridge.next(m => m.id === 6)).result.isError, false);
  assert.equal(kernel.initialize[0].clientInfo.name, 'cli-under-test', 'reconnect replays the client initialize');

  await kernel.close();
  rmSync(socket, { force: true });
  assert.equal(await bridge.exited, EXIT_KERNEL_UNAVAILABLE);
});

test('stdio bridge refuses an unsafe socket at startup', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const kernel = await startKernel(socket, { mode: 0o660 });
  t.after(() => kernel.close());
  const bridge = startBridge(['--socket', socket]);
  assert.equal(await bridge.exited, EXIT_KERNEL_UNAVAILABLE);
  assert.equal(kernel.connections, 0);
});

test('trust chain checks parent directory write bits and dependency trees', t => {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-trust-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const shared = join(dir, 'shared');
  mkdirSync(shared);
  const file = join(shared, 'tool');
  writeFileSync(file, '', { mode: 0o755 });
  assert.equal(checkedFile(file), file);
  chmodSync(shared, 0o777);
  assert.throws(() => checkedFile(file), /Untrusted runtime directory/);
  chmodSync(shared, 0o755);
  const modules = join(dir, 'node_modules', 'dep');
  mkdirSync(modules, { recursive: true });
  writeFileSync(join(modules, 'index.js'), '', { mode: 0o644 });
  checkedTree(join(dir, 'node_modules'));
  chmodSync(join(modules, 'index.js'), 0o666);
  assert.throws(() => checkedTree(join(dir, 'node_modules')), /Untrusted runtime tree/);
  checkedTree(join(dir, 'absent'));
});

test('config is validated strictly and enforce_levels selects leveled entries', t => {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-config-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = { socket: '/run/x/l1.sock', bwrap: '/usr/bin/bwrap' };
  const config = loadConfig(writeConfig(dir, { ...base, enforce_levels: ['L4'], controlled_paths: ['/always', { value: '/l4', level: 'L4' }, { value: '/l3', level: 'L3' }] }));
  assert.deepEqual(config.controlled_paths, ['/always', '/l4']);
  assert.equal(config.callTimeoutMs, DEFAULT_CALL_TIMEOUT_MS);
  assert.deepEqual(loadConfig(writeConfig(dir, { ...base, controlled_paths: [{ value: '/l3', level: 'L3' }] })).controlled_paths, ['/l3']);
  for (const bad of [{ ...base, controled_paths: [] }, { ...base, controlled_env_keys: ['A=B'] }, { ...base, controlled_paths: [{ value: '/x' }] }, { ...base, call_timeout_seconds: -1 }]) {
    assert.throws(() => loadConfig(writeConfig(dir, bad)), /Invalid runtime config/);
  }
  chmodSync(join(dir, 'config.json'), 0o666);
  assert.throws(() => loadConfig(join(dir, 'config.json')), /Untrusted runtime file/);
});

test('MCP registration is added without changing any original argument', () => {
  const server = { command: '/n', args: ['/b/mcp.mjs', '--socket', '/s/l1.sock'], extension: '/b/mcp.mjs', timeoutMs: 660_000 };
  const launches = {
    'claude-code': ['--dangerously-skip-permissions', '--resume', 'sess-1', '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}', '--', '-starts with a dash'],
    codex: ['resume', 'sess-2', '--dangerously-bypass-approvals-and-sandbox', '-c', 'model_reasoning_effort=high', '--', '-dash prompt'],
    antigravity: ['--app_data_dir', 'state', '--conversation', 'c1', '--settings', '{}'],
    pi: ['--extension', '/x/pi-turn-boundary-extension.js', '--session-id', 's', '--thinking', 'high', '-dash prompt'],
  };
  for (const [cli, args] of Object.entries(launches)) {
    const wrapped = withKernelMcp(cli, args, server);
    const added = wrapped.length - args.length;
    const at = args.findIndex(arg => arg.startsWith('-'));
    assert.deepEqual([...wrapped.slice(0, at), ...wrapped.slice(at + added)], args, cli);
    if (cli === 'claude-code') assert.deepEqual(JSON.parse(wrapped[at + 1]).mcpServers.asset_kernel.args, server.args);
    if (cli === 'codex') assert.ok(wrapped.includes('mcp_servers.asset_kernel.tool_timeout_sec=660'));
    if (cli === 'pi') assert.deepEqual(wrapped.slice(0, 2), ['--extension', '/b/mcp.mjs']);
    if (cli === 'antigravity') assert.equal(added, 0);
  }
  assert.deepEqual(withKernelMcp('claude-code', ['just a prompt'], server).slice(0, 2), ['just a prompt', '--mcp-config']);
});

async function sandboxFixture(t) {
  const { dir, socket, l2 } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const kernel = await startKernel(socket);
  const inner = await startKernel(l2);
  t.after(() => kernel.close());
  t.after(() => inner.close());
  const home = join(dir, 'home');
  const repo = join(dir, 'controlled', 'repo');
  const creds = join(home, '.config', 'docs-cli');
  const work = join(dir, 'work');
  for (const path of [repo, creds, join(home, '.claude'), work]) mkdirSync(path, { recursive: true });
  writeFileSync(join(repo, 'main.go'), 'package controlled\n');
  writeFileSync(join(creds, 'token.json'), '{"t":"controlled"}');
  writeFileSync(join(dir, 'git-credentials'), 'controlled');
  writeFileSync(join(home, '.claude', 'settings.json'), '{"hooks":{"PreToolUse":[]}}');
  writeFileSync(join(work, 'notes.md'), 'open work');
  const configPath = writeConfig(dir, {
    socket, bwrap, node,
    controlled_paths: [join(dir, 'controlled')],
    controlled_credential_paths: ['~/.config/docs-cli', join(dir, 'git-credentials'), '~/.absent-cli'],
    controlled_env_keys: ['CONTROLLED_TOKEN'],
    controlled_domains: ['docs.controlled.example'],
    secrets: ['rawDocToken42'],
  });
  return { dir, socket, l2, kernel, inner, home, controlled: join(dir, 'controlled'), repo, creds, work, configPath };
}


test('beforeAgentSpawn fails closed on unsupported, remote, controlled-cwd and unsafe-socket launches', { skip: !bwrap && 'bwrap not installed' }, async t => {
  const f = await sandboxFixture(t);
  const launch = { cliId: 'codex', bin: '/bin/true', args: [], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' };
  const spawnWith = (overrides, options = { configPath: f.configPath }) => beforeAgentSpawn({ ...launch, ...overrides }, options);
  await assert.rejects(spawnWith({ cliId: 'other' }), /Unsupported isolated CLI/);
  await assert.rejects(spawnWith({ remote: true }), /fresh local/);
  await assert.rejects(spawnWith({ backendType: 'ssh' }), /fresh local/);
  await assert.rejects(spawnWith({ cwd: f.repo }), /controlled path/);
  await assert.rejects(spawnWith({}, { configPath: join(f.dir, 'missing.json') }), /Runtime config unavailable/);
  chmodSync(f.socket, 0o666);
  await assert.rejects(spawnWith({}), /L1 socket unavailable/);
  chmodSync(f.socket, 0o600);
  const plan = await spawnWith({});
  assert.equal(plan.bin, bwrap);
  assert.equal(plan.cwd, f.work);
  for (const banned of ['--unshare-all', '--clearenv', '--unshare-net', '--setting-sources', '--new-session']) assert.ok(!plan.args.includes(banned), banned);
});

test('real bwrap: controlled assets are hidden, everything else stays reachable and the L1 bridge round-trips', { skip: !bwrap && 'bwrap not installed' }, async t => {
  const f = await sandboxFixture(t);
  const loopback = createServer(conn => conn.end('loopback-ok'));
  await new Promise(resolve => loopback.listen(0, '127.0.0.1', resolve));
  t.after(() => loopback.close());
  const probe = join(f.dir, 'probe.mjs');
  writeFileSync(probe, `
import { readFileSync, readdirSync, writeFileSync, readlinkSync } from 'node:fs';
import { connect } from 'node:net';
import { spawn } from 'node:child_process';
const [,, ...argv] = process.argv;
const spec = JSON.parse(argv[argv.indexOf('--mcp-config') + 1]).mcpServers.asset_kernel;
const input = JSON.parse(process.env.PROBE_INPUT);
const read = path => { try { return readFileSync(path, 'utf8'); } catch (err) { return 'ERR:' + err.code; } };
const list = path => { try { return readdirSync(path); } catch (err) { return 'ERR:' + err.code; } };
const write = path => { try { writeFileSync(path, 'x'); return 'written'; } catch (err) { return 'ERR:' + err.code; } };
const dial = (target, port) => new Promise(resolve => {
  const socket = port ? connect(port, target) : connect(target);
  let data = '';
  socket.on('data', chunk => { data += chunk; });
  socket.on('end', () => resolve(data || 'connected'));
  socket.on('connect', () => { if (!port) { socket.destroy(); resolve('connected'); } });
  socket.on('error', err => resolve('ERR:' + err.code));
});
const out = {
  argv,
  repoFile: read(input.repoFile), repoDir: list(input.repoDir), repoWrite: write(input.repoDir + '/new.go'),
  credFile: read(input.credFile), credDir: list(input.credDir), gitCredentials: read(input.gitCredentials),
  pluginConfig: read(input.configPath),
  hookConfig: read(input.hookConfig), workFile: read(input.workFile),
  env: { controlled: process.env.CONTROLLED_TOKEN ?? null, normal: process.env.NORMAL_KEY ?? null, plugin: process.env.BOTMUX_RUNTIME_PLUGIN ?? null, home: process.env.HOME },
  socketDir: list(input.socketDir), l2: await dial(input.l2), loopback: await dial('127.0.0.1', input.port),
  pids: readdirSync('/proc').filter(name => /^\\d+$/.test(name)).length, netns: readlinkSync('/proc/self/ns/net'),
  cwd: process.cwd(),
};
const bridge = spawn(spec.command, spec.args, { stdio: ['pipe', 'pipe', 'inherit'] });
const replies = new Map();
let buffer = '';
bridge.stdout.on('data', chunk => {
  buffer += chunk;
  for (let i; (i = buffer.indexOf('\\n')) >= 0; buffer = buffer.slice(i + 1)) {
    const message = JSON.parse(buffer.slice(0, i));
    replies.set(message.id, message);
  }
});
const call = (id, method, params) => bridge.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\\n');
call(1, 'initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'probe', version: '1' } });
bridge.stdin.write('\\n');
call(2, 'tools/list', {});
call(3, 'tools/call', { name: 'repo_outline', arguments: { repo_ref: 'demo', paths: ['pkg/main.go'] } });
call(4, 'tools/call', { name: 'repo_outline', arguments: { repo_ref: 'demo', intent: '查看/data00/work' } });
call(5, 'tools/call', { name: 'doc_outline', arguments: { doc_ref: 'spec', intent: 'see docs.controlled.example' } });
call(6, 'tools/call', { name: 'doc_outline', arguments: { doc_ref: 'spec', intent: 'token rawDocToken42' } });
for (let waited = 0; replies.size < 5 && waited < 100; waited++) await new Promise(r => setTimeout(r, 100));
bridge.stdin.end();
out.mcp = Object.fromEntries(replies);
out.bridgeExit = await new Promise(resolve => bridge.once('exit', resolve));
process.stdout.write(JSON.stringify(out));
`);
  const plan = await beforeAgentSpawn({
    cliId: 'claude-code',
    bin: node,
    args: [probe, '-starts with a dash'],
    cwd: f.work,
    env: {
      HOME: f.home, PATH: process.env.PATH, NORMAL_KEY: 'kept', CONTROLLED_TOKEN: 'secret', BOTMUX_RUNTIME_PLUGIN: join(here, 'index.mjs'),
      PROBE_INPUT: JSON.stringify({
        repoFile: join(f.repo, 'main.go'), repoDir: f.controlled, credFile: join(f.creds, 'token.json'), credDir: f.creds,
        gitCredentials: join(f.dir, 'git-credentials'), configPath: f.configPath, hookConfig: join(f.home, '.claude', 'settings.json'),
        workFile: join(f.work, 'notes.md'), socketDir: dirname(f.socket), l2: f.l2, port: loopback.address().port,
      }),
    },
    backendType: 'tmux',
  }, { configPath: f.configPath });
  // Spawned asynchronously: this event loop also hosts the mock kernel.
  const child = spawn(plan.bin, plan.args, { cwd: plan.cwd, env: plan.env });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk; });
  child.stderr.on('data', chunk => { stderr += chunk; });
  const code = await new Promise(resolve => child.once('exit', resolve));
  assert.equal(code, 0, stderr);
  const out = JSON.parse(stdout);
  t.diagnostic(JSON.stringify({ ...out, argv: out.argv.map(arg => arg.length > 40 ? arg.slice(0, 40) + '…' : arg) }));

  assert.equal(out.argv.at(-1), '-starts with a dash');
  assert.deepEqual(out.repoDir, []);
  assert.equal(out.repoFile, 'ERR:ENOENT');
  assert.equal(out.repoWrite, 'ERR:EROFS');
  assert.deepEqual(out.credDir, []);
  assert.match(out.credFile, /^ERR:/);
  assert.ok(!out.gitCredentials.includes('controlled'));
  assert.ok(!out.pluginConfig.includes('rawDocToken42') && !out.pluginConfig.includes('docs.controlled'));
  assert.equal(out.hookConfig, '{"hooks":{"PreToolUse":[]}}');
  assert.equal(out.workFile, 'open work');
  assert.equal(out.cwd, f.work);
  assert.deepEqual(out.env, { controlled: null, normal: 'kept', plugin: null, home: f.home });
  assert.deepEqual(out.socketDir, ['l1.sock']);
  assert.match(out.l2, /^ERR:/);
  assert.equal(out.loopback, 'loopback-ok');
  assert.ok(out.pids < 10, 'host processes must not be visible');
  assert.equal(out.netns, (await import('node:fs')).readlinkSync('/proc/self/ns/net'), 'host network namespace kept');

  assert.equal(out.mcp[1].result.serverInfo.name, 'persona-asset-kernel');
  assert.deepEqual(out.mcp[2].result.tools.map(tool => tool.name).sort(), EXPECTED_L1_TOOLS);
  assert.equal(out.mcp[3].result.isError, false);
  for (const id of [4, 5, 6]) assert.equal(out.mcp[id].result.structuredContent.code, 'ASSET_RAW_IDENTIFIER_DENIED', String(id));
  assert.equal(out.bridgeExit, 0);
  assert.equal(f.kernel.calls.length, 1, 'only the allowed call reached l1.sock');
  assert.equal(f.inner.connections, 0, 'l2.sock never reached');
});

const REAL_CLIS = { 'claude-code': 'claude', codex: 'codex', antigravity: 'agy', pi: 'pi' };
for (const [cliId, command] of Object.entries(REAL_CLIS)) {
  const found = (process.env.PATH ?? '').split(delimiter).map(dir => join(dir, command)).find(path => existsSync(path));
  test(`real bwrap: ${cliId} starts with its own HOME, PATH and injected kernel MCP`, { skip: (!bwrap || !found) && `${command} or bwrap not installed` }, async t => {
    const f = await sandboxFixture(t);
    const plan = await beforeAgentSpawn(
      { cliId, bin: realpathSync(found), args: ['--version'], cwd: f.work, env: { ...process.env }, backendType: 'pty' },
      { configPath: f.configPath, botmuxHome: join(f.home, '.botmux') },
    );
    const child = spawn(plan.bin, plan.args, { cwd: plan.cwd, env: plan.env });
    let output = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.on('data', chunk => { output += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), 60_000);
    const code = await new Promise(resolve => child.once('exit', resolve));
    clearTimeout(timer);
    t.diagnostic(`${cliId}: exit=${code} ${output.trim().split('\n')[0]}`);
    assert.equal(code, 0, output);
    assert.match(output, /\d+\.\d+/);
  });
}

test('detectHostConflicts catches built-in sandbox conflicts across .env, env, bots.json and config.json', t => {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-conflict-sandbox-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const botmuxHome = join(dir, '.botmux');
  mkdirSync(botmuxHome, { recursive: true });

  // Clean baseline: inactive .env + off bots + empty config
  writeFileSync(join(botmuxHome, '.env'), '# comment\nBOTMUX_SANDBOX=0\nOTHER=1\n');
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([
    { name: 'Clean Bot', larkAppId: 'app_clean', sandbox: 'off', readIsolation: false },
  ]));
  writeFileSync(join(botmuxHome, 'config.json'), JSON.stringify({ sandbox: 'off', readIsolation: false }));
  assert.deepEqual(detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir } }), []);

  // Inactive false/empty env values stay clean
  for (const inactive of ['', '0', 'false']) {
    writeFileSync(join(botmuxHome, '.env'), `export BOTMUX_SANDBOX=${JSON.stringify(inactive)}\n`);
    assert.deepEqual(detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir, BOTMUX_SANDBOX: inactive } }), [], `inactive=${inactive}`);
  }

  // Active conflicts across .env, runtime env, bots.json (sandbox + readIsolation), and config.json
  writeFileSync(join(botmuxHome, '.env'), 'export BOTMUX_SANDBOX=scratch # enabled\n');
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([
    { name: 'Clean Bot', larkAppId: 'app_clean', sandbox: 'off' },
    { name: 'Alpha Bot', larkAppId: 'app_alpha', sandbox: 'oncall' },
    { name: 'Legacy Bot', larkAppId: 'app_legacy', readIsolation: true },
    { name: 'Bool Bot', larkAppId: 'app_bool', sandbox: true },
  ]));
  writeFileSync(join(botmuxHome, 'config.json'), JSON.stringify({ sandbox: 'oncall', readIsolation: true }));

  const conflicts = detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir, BOTMUX_SANDBOX: '1' } });
  const codes = conflicts.map(c => c.code);
  assert.equal(codes.filter(c => c === 'BOTMUX_SANDBOX_ENV_CONFLICT').length, 2);
  assert.equal(codes.filter(c => c === 'BOTMUX_BOT_SANDBOX_CONFLICT').length, 3);
  assert.equal(codes.filter(c => c === 'BOTMUX_CONFIG_SANDBOX_CONFLICT').length, 2);

  const alphaConflict = conflicts.find(c => c.bot === 'Alpha Bot (app_alpha)');
  assert.ok(alphaConflict);
  assert.equal(alphaConflict.file, join(botmuxHome, 'bots.json'));
  assert.match(alphaConflict.remediation, /"sandbox": "off"/);

  // Scoped to a clean bot still flags host-wide .env and config.json conflicts, not sibling bots
  const scopedClean = detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir }, botAppId: 'app_clean' });
  assert.ok(scopedClean.every(c => c.bot === undefined));
  assert.equal(scopedClean.length, 3);

  // Malformed bots.json fails closed
  writeFileSync(join(botmuxHome, '.env'), '');
  writeFileSync(join(botmuxHome, 'config.json'), '{}');
  writeFileSync(join(botmuxHome, 'bots.json'), '{not-json');
  const malformed = detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir } });
  assert.equal(malformed.length, 1);
  assert.equal(malformed[0].code, 'BOTMUX_CONFIG_UNREADABLE');
});

test('detectHostConflicts catches credential-only isolation conflicts (device.json, marker, protectedMcpPolicy, protectedMcpCapabilities)', t => {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-conflict-cred-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const botmuxHome = join(dir, '.botmux');
  const altRoot = join(dir, 'alt-botmux');
  mkdirSync(join(botmuxHome, 'device-auth'), { recursive: true });
  mkdirSync(join(altRoot, 'sessions'), { recursive: true });

  // Empty protectedMcpPolicy is clean
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([
    { name: 'Empty Policy Bot', larkAppId: 'app_empty', protectedMcpPolicy: { capabilities: [], protectedHomePaths: [], redactEnv: [] } },
  ]));
  assert.deepEqual(detectHostConflicts({ home: dir, botmuxHome, env: { HOME: dir } }), []);

  // Broken symlink at device-auth/device.json still fails closed (no-follow lstat)
  symlinkSync(join(dir, 'nonexistent-target'), join(botmuxHome, 'device-auth', 'device.json'));
  writeFileSync(join(botmuxHome, 'device.json'), '{}');
  writeFileSync(join(botmuxHome, '.device-credential-isolation'), '1\n');
  writeFileSync(join(altRoot, 'device.json'), '{}');
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([
    {
      name: 'Guarded Bot',
      larkAppId: 'app_guarded',
      protectedMcpPolicy: { protectedHomePaths: ['.config/secret.json'], capabilities: [{ id: 'cap_a' }] },
    },
  ]));
  writeFileSync(join(botmuxHome, 'config.json'), JSON.stringify({
    protectedMcpCapabilities: {
      cap_disabled_still_isolates: {
        enabled: false,
        allowedPluginIds: ['plugin-a'],
        secret: { source: 'file', path: '.config/operator-secret' },
        containmentProfile: 'local-stdio-secret-v1',
      },
    },
  }));

  const conflicts = detectHostConflicts({
    home: dir,
    botmuxHome,
    sessionDataDir: join(altRoot, 'sessions'),
    env: { HOME: dir },
  });
  assert.equal(conflicts.filter(c => c.code === 'BOTMUX_DEVICE_CREDENTIAL_CONFLICT').length, 3);
  assert.equal(conflicts.filter(c => c.code === 'BOTMUX_CREDENTIAL_ISOLATION_MARKER_CONFLICT').length, 1);
  assert.equal(conflicts.filter(c => c.code === 'BOTMUX_PROTECTED_MCP_CONFLICT').length, 2);
  assert.throws(() => assertNoHostConflicts({ home: dir, botmuxHome, env: { HOME: dir } }), /mutually exclusive|BOTMUX_RUNTIME_PLUGIN/);
});

test('controlled_env_keys rejects required BotMux PR #5143 channel, lifecycle and routing keys', t => {
  const dir = mkdtempSync(join(tmpdir(), 'botmux-env-guard-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = { socket: '/run/x/l1.sock', bwrap: '/usr/bin/bwrap' };

  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_PI_INITIAL_PROMPT_FILE'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_SESSION_READY_SIGNAL_FILE'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_SESSION_READY_SIGNAL_NONCE'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_READY_COMMAND'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_TURN_IDLE_COMMAND'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_APPEND_SYSTEM_PROMPT'));
  assert.ok(PROTECTED_BOTMUX_ENV_KEYS.includes('BOTMUX_CODEX_INSTANCE_BINDING'));

  for (const key of [
    'BOTMUX_PI_INITIAL_PROMPT_FILE',
    'BOTMUX_SESSION_READY_SIGNAL_FILE',
    'BOTMUX_READY_COMMAND',
    'BOTMUX_APPEND_SYSTEM_PROMPT',
    'BOTMUX_SESSION_ID',
  ]) {
    assert.throws(
      () => loadConfig(writeConfig(dir, { ...base, controlled_env_keys: [key] })),
      new RegExp(`controlled_env_keys must not remove.*${key}`),
    );
  }
  // Leveled entry inactive under enforce_levels does not trip; active one does.
  const ok = loadConfig(writeConfig(dir, {
    ...base,
    enforce_levels: ['L4'],
    controlled_env_keys: ['APP_SECRET_TOKEN', { value: 'BOTMUX_PI_INITIAL_PROMPT_FILE', level: 'L3' }],
  }));
  assert.deepEqual(ok.controlled_env_keys, ['APP_SECRET_TOKEN']);
});

test('beforeAgentSpawn enforces host conflicts, preserves BotMux channel keys and meets PR #5143 return guards', { skip: !bwrap && 'bwrap not installed' }, async t => {
  const f = await sandboxFixture(t);
  const botmuxHome = join(f.home, '.botmux');
  mkdirSync(botmuxHome, { recursive: true });
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([
    { name: 'Alpha', larkAppId: 'app_alpha', sandbox: 'off' },
    { name: 'Beta', larkAppId: 'app_beta', sandbox: 'oncall' },
  ]));

  const baseLaunch = {
    cliId: 'pi',
    bin: '/bin/true',
    args: [],
    cwd: f.work,
    env: {
      HOME: f.home,
      BOTMUX_LARK_APP_ID: 'app_alpha',
      BOTMUX_PI_INITIAL_PROMPT_FILE: '/tmp/pi-initial.md',
      BOTMUX_SESSION_READY_SIGNAL_FILE: '/tmp/ready.sig',
      BOTMUX_SESSION_READY_SIGNAL_NONCE: 'nonce-123',
      BOTMUX_APPEND_SYSTEM_PROMPT: 'host routing rules',
      CONTROLLED_TOKEN: 'secret',
      UNDEFINED_VAL: undefined,
      'BAD=KEY': 'drop-me',
      NUL_VAL: 'bad\0val',
    },
    backendType: 'pty',
  };

  // Clean bot launches and keeps all BotMux channel keys + PR #5143 plain-object clean env
  const plan = await beforeAgentSpawn(baseLaunch, { configPath: f.configPath });
  assert.equal(Object.getPrototypeOf(plan.env), Object.prototype);
  assert.equal(plan.env.BOTMUX_PI_INITIAL_PROMPT_FILE, '/tmp/pi-initial.md');
  assert.equal(plan.env.BOTMUX_SESSION_READY_SIGNAL_FILE, '/tmp/ready.sig');
  assert.equal(plan.env.BOTMUX_SESSION_READY_SIGNAL_NONCE, 'nonce-123');
  assert.equal(plan.env.BOTMUX_APPEND_SYSTEM_PROMPT, 'host routing rules');
  assert.equal('CONTROLLED_TOKEN' in plan.env, false);
  assert.equal('UNDEFINED_VAL' in plan.env, false);
  assert.equal('BAD=KEY' in plan.env, false);
  assert.equal('NUL_VAL' in plan.env, false);
  assert.ok(!plan.args.includes('BOTMUX_PI_INITIAL_PROMPT_FILE'), 'must not --unsetenv required channel key');

  // NUL in launch args/bin/cwd is refused up front
  await assert.rejects(beforeAgentSpawn({ ...baseLaunch, args: ['ok', 'bad\0arg'] }, { configPath: f.configPath }), /Invalid launch arguments/);
  await assert.rejects(beforeAgentSpawn({ ...baseLaunch, bin: '/bin/tr\0ue' }, { configPath: f.configPath }), /Invalid launch arguments/);

  // Launching Beta (sandbox: oncall) fails closed with conflict details
  await assert.rejects(
    beforeAgentSpawn({ ...baseLaunch, env: { ...baseLaunch.env, BOTMUX_LARK_APP_ID: 'app_beta' } }, { configPath: f.configPath }),
    /Beta \(app_beta\).*oncall/s,
  );

  // Adding device-auth/device.json blocks even clean Alpha
  mkdirSync(join(botmuxHome, 'device-auth'), { recursive: true });
  writeFileSync(join(botmuxHome, 'device-auth', 'device.json'), '{}');
  await assert.rejects(
    beforeAgentSpawn(baseLaunch, { configPath: f.configPath }),
    /BOTMUX_DEVICE_CREDENTIAL_CONFLICT/,
  );
});

test('PR #5143 snapshot binding: plugin runs from content-addressed snapshot filename and checks dir writability', { skip: !bwrap && 'bwrap not installed' }, async t => {
  const f = await sandboxFixture(t);
  const snapDir = join(f.dir, 'plugin-snap-test');
  mkdirSync(snapDir, { mode: 0o700 });
  const snapEntry = join(snapDir, '.index.botmux-snap-0123456789abcdef.mjs');
  copyFileSync(join(here, 'index.mjs'), snapEntry);
  copyFileSync(join(here, 'mcp.mjs'), join(snapDir, 'mcp.mjs'));
  chmodSync(snapEntry, 0o600);
  chmodSync(join(snapDir, 'mcp.mjs'), 0o600);

  // Note: index.mjs does NOT exist in snapDir; only the snapshot entry does.
  const mod = await import(pathToFileURL(snapEntry).href);
  const plan = await mod.beforeAgentSpawn(
    { cliId: 'codex', bin: '/bin/true', args: [], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' },
    { configPath: f.configPath },
  );
  assert.equal(plan.bin, bwrap);

  // Snapshot directory writability guard
  assert.equal(checkSnapshotDirectory(snapDir), snapDir);
  try {
    chmodSync(snapDir, 0o500);
    assert.throws(() => checkSnapshotDirectory(snapDir), /not writable.*snapshot/i);
    chmodSync(snapDir, 0o777);
    assert.throws(() => checkSnapshotDirectory(snapDir), /Untrusted plugin directory/);
  } finally {
    chmodSync(snapDir, 0o700);
  }
});

test('L1 path guidance injects cleanly for claude-code and pi without clobbering BotMux prompts or codex/antigravity', { skip: !bwrap && 'bwrap not installed' }, async t => {
  // Unit-level withL1Instructions checks
  const merged = withL1Instructions(
    'claude-code',
    ['--dangerously-skip-permissions', '--append-system-prompt', 'botmux routing', '--', '--append-system-prompt', 'user text'],
    DEFAULT_L1_PATH_GUIDANCE,
  );
  assert.equal(merged[2], `botmux routing\n\n${DEFAULT_L1_PATH_GUIDANCE}`);
  assert.deepEqual(merged.slice(3), ['--', '--append-system-prompt', 'user text']);

  const mergedEq = withL1Instructions('claude-code', ['--append-system-prompt=base'], 'extra');
  assert.deepEqual(mergedEq, ['--append-system-prompt=base\n\nextra']);

  const inserted = withL1Instructions('claude-code', ['--resume', 's1', '--', '--append-system-prompt', 'literal'], 'extra');
  assert.deepEqual(inserted.slice(0, 2), ['--append-system-prompt', 'extra']);
  assert.deepEqual(inserted.slice(4), ['--', '--append-system-prompt', 'literal']);

  for (const untouched of ['codex', 'antigravity', 'pi']) {
    const orig = ['--flag', 'value'];
    assert.deepEqual(withL1Instructions(untouched, orig, DEFAULT_L1_PATH_GUIDANCE), orig, untouched);
  }

  // End-to-end beforeAgentSpawn: l1_path_guidance defaults to true across all CLIs,
  // and can be opted out explicitly with l1_path_guidance: false.
  const f = await sandboxFixture(t);
  const guidanceConfig = writeConfig(f.dir, {
    socket: f.socket, bwrap, node,
    controlled_paths: [f.controlled],
  });

  const claudePlan = await beforeAgentSpawn(
    { cliId: 'claude-code', bin: '/bin/true', args: ['--append-system-prompt', 'botmux base'], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' },
    { configPath: guidanceConfig },
  );
  const sepIdx = claudePlan.args.indexOf('--');
  const cliArgs = claudePlan.args.slice(sepIdx + 2);
  const promptIdx = cliArgs.indexOf('--append-system-prompt');
  assert.ok(promptIdx >= 0);
  assert.match(cliArgs[promptIdx + 1], /^botmux base\n\nAsset Kernel L1 Path Rules:/);
  assert.equal('ASSET_KERNEL_L1_INSTRUCTIONS' in claudePlan.env, false);

  for (const envCli of ['pi', 'codex', 'antigravity']) {
    const plan = await beforeAgentSpawn(
      { cliId: envCli, bin: '/bin/true', args: ['--version'], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' },
      { configPath: guidanceConfig },
    );
    assert.equal(plan.env.ASSET_KERNEL_L1_INSTRUCTIONS, DEFAULT_L1_PATH_GUIDANCE, envCli);
  }

  // Explicit opt-out disables default guidance.
  const disabledConfig = writeConfig(f.dir, {
    socket: f.socket, bwrap, node,
    controlled_paths: [f.controlled],
    l1_path_guidance: false,
  });
  const disabledPlan = await beforeAgentSpawn(
    { cliId: 'pi', bin: '/bin/true', args: [], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' },
    { configPath: disabledConfig },
  );
  assert.equal('ASSET_KERNEL_L1_INSTRUCTIONS' in disabledPlan.env, false);

  // Trusted instructions_file overrides l1_path_guidance; world-writable file is rejected
  const instPath = join(f.dir, 'instructions.md');
  writeFileSync(instPath, 'Rule 1: omit subpath at root.\n', { mode: 0o600 });
  const fileConfig = writeConfig(f.dir, {
    socket: f.socket, bwrap, node,
    controlled_paths: [f.controlled],
    instructions_file: instPath,
  });
  const filePiPlan = await beforeAgentSpawn(
    { cliId: 'pi', bin: '/bin/true', args: [], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' },
    { configPath: fileConfig },
  );
  assert.equal(filePiPlan.env.ASSET_KERNEL_L1_INSTRUCTIONS, 'Rule 1: omit subpath at root.');

  chmodSync(instPath, 0o666);
  await assert.rejects(
    beforeAgentSpawn({ cliId: 'pi', bin: '/bin/true', args: [], cwd: f.work, env: { HOME: f.home }, backendType: 'pty' }, { configPath: fileConfig }),
    /Untrusted runtime file/,
  );
});

test('Pi extension appends ASSET_KERNEL_L1_INSTRUCTIONS on before_agent_start and canonicalises root subpath', async t => {
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const kernel = await startKernel(socket);
  t.after(() => kernel.close());
  const savedSock = process.env.ASSET_KERNEL_L1_SOCKET;
  const savedInst = process.env.ASSET_KERNEL_L1_INSTRUCTIONS;
  process.env.ASSET_KERNEL_L1_SOCKET = socket;
  process.env.ASSET_KERNEL_L1_INSTRUCTIONS = 'L1 Rule: omit subpath at root.';
  t.after(() => {
    if (savedSock === undefined) delete process.env.ASSET_KERNEL_L1_SOCKET;
    else process.env.ASSET_KERNEL_L1_SOCKET = savedSock;
    if (savedInst === undefined) delete process.env.ASSET_KERNEL_L1_INSTRUCTIONS;
    else process.env.ASSET_KERNEL_L1_INSTRUCTIONS = savedInst;
  });

  const tools = new Map();
  const handlers = new Map();
  await register({
    registerTool: tool => tools.set(tool.name, tool),
    on: (event, fn) => handlers.set(event, fn),
  });

  assert.ok(handlers.has('before_agent_start'));
  const hook = handlers.get('before_agent_start');
  assert.deepEqual(hook({ systemPrompt: 'base' }), { systemPrompt: 'base\n\nL1 Rule: omit subpath at root.' });
  assert.deepEqual(hook({ systemPrompt: ['a', 'b'] }), { systemPrompt: ['a', 'b', 'L1 Rule: omit subpath at root.'] });
  assert.deepEqual(hook({}), { systemPrompt: 'L1 Rule: omit subpath at root.' });

  // KernelClient.call canonicalises root subpath without mutating caller input
  const rawArgs = { repo_ref: 'demo/.', subpath: './' };
  const ok = await tools.get('repo_outline').execute('call-root', rawArgs);
  assert.equal(ok.isError, false);
  assert.deepEqual(ok.details.echo, { repo_ref: 'demo' });
  assert.deepEqual(rawArgs, { repo_ref: 'demo/.', subpath: './' });
});

test('preflight CLI (--check) reports clean and conflicting host layouts accurately', { skip: !bwrap && 'bwrap not installed' }, async t => {
  const f = await sandboxFixture(t);
  const botmuxHome = join(f.home, '.botmux');
  mkdirSync(botmuxHome, { recursive: true });
  writeFileSync(join(botmuxHome, 'bots.json'), JSON.stringify([{ name: 'Ok', larkAppId: 'app_ok', sandbox: 'off' }]));

  const clean = await runPreflightCheck({
    configPath: f.configPath,
    home: f.home,
    botmuxHome,
    env: { HOME: f.home },
    checkSocket: true,
  });
  assert.equal(clean.ok, true);
  assert.deepEqual(clean.errors, []);
  assert.deepEqual(clean.conflicts, []);

  // Introduce conflicts and run CLI subprocess
  writeFileSync(join(botmuxHome, '.env'), 'BOTMUX_SANDBOX=oncall\n');
  writeFileSync(join(botmuxHome, '.device-credential-isolation'), '1\n');
  const child = spawn(node, [join(here, 'index.mjs'), '--check', '--json', '--config', f.configPath, '--botmux-home', botmuxHome], {
    env: { HOME: f.home, PATH: process.env.PATH },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  child.stdout.on('data', chunk => { stdout += chunk; });
  const exitCode = await new Promise(resolve => child.once('exit', resolve));
  assert.equal(exitCode, 1);
  const report = JSON.parse(stdout);
  assert.equal(report.ok, false);
  assert.ok(report.conflicts.some(c => c.code === 'BOTMUX_SANDBOX_ENV_CONFLICT'));
  assert.ok(report.conflicts.some(c => c.code === 'BOTMUX_CREDENTIAL_ISOLATION_MARKER_CONFLICT'));
});

test('bridge preflight catches unregistered repo_ref and doc_ref locally with recoverable allowed list', async t => {
  const sampleTools = [
    {
      name: 'repo_review_packet',
      inputSchema: {
        type: 'object',
        properties: {
          repo_ref: {
            type: 'string',
            description: 'repo_refs: repo_main read_only, repo_aux writable. Pass a registered handle verbatim.',
            pattern: '^(?:repo_aux|repo_main)(?:/[^/].*)?$',
          },
        },
      },
    },
    {
      name: 'doc_meta',
      inputSchema: {
        type: 'object',
        properties: {
          doc_ref: {
            type: 'string',
            enum: ['target_doc'],
            description: 'doc_refs: target_doc writable. Pass a registered handle verbatim.',
          },
        },
      },
    },
  ];
  const refs = extractRegisteredRefs(sampleTools);
  assert.deepEqual([...refs.repoRefs].sort(), ['repo_aux', 'repo_main']);
  assert.deepEqual([...refs.docRefs].sort(), ['target_doc']);

  // Registered repo_ref (bare or with subpath) and doc_ref pass.
  assert.equal(preflightRegisteredRefs({ repo_ref: 'repo_main', paths: ['a.ts'] }, refs), undefined);
  assert.equal(preflightRegisteredRefs({ repo_ref: 'repo_aux/pkg', paths: ['b.ts'] }, refs), undefined);
  assert.equal(preflightRegisteredRefs({ doc_ref: 'target_doc' }, refs), undefined);

  // Unregistered repo_ref (e.g. guessed package/directory name on repo_review_packet) fails locally.
  const denied = filterRequest(JSON.stringify({
    jsonrpc: '2.0',
    id: 7,
    method: 'tools/call',
    params: {
      name: 'repo_review_packet',
      arguments: { repo_ref: 'standalone_pkg', intent: 'inspect config', paths: ['vite.config.ts'] },
    },
  }), undefined, refs);
  assert.equal(denied.id, 7);
  assert.equal(denied.result.isError, true);
  assert.deepEqual(denied.result.content.map(c => c.text), ['ASSET_REF_UNKNOWN', 'CHECK_REPO_REF', 'UNREGISTERED_REF']);
  assert.equal(denied.result.structuredContent.code, 'ASSET_REF_UNKNOWN');
  assert.equal(denied.result.structuredContent.reason, 'UNREGISTERED_REF');
  assert.equal(denied.result.structuredContent.field, 'repo_ref');
  assert.equal(denied.result.structuredContent.recoverable, true);
  assert.deepEqual(denied.result.structuredContent.allowed, ['repo_aux', 'repo_main']);
  assert.match(denied.result.structuredContent.hint, /repo_aux, repo_main/);

  // Unregistered doc_ref or doc_ref with slash fails locally.
  for (const badDoc of ['other_doc', 'target_doc/sub']) {
    const res = preflightRegisteredRefs({ doc_ref: badDoc }, refs);
    assert.equal(res.isError, true, badDoc);
    assert.equal(res.structuredContent.field, 'doc_ref', badDoc);
    assert.deepEqual(res.structuredContent.allowed, ['target_doc'], badDoc);
  }

  // KernelClient blocks unregistered repo_ref before any socket tools/call frame is sent.
  const { dir, socket } = fixture();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const calls = [];
  const server = createServer(conn => {
    let buf = '';
    conn.on('data', chunk => {
      buf += chunk.toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        const req = JSON.parse(line);
        const send = msg => conn.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, ...msg }) + '\n');
        if (req.method === 'initialize') {
          send({ result: { protocolVersion: '2024-11-05', serverInfo: { name: 'persona-asset-kernel', version: '0.2.0' } } });
        } else if (req.method === 'tools/list') {
          send({
            result: {
              tools: EXPECTED_L1_TOOLS.map(name => ({
                name,
                description: name,
                inputSchema: name.startsWith('repo_')
                  ? { type: 'object', properties: { repo_ref: { type: 'string', description: 'repo_refs: repo_main read_only. Pass verbatim.' } } }
                  : { type: 'object', properties: { doc_ref: { type: 'string', enum: ['target_doc'] } } },
              })),
            },
          });
        } else if (req.method === 'tools/call') {
          calls.push(req.params);
          send({ result: { isError: false, content: [{ type: 'text', text: '{"ok":true}' }] } });
        }
      }
    });
  });
  await new Promise(resolve => server.listen(socket, () => { chmodSync(socket, 0o600); resolve(); }));
  t.after(() => server.close());

  const client = new KernelClient(socket, { idleUnref: false });
  t.after(() => client.close());
  const blocked = await client.call('repo_review_packet', { repo_ref: 'guessed_repo', intent: 'check', paths: ['a.ts'] });
  assert.equal(blocked.isError, true);
  assert.equal(blocked.structuredContent.reason, 'UNREGISTERED_REF');
  assert.deepEqual(blocked.structuredContent.allowed, ['repo_main']);
  assert.equal(calls.length, 0, 'unregistered repo_ref must never be forwarded over l1.sock');

  const allowedCall = await client.call('repo_review_packet', { repo_ref: 'repo_main', intent: 'check', paths: ['a.ts'] });
  assert.equal(allowedCall.isError, false);
  assert.equal(calls.length, 1);
});
