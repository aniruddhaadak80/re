// The adaptive router: pure routing on real fixtures, option parsing, and the local profile end to end over
// stdio with the SDK client (tools/list stays within budget, routing swaps tools in, lazy calls work, and
// tools that write or run programs are never run through the router).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ToolListChangedNotificationSchema } from '@modelcontextprotocol/sdk/types.js';
import { routeTools, serverOptionsFromArgv, clampMaxTools, tokens, LOCAL_BASE_TOOLS, createServer, type RouteCandidate } from '../src/server.ts';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const S = (p: string) => join(root, 'samples', p);
const catalog: RouteCandidate[] = createServer({ profile: 'full' }).tools.map((t) => ({ name: t.name, description: t.description, group: t.group, readOnly: t.annotations.readOnlyHint === true, openWorld: t.annotations.openWorldHint === true }));
const route = (p: string, goal?: string, slots = 5) => routeTools({ bytes: new Uint8Array(readFileSync(S(p))), name: p, goal, catalog, slots, exclude: LOCAL_BASE_TOOLS });

test('routes by detected format, not by file name alone', () => {
  const elf = route('disasm/hello-x64.elf');
  assert.equal(elf.format, 'elf');
  assert.ok(elf.routed.some((r) => r.name === 'disasm_pseudocode'), JSON.stringify(elf.routed));
  assert.ok(elf.routed.length <= 5);
  assert.ok(!elf.routed.some((r) => (LOCAL_BASE_TOOLS as readonly string[]).includes(r.name)), 'base tools are never routed twice');
  // a DEX file renamed to .bin is still a DEX file
  const dex = routeTools({ bytes: new Uint8Array(readFileSync(S('mobile/java/hello-035.dex'))), name: 'mystery.bin', catalog, slots: 5 });
  assert.equal(dex.format, 'dex');
  assert.equal(dex.routed[0]?.name, 'mobile_dex_classes');
  assert.equal(route('mobile/apk/org.rayg.streaktracker_12.apk').routed[0]?.name, 'mobile_manifest');
  assert.equal(route('managed/dotnet/System.IO.Compression.Brotli.dll').routed[0]?.name, 'managed_dotnet_info');
  assert.equal(route('webrt/fixture.sqlite').routed[0]?.name, 'web_sqlite_tables');
  assert.equal(route('managed/lua/sample.5.4.luac').routed[0]?.name, 'managed_lua_info');
});

test('recognises formats the core calls unknown by magic bytes', () => {
  const g = route('extras/tiny.gguf');
  assert.equal(g.kind, 'model');
  assert.equal(g.routed[0]?.name, 'x_model_inspect');
  assert.match(g.routed[0]!.why, /magic bytes/);
  assert.equal(route('extras/notepad.lnk').routed[0]?.name, 'x_lnk_inspect');
  assert.equal(route('extras/rootfs.squashfs').routed[0]?.name, 'x_firmware_scan');
});

test('the goal pulls in matching tools; writers and runners need a strong pull', () => {
  const plain = route('disasm/hello-x64.elf', undefined, 8).routed.map((r) => r.name);
  const goal = route('disasm/hello-x64.elf', 'who calls check_password, show the call graph', 8).routed.map((r) => r.name);
  assert.ok(goal.includes('disasm_callgraph') || goal.includes('disasm_xrefs'), goal.join());
  assert.notDeepEqual(plain, goal);
  const asar = route('webrt/electron/app.asar', undefined, 10).routed.map((r) => r.name);
  assert.ok(asar.includes('web_asar_list'));
  assert.ok(!asar.includes('web_asar_extract'), 'extract writes files, so it is not routed without being asked for');
  for (const r of route('disasm/hello-x64.elf', 'debug it with gdb frida', 10).routed) {
    const t = catalog.find((c) => c.name === r.name)!;
    assert.ok(t.readOnly || r.score > 0);
  }
});

test('options: flags win over environment, budget is clamped, bad profiles are refused', () => {
  assert.deepEqual(serverOptionsFromArgv([], {}), { profile: 'full', maxTools: undefined, file: undefined });
  assert.equal(serverOptionsFromArgv([], { REVLENS_MCP_PROFILE: 'local' }).profile, 'local');
  assert.equal(serverOptionsFromArgv(['--profile', 'full'], { REVLENS_MCP_PROFILE: 'local' }).profile, 'full');
  assert.equal(serverOptionsFromArgv(['--profile=local', '--max-tools=7'], {}).maxTools, 7);
  assert.equal(serverOptionsFromArgv(['--file', 'a.elf'], {}).file, 'a.elf');
  assert.throws(() => serverOptionsFromArgv(['--profile', 'tiny'], {}), /full or local/);
  assert.equal(clampMaxTools(2), LOCAL_BASE_TOOLS.length);
  assert.equal(clampMaxTools(1e9), 40);
  assert.equal(clampMaxTools('junk'), 10);
  assert.deepEqual(tokens('Which PASSWORD does the check_password function use?'), ['password', 'check', 'function']);
  assert.ok(tokens('a'.repeat(100_000)).length === 0);
});

test('local profile in process: budget holds for every format and --file pre-routes', () => {
  const s = createServer({ profile: 'local' });
  assert.deepEqual(s.advertised().sort(), [...LOCAL_BASE_TOOLS].sort());
  const pre = createServer({ profile: 'local', maxTools: 8, file: S('webrt/fixture.sqlite') });
  assert.ok(pre.advertised().includes('web_sqlite_tables'));
  assert.ok(pre.advertised().length <= 8);
  const full = createServer({ profile: 'full' });
  assert.ok(full.advertised().length > 200);
  assert.ok(full.advertised().includes('revlens_route'));
});

let client: Client;
let changed = 0;
before(async () => {
  client = new Client({ name: 'revlens-router-test', version: '1.0.0' });
  const transport = new StdioClientTransport({ command: process.execPath, args: ['--import', 'tsx', join(root, 'packages/mcp/src/index.ts'), '--profile', 'local'], cwd: root, stderr: 'inherit' });
  await client.connect(transport);
  client.setNotificationHandler(ToolListChangedNotificationSchema, () => { changed++; });
});
after(async () => { await client?.close(); });

const names = async () => (await client.listTools()).tools.map((t) => t.name);
async function call(name: string, args: Record<string, unknown>) {
  const r = await client.callTool({ name, arguments: args }) as { isError?: boolean; content: { text: string }[] };
  return { isError: !!r.isError, text: r.content.map((c) => c.text).join('\n') };
}

test('stdio --profile local: starts with the base set and routes tools in for the file', async () => {
  const start = await names();
  assert.ok(start.length <= 10, start.join());
  assert.ok(start.includes('revlens_route'));
  assert.ok(!start.includes('mobile_manifest'));

  const r = await call('revlens_route', { path: S('mobile/apk/org.rayg.streaktracker_12.apk'), goal: 'package name and permissions' });
  assert.ok(!r.isError, r.text);
  const o = JSON.parse(r.text);
  assert.equal(o.format, 'apk');
  assert.equal(o.tools[0].name, 'mobile_manifest');
  assert.match(o.tools[0].params, /path/);
  const now = await names();
  assert.ok(now.length <= 10, now.join());
  assert.ok(now.includes('mobile_manifest'));
  for (let i = 0; i < 20 && !changed; i++) await new Promise((res) => setTimeout(res, 50));
  assert.ok(changed > 0, 'client was told the tool list changed');

  // the routed tool now works when called directly
  const m = await call('mobile_manifest', { path: S('mobile/apk/org.rayg.streaktracker_12.apk') });
  assert.match(m.text, /org\.rayg\.streaktracker/);

  // routing to another file swaps tools out again and keeps the budget
  await call('revlens_route', { path: S('webrt/fixture.sqlite') });
  const after2 = await names();
  assert.ok(after2.includes('web_sqlite_tables'));
  assert.ok(!after2.includes('mobile_manifest'));
  assert.ok(after2.length <= 10);
  const gone = await call('mobile_manifest', { path: S('mobile/apk/org.rayg.streaktracker_12.apk') });
  assert.ok(gone.isError, 'a tool routed out is not callable directly');
});

test('stdio --profile local: lazy calls through the router, with path filled in', async () => {
  const r = await call('revlens_route', { path: S('managed/dotnet/System.IO.Compression.Brotli.dll'), call: 'managed_dotnet_info' });
  assert.ok(!r.isError, r.text);
  assert.match(r.text, /^\[revlens_route ran managed_dotnet_info\]/);
  assert.match(r.text, /System\.IO\.Compression\.Brotli/);
  // a read-only tool that is not routed right now still runs through the router
  const s = await call('revlens_route', { path: S('disasm/hello-x64.elf'), call: 'x_search_bytes', args: { text: 'revlens-secret-key', limit: 1 } });
  assert.match(s.text, /"offset":\s*1200/);
  const bad = await call('revlens_route', { path: S('disasm/hello-x64.elf'), call: 'disasm_pseudocode', args: { function: 42 } });
  assert.ok(bad.isError);
  assert.match(bad.text, /bad arguments for disasm_pseudocode/);
  const nope = await call('revlens_route', { call: 'no_such_tool' });
  assert.ok(nope.isError);
});

test('stdio --profile local: tools that write, run or reach the network are refused by the router', async () => {
  for (const t of ['web_asar_extract', 'bridge_gdb_run', 'check_vulns']) {
    const r = await call('revlens_route', { path: S('webrt/electron/app.asar'), call: t, args: {} });
    assert.ok(r.isError, t);
    assert.match(r.text, /not run through the router/);
  }
});
