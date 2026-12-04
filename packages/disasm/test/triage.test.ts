// Capability triage on real compiled fixtures (samples/triage, built from CC0 C sources) and on the
// other real binaries in samples/. No malware: the capdemo programs only call the APIs the rules look for.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { triage, triageToSarif, triageText, disasmTriage, Program, parseCapRules, type TriageResult } from '../src/node.js';
import { analyzeAll } from '@revlens/engine';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const read = (p: string) => new Uint8Array(readFileSync(root + p));
const names = (r: TriageResult) => r.capabilities.map((c) => c.name);
const cache = new Map<string, Promise<TriageResult>>();
const card = (p: string) => { let c = cache.get(p); if (!c) { c = triage(read(p), { name: p.split('/').pop() }); cache.set(p, c); } return c; };

const WIN_EXPECTED = [
  'check for debugger with API', 'measure elapsed time', 'delay execution', 'contain obfuscated stack string', 'get hostname', 'get OS version',
  'get session user name', 'open registry key', 'query registry value', 'reference autorun registry key', 'enumerate files on Windows',
  'read file on Windows', 'hash data with CRC32', 'hash data using FNV', 'encode data using XOR', 'link function at runtime on Windows',
  'enumerate processes', 'create process on Windows', 'initialize Winsock', 'create socket', 'connect to remote host', 'send data over socket',
  'send HTTP request',
];
const LINUX_EXPECTED = [
  'check for debugger via TracerPid', 'trace or attach to a process with ptrace', 'measure elapsed time', 'delay execution', 'contain obfuscated stack string',
  'get hostname', 'get OS version', 'query environment variable', 'enumerate files on Linux', 'read file on Linux', 'hash data with CRC32', 'encode data using XOR',
  'fork process', 'create process on Linux', 'resolve DNS', 'create socket', 'connect to remote host', 'send data over socket', 'send HTTP request',
];
const NEVER_IN_DEMOS = [
  'inject code into another process', 'hollow a process', 'log keystrokes via polling', 'log keystrokes via hook', 'capture screenshot', 'persist via Run registry key',
  'create or modify Windows service', 'delete volume shadow copies', 'access LSASS memory', 'write file', 'delete file', 'packed with UPX', 'contain an embedded PE file',
  'create reverse shell on Linux', 'encrypt data using RC4', 'encrypt data using AES', 'check for hypervisor with CPUID',
];

test('capdemo-x64.exe: every expected capability, nothing the program does not do', async () => {
  const r = await card('samples/triage/capdemo-x64.exe');
  for (const n of WIN_EXPECTED) assert.ok(names(r).includes(n), `missing ${n}; got ${names(r).join(', ')}`);
  for (const n of NEVER_IN_DEMOS) assert.ok(!names(r).includes(n), `unexpected ${n}`);
  assert.equal(r.file.format, 'pe');
  assert.equal(r.file.arch, 'x86_64');
  assert.ok(r.stats.complete);
  assert.deepEqual(r.ruleErrors, []);
  // the XOR, CRC32 and FNV routines are told apart: the XOR rule does not fire inside the hash functions
  const fnv = r.capabilities.find((c) => c.name === 'hash data using FNV')!.matches[0]!.functionAddr;
  const crc = r.capabilities.find((c) => c.name === 'hash data with CRC32')!.matches[0]!.functionAddr;
  const xor = r.capabilities.find((c) => c.name === 'encode data using XOR')!;
  assert.ok(xor.matches.every((m) => m.functionAddr !== fnv && m.functionAddr !== crc));
  assert.equal(xor.scope, 'basic block');
});

test('capdemo-x64.exe: evidence addresses and file offsets point at the instructions that prove the capability', async () => {
  const bytes = read('samples/triage/capdemo-x64.exe');
  const r = await card('samples/triage/capdemo-x64.exe');
  const p = await Program.open(bytes);
  const check = (cap: string, feature: RegExp, verify: (va: number, off: number) => void) => {
    const c = r.capabilities.find((x) => x.name === cap)!;
    const ev = c.matches.flatMap((m) => m.evidence).filter((e) => feature.test(e.feature));
    assert.ok(ev.length, `${cap} has ${feature} evidence`);
    for (const e of ev) {
      const va = parseInt(e.addr, 16);
      assert.equal(e.offset, p.mem.toOffset(va) + p.img.fileOffset, `${cap}: file offset of ${e.addr}`);
      verify(va, e.offset!);
    }
  };
  const importAt = (va: number) => {
    const [ins] = p.decodeAt(va, 1);
    assert.ok(ins && (ins.flow === 'call' || ins.flow === 'icall'), `call at 0x${va.toString(16)}`);
    const slot = ins!.viaMemory && ins!.memAddr !== undefined ? p.importBySlot.get(ins!.memAddr) : ins!.target !== undefined ? p.importByStub.get(ins!.target) : undefined;
    return slot?.name;
  };
  check('check for debugger with API', /IsDebuggerPresent/, (va) => assert.equal(importAt(va), 'IsDebuggerPresent'));
  check('open registry key', /RegOpenKeyEx/, (va) => assert.equal(importAt(va), 'RegOpenKeyExA'));
  check('create process on Windows', /CreateProcess/, (va) => assert.equal(importAt(va), 'CreateProcessA'));
  check('hash data with CRC32', /number/, (_va, off) => {
    // the immediate 0xEDB88320 is encoded in the instruction bytes at that offset
    const insn = bytes.subarray(off, off + 15);
    const want = [0x20, 0x83, 0xb8, 0xed];
    assert.ok(insn.some((_b, i) => want.every((w, k) => insn[i + k] === w)), 'instruction bytes contain 20 83 b8 ed');
  });
  check('reference autorun registry key', /CurrentVersion/, (va) => {
    const [ins] = p.decodeAt(va, 1);
    const target = ins!.memAddr ?? ins!.imms.find((x) => p.mem.isMapped(x));
    const s = new TextDecoder().decode(p.mem.view(target!, 46));
    assert.match(s, /^Software\\Microsoft\\Windows\\CurrentVersion\\Run/);
  });
});

test('capdemo ELF builds for x86-64 and AArch64 show the same Linux capabilities', async () => {
  for (const f of ['samples/triage/capdemo-x64.elf', 'samples/triage/capdemo-arm64.elf']) {
    const r = await card(f);
    for (const n of LINUX_EXPECTED) assert.ok(names(r).includes(n), `${f}: missing ${n}; got ${names(r).join(', ')}`);
    for (const n of NEVER_IN_DEMOS) assert.ok(!names(r).includes(n), `${f}: unexpected ${n}`);
    // symbols are present, so evidence names the real functions
    const fn = (cap: string) => r.capabilities.find((c) => c.name === cap)!.matches.map((m) => m.function);
    assert.ok(fn('check for debugger via TracerPid').includes('traced_by_debugger'));
    assert.ok(fn('hash data with CRC32').includes('crc32_buf'), `${f}: CRC32 constant found (movz/movk on AArch64)`);
    assert.ok(fn('encode data using XOR').includes('xor_decode'));
    assert.ok(!fn('encode data using XOR').includes('crc32_buf'));
    assert.ok(fn('contain obfuscated stack string').includes('stack_string'));
    assert.ok(fn('send HTTP request').includes('local_socket'));
  }
});

test('ATT&CK matrix and MBC list are grouped, ordered and consistent with the capabilities', async () => {
  const r = await card('samples/triage/capdemo-x64.exe');
  const tactics = r.attack.map((t) => t.tactic);
  assert.deepEqual(tactics, [...tactics].sort((a, b) => ['Execution', 'Defense Evasion', 'Discovery', 'Command and Control'].indexOf(a) - ['Execution', 'Defense Evasion', 'Discovery', 'Command and Control'].indexOf(b)));
  const de = r.attack.find((t) => t.tactic === 'Defense Evasion')!;
  assert.ok(de.techniques.find((x) => x.id === 'T1622')!.capabilities.includes('check for debugger with API'));
  const disc = r.attack.find((t) => t.tactic === 'Discovery')!;
  for (const id of ['T1012', 'T1033', 'T1057', 'T1082', 'T1083']) assert.ok(disc.techniques.some((x) => x.id === id), id);
  assert.equal(r.summary.techniques, new Set(r.capabilities.flatMap((c) => c.attack.map((a) => a.id))).size);
  assert.ok(r.mbc.find((o) => o.objective === 'Anti-Behavioral Analysis')!.behaviors.some((b) => b.id === 'B0001'));
  assert.equal(r.summary.profile, 'notable', r.summary.profileReason);
});

test('benign real binaries stay quiet: no injection, persistence, keylogging, packers or malware-like profile', async () => {
  for (const f of ['samples/disasm/hello-x64.exe', 'samples/disasm/hello-x64.elf', 'samples/ls-linux.elf', 'samples/disasm/lua-x64.elf', 'samples/disasm/hello-arm64.macho']) {
    const r = await card(f);
    assert.notEqual(r.summary.profile, 'suspicious', `${f}: ${r.summary.profileReason}`);
    for (const n of NEVER_IN_DEMOS) assert.ok(!names(r).includes(n), `${f}: unexpected ${n}`);
    assert.ok(!names(r).some((n) => /debugger|stack string|virtual machine|hypervisor/.test(n)), `${f}: no anti-analysis in ${names(r).join(', ')}`);
  }
  const lua = await card('samples/disasm/lua-x64.elf');
  // what Lua really does: os.execute and io.popen start processes, package.loadlib uses dlopen, os.remove deletes files
  for (const n of ['create process on Linux', 'link function at runtime on Linux', 'query environment variable']) assert.ok(names(lua).includes(n), `lua: ${n}`);
  const proc = lua.capabilities.find((c) => c.name === 'create process on Linux')!.matches.map((m) => m.function);
  assert.ok(proc.includes('os_execute') && proc.includes('io_popen'));
  // stripped AArch64 ls: PLT stubs without names still resolve to their imports
  const ls = await card('samples/ls-linux.elf');
  assert.ok(names(ls).includes('get session user name'));
  assert.ok(ls.capabilities.find((c) => c.name === 'get session user name')!.matches.every((m) => !/\.plt/.test(m.function ?? '')));
});

test('SARIF 2.1.0: one rule per capability, one result per match, byte regions inside the file', async () => {
  const bytes = read('samples/triage/capdemo-x64.exe');
  const r = await card('samples/triage/capdemo-x64.exe');
  const s = triageToSarif(r) as { version: string; runs: { tool: { driver: { rules: { id: string; properties: { tags: string[] } }[] } }; results: { ruleId: string; level: string; locations: { physicalLocation: { region?: { byteOffset: number } } }[] }[] }[] };
  assert.equal(s.version, '2.1.0');
  const run = s.runs[0]!;
  assert.equal(run.tool.driver.rules.length, r.capabilities.length);
  assert.equal(run.results.length, r.capabilities.reduce((n, c) => n + c.matches.length, 0));
  const ids = new Set(run.tool.driver.rules.map((x) => x.id));
  assert.equal(ids.size, run.tool.driver.rules.length, 'rule ids are unique');
  for (const res of run.results) {
    assert.ok(ids.has(res.ruleId));
    const off = res.locations[0]!.physicalLocation.region?.byteOffset;
    if (off !== undefined) assert.ok(off >= 0 && off < bytes.length);
  }
  const dbg = run.tool.driver.rules.find((x) => x.id.includes('check-for-debugger-with-api'))!;
  assert.ok(dbg.properties.tags.includes('attack:T1622') && dbg.properties.tags.includes('mbc:B0001'));
  assert.ok(run.results.some((x) => x.level === 'warning') && run.results.some((x) => x.level === 'note'));
});

test('user rules in capa format: added to the pack, replace a built in rule by name, or run alone', async () => {
  const bytes = read('samples/triage/capdemo-x64.exe');
  const rules = `
rule:
  meta:
    name: reference the demo registry value
    namespace: custom/demo
    scopes: {static: function}
    att&ck: ['Discovery::Query Registry [T1012]']
  features:
    - and:
      - string: RevLensDemo
      - api: advapi32.RegQueryValueEx
---
rule:
  meta:
    name: debugger check in a function that also reads the remote flag
    namespace: custom/demo
    scopes: {static: function}
  features:
    - and:
      - match: check for debugger with API
      - instruction:
        - api: CheckRemoteDebuggerPresent
---
rule:
  meta:
    name: check for debugger with API
    namespace: custom/override
    scopes: {static: function}
  features:
    - api: kernel32.IsDebuggerPresent
`;
  const r = await triage(bytes, { rules, rulesSource: 'demo.yml' });
  const demo = r.capabilities.find((c) => c.name === 'reference the demo registry value')!;
  assert.equal(demo.source, 'demo.yml');
  assert.ok(demo.matches[0]!.evidence.some((e) => /RevLensDemo/.test(e.feature)));
  assert.ok(names(r).includes('debugger check in a function that also reads the remote flag'));
  assert.equal(r.capabilities.find((c) => c.name === 'check for debugger with API')!.namespace, 'custom/override');
  const alone = await triage(bytes, { rules, builtin: false });
  assert.equal(alone.stats.builtinRules, 0);
  assert.deepEqual(names(alone).sort(), ['check for debugger with API', 'debugger check in a function that also reads the remote flag', 'reference the demo registry value'].sort());
  const filtered = await triage(bytes, { filter: 'T1083' });
  assert.deepEqual(names(filtered), ['enumerate files on Windows']);
});

test('non native files get file scope rules only, and say so', async () => {
  const r = await triage(read('samples/jquery.min.js'), { name: 'jquery.min.js' });
  assert.equal(r.file.format, 'raw');
  assert.equal(r.stats.functionsAnalyzed, 0);
  assert.ok(r.notes.some((n) => /file scope/.test(n)));
  assert.ok(r.capabilities.every((c) => c.scope === 'file'));
});

test('disasm_triage tool, text and SARIF formats, and rule files from a path', async () => {
  const path = root + 'samples/triage/capdemo-x64.elf';
  const json = await disasmTriage({ path }) as TriageResult;
  assert.equal(json.schema, 'revlens/triage@1');
  assert.equal(json.file.name, 'capdemo-x64.elf');
  const text = await disasmTriage({ path, format: 'text' }) as string;
  assert.match(text, /check for debugger via TracerPid/);
  assert.equal(text, triageText(json).replace(/\d+ ms/, `${json.stats.ms} ms`).replace(/\d+ ms/, (m) => m), 'text format renders the same card');
  const sarif = await disasmTriage({ path, format: 'sarif' }) as { version: string };
  assert.equal(sarif.version, '2.1.0');
});

test('the triage analyzer puts the card in the combined report with ATT&CK and MBC on each capability', async () => {
  const r = await analyzeAll(read('samples/triage/capdemo-x64.exe'), { name: 'capdemo-x64.exe' });
  const t = r.meta.triage as TriageResult;
  assert.ok(t && t.capabilities.length >= WIN_EXPECTED.length);
  const dbg = r.capabilities.find((c) => c.origin === 'triage' && c.name === 'check for debugger with API')!;
  assert.deepEqual(dbg.techniques, ['T1622']);
  assert.deepEqual(dbg.mbc, ['B0001']);
  assert.equal(dbg.scope, 'function');
  assert.ok(dbg.evidence[0]!.offset! > 0);
  assert.ok((r.meta.attack as string[]).includes('T1622'));
});

test('the parsed starter pack is reused and a broken user rule does not stop the others', async () => {
  const r = await triage(read('samples/disasm/hello-x64.elf'), { rules: 'rule:\n  meta: {name: broken}\n  features: [{number: nope}]\n---\nrule:\n  meta: {name: fine, scopes: {static: file}}\n  features: [{section: .text}]\n' });
  assert.equal(r.ruleErrors.length, 1);
  assert.equal(r.ruleErrors[0]!.rule, 'broken');
  assert.ok(names(r).includes('fine'));
  assert.equal(parseCapRules('rule:\n  meta: {name: x}\n  features: [{api: CreateFileW}]').rules[0]!.node.op, 'feature');
});
