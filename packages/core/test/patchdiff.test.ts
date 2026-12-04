// Patch diff ranker: the architecture neutral signals, the line diff, the renderers and hostile input.
// The end to end tests on real compiled fixtures are in packages/engine/test/patchdiff.test.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  rankPatch, functionSignals, lineDiff, sideBySide, canonCallee, patchDiffToMarkdown, patchDiffToHTML, patchDiffToSARIF,
  type PatchDiffInput, type PatchFunctionInput, type PatchInsn, type PatchFunctionSide,
} from '../src/index.ts';

let addr = 0x1000;
const I = (text: string, extra: Partial<PatchInsn> = {}): PatchInsn => {
  const a = `0x${(addr += 4).toString(16)}`;
  const m = text.split(' ')[0]!;
  const flow = extra.flow ?? (m === 'call' || m === 'bl' ? 'call' : m === 'ret' ? 'ret' : /^(j[a-z]+|b\.[a-z]+|cbn?z|tbn?z)$/.test(m) && m !== 'jmp' ? 'cjump' : 'seq');
  return { addr: a, text, norm: flow === 'cjump' ? `${m} L` : text, flow, ...extra };
};
const call = (name: string) => I(`call ${name}`, { flow: 'call', callee: name, norm: `call ${name}` });
const side = (name: string, insns: PatchInsn[], calls: { callee: string; args?: string[] }[] = [], returns = 1): PatchFunctionSide => ({
  name, addr: insns[0]?.addr ?? '0x0', insns, blocks: 1 + insns.filter((i) => i.flow === 'cjump').length * 2, edges: 0, returns,
  calls: calls.map((c, k) => ({ at: `0x${(0x9000 + k).toString(16)}`, callee: c.callee, args: c.args ?? [] })),
});
const pair = (a: PatchFunctionSide, b: PatchFunctionSide): PatchFunctionInput => ({ a, b, match: { method: 'name', confidence: 1, similarity: 0.8 } });
const input = (functions: PatchFunctionInput[], extra: Partial<PatchDiffInput> = {}): PatchDiffInput => ({
  a: { name: 'old.elf', sha256: 'a'.repeat(64), format: 'elf', arch: 'x86_64', size: 100 },
  b: { name: 'new.elf', sha256: 'b'.repeat(64), format: 'elf', arch: 'x86_64', size: 120 },
  functions, matched: functions.length + 3, identical: 3, onlyInA: [], onlyInB: [], importsA: [], importsB: [], complete: true, ...extra,
});

test('lineDiff is a correct LCS diff and sideBySide pairs changes and elides context', () => {
  const d = lineDiff(['a', 'b', 'c', 'd'], ['a', 'x', 'c', 'd', 'e']);
  assert.deepEqual(d.map((x) => x[0]).join(''), '=-+==+');
  const x = Array.from({ length: 30 }, (_, i) => `l${i}`);
  const y = [...x.slice(0, 15), 'NEW', ...x.slice(15)];
  const rows = sideBySide(x.map((t) => ({ text: t })), y.map((t) => ({ text: t })), x, y, 2);
  assert.deepEqual(rows.map((r) => r.op), ['@@', '=', '=', '+', '=', '=', '@@']);
  assert.equal(rows[0]!.skipped, 13);
  assert.equal(rows[3]!.b!.text, 'NEW');
});

test('a new compare and branch before memcpy is a bounds check fix with evidence', () => {
  const a = side('parse_record', [I('movzx eax, byte ptr [rsi + 1]'), I('mov rdx, rax'), call('memcpy'), I('ret')], [{ callee: 'memcpy', args: ['a1', 'a2', 'unknown'] }]);
  const b = side('parse_record', [I('movzx eax, byte ptr [rsi + 1]'), I('cmp eax, 0x40'), I('ja 0x1200'), I('mov rdx, rax'), call('memcpy'), I('ret'), I('mov eax, 0xfffffffe'), I('ret')], [{ callee: 'memcpy', args: ['a1', 'a2', 'unknown'] }], 2);
  const { signals, stats } = functionSignals(pair(a, b));
  const kinds = signals.map((s) => s.kind);
  assert.ok(kinds.includes('bounds-check-before-copy'), kinds.join());
  assert.ok(kinds.includes('new-compare'));
  assert.ok(kinds.includes('new-error-return'));
  const bc = signals.find((s) => s.kind === 'bounds-check-before-copy')!;
  assert.ok(bc.evidence.some((e) => e.text === 'cmp eax, 0x40' && e.side === 'b'));
  assert.ok(bc.evidence.some((e) => e.text.startsWith('call memcpy')));
  assert.equal(stats.added, 4);
  const r = rankPatch(input([pair(a, b)]));
  assert.equal(r.functions[0]!.verdict, 'likely security fix');
  assert.equal(r.functions[0]!.severity, 'high');
});

test('AArch64 cbz/cmp and Mach-O underscore names count the same', () => {
  const a = side('_f', [I('mov x2, x1'), I('bl _memcpy', { flow: 'call', callee: '_memcpy', norm: 'bl _memcpy' }), I('ret')]);
  const b = side('_f', [I('cmp w1, #0x40'), I('b.hi 0x2000'), I('mov x2, x1'), I('bl _memcpy', { flow: 'call', callee: '_memcpy', norm: 'bl _memcpy' }), I('ret'), I('mov w0, #-2'), I('ret')], [], 2);
  const kinds = functionSignals(pair(a, b)).signals.map((s) => s.kind);
  assert.ok(kinds.includes('bounds-check-before-copy'), kinds.join());
  assert.ok(kinds.includes('new-error-return'), kinds.join());
});

test('a removed check before a copy is flagged as a regression', () => {
  const a = side('g', [I('cmp edx, 0x40'), I('ja 0x1200'), call('memcpy'), I('ret')]);
  const b = side('g', [call('memcpy'), I('ret')]);
  const r = rankPatch(input([pair(a, b)]));
  assert.ok(r.functions[0]!.signals.some((s) => s.kind === 'removed-check-before-copy' && s.direction === 'regression'));
  assert.equal(r.functions[0]!.verdict, 'possible security regression');
});

test('allocation sizes, dangerous calls, fortified calls and canaries', () => {
  const a = side('dup_name', [call('strlen'), I('mov rdi, rax'), call('malloc'), call('strcpy'), I('ret')], [{ callee: 'strlen' }, { callee: 'malloc', args: ['return value of strlen'] }, { callee: 'strcpy', args: [] }]);
  const b = side('dup_name', [call('strlen'), I('lea rdi, [rax + 1]'), call('malloc'), call('__memcpy_chk'), call('__stack_chk_fail'), I('ret')],
    [{ callee: 'strlen' }, { callee: 'malloc', args: ['return value of strlen + 1'] }, { callee: '__memcpy_chk', args: [] }, { callee: '__stack_chk_fail' }]);
  const s = functionSignals(pair(a, b)).signals;
  const by = (k: string) => s.find((x) => x.kind === k);
  assert.match(by('alloc-size-changed')!.detail, /malloc/);
  assert.match(by('dangerous-call-removed')!.detail, /strcpy removed, __memcpy_chk used instead|strcpy removed, memcpy used instead/);
  assert.ok(by('fortified-call'));
  assert.ok(by('stack-protector-added'));
  // allocator swap, and a size change found from the instructions alone
  const c = side('t', [I('shl edi, 3'), call('malloc'), I('ret')], [{ callee: 'malloc', args: ['unknown'] }]);
  const d = side('t', [I('shl rsi, 4'), I('mov edi, 1'), call('calloc'), I('ret')], [{ callee: 'calloc', args: ['1', 'unknown'] }]);
  const s2 = functionSignals(pair(c, d)).signals.map((x) => x.kind);
  assert.ok(s2.includes('allocator-changed') && s2.includes('alloc-size-changed'), s2.join());
});

test('ranking, totals, imports and hardening', () => {
  const quiet = pair(side('q', [I('mov eax, 1'), I('ret')]), side('q', [I('mov eax, 2'), I('ret')]));
  const loud = pair(side('l', [call('strcpy'), I('ret')], [{ callee: 'strcpy' }]), side('l', [call('strncpy'), I('ret')], [{ callee: 'strncpy' }]));
  const r = rankPatch(input([quiet, loud], {
    importsA: ['strcpy', 'puts', 'sprintf@GLIBC_2.2.5'], importsB: ['strncpy', 'puts', '__snprintf_chk'],
    hardeningA: [{ name: 'RELRO', value: 'none' }, { name: 'Stack canary', value: false }, { name: 'RPATH', value: false }, { name: 'Symbols', value: 'present' }],
    hardeningB: [{ name: 'RELRO', value: 'full' }, { name: 'Stack canary', value: true }, { name: 'RPATH', value: '/tmp' }, { name: 'Symbols', value: 'stripped' }],
  }));
  assert.deepEqual(r.functions.map((f) => f.b.name), ['l', 'q']);
  assert.deepEqual(r.functions.map((f) => f.rank), [1, 2]);
  assert.equal(r.functions[1]!.score, 0);
  assert.deepEqual(r.imports.dangerousRemoved, ['sprintf', 'strcpy']);
  assert.deepEqual(r.imports.fortifiedAdded, ['__snprintf_chk']);
  const h = Object.fromEntries(r.hardening.map((x) => [x.name, x.direction]));
  assert.deepEqual(h, { RELRO: 'improved', 'Stack canary': 'improved', RPATH: 'regressed', Symbols: 'changed' });
  assert.equal(r.totals.changed, 2);
  assert.match(r.summary, /dangerous imports removed: sprintf, strcpy/);
  assert.match(r.summary, /hardening improved: RELRO, Stack canary/);
  assert.equal(canonCallee('__imp_StrCpyW@8'), 'strcpyw');
  assert.equal(canonCallee('memcpy@plt'), 'memcpy');
});

test('renderers: Markdown, escaped HTML with CSP and no script, SARIF 2.1.0', () => {
  const evil = '<img src=x onerror=alert(1)>`|*';
  const f = pair(side(evil, [I('mov rdx, rax'), call('memcpy'), I('ret')]), side(evil, [I('cmp edx, 0x40'), I('ja 0x1'), I('mov rdx, rax'), call('memcpy'), I('ret')]));
  const r = rankPatch(input([f], { a: { name: evil, sha256: 'a'.repeat(64), format: 'elf', arch: 'x86_64', size: 1 } }));
  const html = patchDiffToHTML(r);
  assert.ok(!html.includes('<img'), 'raw markup from the file must not reach the HTML');
  assert.ok(!/<script/i.test(html));
  assert.match(html, /Content-Security-Policy" content="default-src 'none'/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  const md = patchDiffToMarkdown(r);
  assert.match(md, /## Ranked changes/);
  assert.match(md, /bounds-check-before-copy/);
  assert.ok(!md.includes('|*'), 'table cells are escaped');
  const sarif = patchDiffToSARIF(r) as { version: string; runs: { results: { ruleId: string; level: string; locations: { logicalLocations: { kind: string }[] }[] }[]; tool: { driver: { rules: { id: string }[] } } }[] };
  assert.equal(sarif.version, '2.1.0');
  const res = sarif.runs[0]!.results;
  assert.equal(res.length, 1);
  assert.equal(res[0]!.ruleId, 'patchdiff/bounds-check-before-copy');
  assert.equal(res[0]!.level, 'warning'); // 40 + 8 = 48: medium
  assert.equal(res[0]!.locations[0]!.logicalLocations[0]!.kind, 'function');
  assert.ok(sarif.runs[0]!.tool.driver.rules.some((x) => x.id === res[0]!.ruleId));
});

test('hostile input stays bounded: huge functions, odd strings, empty sides', () => {
  const big = Array.from({ length: 5000 }, (_, k) => I(`mov eax, ${k}`));
  const big2 = big.map((x, k) => (k % 7 ? x : { ...x, norm: x.norm + 'x', text: x.text + 'x' }));
  const t0 = Date.now();
  const r = rankPatch(input([pair(side('big', big), side('big', big2)), pair(side('e', []), side('e', [])), pair(side('weird', [{ addr: '0x1', text: 'mov eax, \u0000\u202e', norm: '\u0000' }]), side('weird', [{ addr: '0x1', text: '', norm: '' }]))]), { maxRows: 50 });
  assert.ok(Date.now() - t0 < 20000);
  const fb = r.functions.find((f) => f.b.name === 'big')!;
  assert.ok(fb.asm.length <= 51);
  assert.ok(fb.asm.some((x) => x.op === '@@'));
  assert.equal(r.functions.length, 3);
  assert.doesNotThrow(() => patchDiffToHTML(r));
  assert.doesNotThrow(() => JSON.stringify(patchDiffToSARIF(r)));
});
