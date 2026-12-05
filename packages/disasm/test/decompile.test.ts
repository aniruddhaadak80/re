// Structured decompiler on real binaries built from samples/disasm/src/hello.c, switch.c and decomp.c
// (clang -O2 and -O0, x86-64 and AArch64). Two kinds of checks:
//  - facts read from the C source (string arguments, case values, operators, parameter types),
//    which must hold whatever the exact formatting is;
//  - golden outputs in test/golden/decompile, so any change to the output is reviewed.
//    Regenerate with UPDATE_GOLDEN=1 after checking the diff by eye.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openProgram, resolveFunction, disasmDecompile, TOOLS, CLI_COMMANDS, decompileFunction } from '../src/node.ts';

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, '..', '..', '..', 'samples', 'disasm');
const goldenDir = join(here, 'golden', 'decompile');
const P = (n: string) => join(dir, n);
const UPDATE = process.env.UPDATE_GOLDEN === '1';

async function dec(file: string, fn: string) {
  const r = await disasmDecompile({ path: P(file), function: fn, evidence: true });
  assert.equal(r.engine, 'structured', `${file} ${fn}: ${r.notes.join('; ')}`);
  return r;
}

const GOLDEN: [string, string[]][] = [
  ['hello-x64.elf', ['classify', 'check_password', 'fib', 'deep2', 'main']],
  ['hello-arm64.elf', ['classify', 'check_password', 'fib', 'deep2', 'main']],
  ['switch-x64.elf', ['dense_switch', 'biased_switch', 'char_class', 'sparse_switch', 'dispatch', 'h_div', 'open_config']],
  ['switch-arm64.elf', ['dense_switch', 'biased_switch', 'char_class', 'h_div']],
  ['switch-x64-O0.elf', ['h_div', 'dispatch', 'open_config', 'char_class']],
  ['switch-arm64-O0.elf', ['h_div', 'open_config', 'sum_array']],
  ['decomp-x64.elf', ['in_box', 'classify_temp', 'point_score', 'count_pairs', 'count_char', 'drain', 'mix', 'main']],
  ['decomp-arm64.elf', ['in_box', 'classify_temp', 'point_score', 'count_pairs', 'count_char', 'drain', 'mix', 'main']],
];

for (const [file, fns] of GOLDEN) {
  test(`${file}: decompiled C matches the reviewed golden output`, async () => {
    for (const fn of fns) {
      const r = await dec(file, fn);
      const path = join(goldenDir, `${file.replace(/\.[a-z]+$/, '')}__${fn}.c`);
      if (UPDATE || !existsSync(path)) { mkdirSync(goldenDir, { recursive: true }); writeFileSync(path, r.code + '\n'); continue; }
      assert.equal(r.code + '\n', readFileSync(path, 'utf8'), `${file} ${fn} differs from ${path}`);
    }
  });
}

const ALL = ['hello-x64.elf', 'hello-arm64.elf', 'switch-x64.elf', 'switch-arm64.elf', 'switch-x64-O0.elf', 'switch-arm64-O0.elf', 'virt-x64.elf', 'virt-arm64.elf', 'hello-x64.macho', 'hello-arm64.macho', 'hello-x64.exe', 'decomp-x64.elf', 'decomp-arm64.elf'];

test('every function of the x86-64 and AArch64 fixtures decompiles to balanced C with no raw flags left', async () => {
  for (const file of ALL) {
    const p = await openProgram({ path: P(file) });
    let n = 0;
    for (const f of p.discover().values()) {
      if (f.isImportStub) continue;
      const af = p.resolveIndirect(f.addr);
      if (!af || af.insnCount > 3000) continue;
      const r = decompileFunction(p, af, { maxLines: 3000 });
      n++;
      const code = r.code.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/'(?:[^'\\]|\\.)'/g, "''").replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
      assert.equal((code.match(/\{/g) ?? []).length, (code.match(/\}/g) ?? []).length, `${file} ${f.name}: braces\n${r.code}`);
      assert.equal((code.match(/\(/g) ?? []).length, (code.match(/\)/g) ?? []).length, `${file} ${f.name}: parentheses\n${r.code}`);
      assert.doesNotMatch(r.code, /__cond_[a-z]+\((?!__flags_of)|__flags\(|__undef_flags/, `${file} ${f.name}: unfolded flags\n${r.code}`);
      // every goto has its label
      for (const m of r.code.matchAll(/goto (L_[0-9a-f]+);/g)) assert.match(r.code, new RegExp(`^\\s*${m[1]}:`, 'm'), `${file} ${f.name}: label ${m[1]}`);
      // evidence addresses are inside the function's code
      const lo = af.addr, hi = Math.max(...af.blocks.map((b) => b.end));
      for (const l of r.lines) if (l.addr) { const a = parseInt(l.addr, 16); assert.ok(a >= lo && a <= hi, `${file} ${f.name}: ${l.addr} outside`); }
    }
    assert.ok(n >= 8, `${file}: ${n} functions`);
  }
});

for (const file of ['hello-x64.elf', 'hello-arm64.elf']) {
  test(`${file}: hello.c facts`, async () => {
    const cp = await dec(file, 'check_password');
    assert.match(cp.signature!, /^int32_t check_password\(char \*a1\)$/);
    assert.match(cp.code, /strcmp\(a1, "revlens-secret-key"\)/);
    assert.match(cp.code, /"access granted"/);
    assert.match(cp.code, /"access denied"/);
    const cl = await dec(file, 'classify');
    assert.match(cl.signature!, /^int32_t classify\(int32_t a1\)$/);
    assert.match(cl.code, /a1 [<>]=? 0/);
    const d2 = await dec(file, 'deep2');
    assert.match(d2.signature!, /^void deep2\(int32_t a1\)$/);
    assert.match(d2.code, /if \(a1 < 2\)/);
    assert.match(d2.code, /deep3\(\);/);
    const fib = await dec(file, 'fib');
    assert.match(fib.code, /fib\([a-z0-9_]+ - 1\)/, 'the recursive call keeps its argument');
    assert.equal(fib.stats!.gotos, 0);
    const main = await dec(file, 'main');
    assert.match(main.signature!, /^int main\(/);
    assert.match(main.code, /printf\("hello from revlens %d\\n", (classify\(a1\)|v\d+)\)/);
    assert.match(main.code, /check_password\(/);
    assert.match(main.code, /fib\(a1 \+ 5\)/);
    assert.match(main.code, /deep1\(a1\)/);
  });
}

for (const file of ['switch-x64.elf', 'switch-arm64.elf']) {
  test(`${file}: switch.c facts (jump tables become switch statements)`, async () => {
    const d = await dec(file, 'dense_switch');
    assert.match(d.code, /switch \(a1\) \{/);
    for (let v = 0; v <= 9; v++) assert.match(d.code, new RegExp(`case ${v}:`), `case ${v}`);
    assert.match(d.code, /"op zero"/);
    assert.match(d.code, /"op default"/);
    assert.match(d.code, /hit\(0x11\);\s+hit\(0x12\);/);
    const b = await dec(file, 'biased_switch');
    assert.match(b.code, /switch \(a1\) \{/, 'the bias is folded back: cases read as in the source');
    for (const v of [100, 101, 102, 104, 105, 106, 108, 109, 110, 111]) assert.match(b.code, new RegExp(`case ${v}:`), `case ${v}`);
    assert.doesNotMatch(b.code, /case 10[37]:/, 'holes 103 and 107 go to default');
    assert.match(b.code, /default:/);
    const h = await dec(file, 'h_div');
    // AArch64 keeps a1 in a callee saved register across the puts call, so it reads as a copy of a1
    assert.match(h.code, /\b(a1|v\d+) \/ a2\b/);
    assert.match(h.code, /a2 == 0|a2 != 0/);
    assert.match(h.code, /puts\("handler div"\)/);
  });
}

test('switch-x64.elf: a lexer style switch reads as character cases inside the loop', async () => {
  const c = await dec('switch-x64.elf', 'char_class');
  for (const ch of 'abcdefg') assert.match(c.code, new RegExp(`case '${ch}':`));
  assert.match(c.code, /while \(true\) \{|while \(|do \{/);
  assert.match(c.code, /strlen\(v\d+\)/);
  assert.match(c.signature!, /char \*a1/);
});

test('switch-x64.elf: a call through a table of handlers keeps its candidates', async () => {
  const d = await dec('switch-x64.elf', 'dispatch');
  assert.match(d.code, /one of: h_add, h_sub, h_mul, h_div \(table\)/);
  assert.match(d.code, /\(a2, a3\)/);
});

for (const file of ['switch-x64-O0.elf', 'switch-arm64-O0.elf']) {
  test(`${file}: -O0 stack slots become typed locals`, async () => {
    const o = await dec(file, 'open_config');
    assert.match(o.signature!, /^int32_t open_config\(char \*a1, int32_t a2, int32_t a3\)$/, 'printf %s types the first parameter');
    assert.match(o.code, /printf\("open %s %x %o\\n", local_[0-9a-f]+, local_[0-9a-f]+, local_[0-9a-f]+\)/);
    assert.match(o.code, /return local_[0-9a-f]+ \^ local_[0-9a-f]+;/);
    assert.doesNotMatch(o.code, /\(int32_t\)local_/, 'no casts on correctly typed locals');
    const h = await dec(file, 'h_div');
    assert.match(h.code, /local_[0-9a-f]+ \/ local_[0-9a-f]+/);
  });
}

test('evidence maps code lines to instruction addresses', async () => {
  const r = await dec('hello-x64.elf', 'check_password');
  assert.ok(r.evidence && r.evidence.length >= 3);
  const lines = r.code.split('\n');
  const call = r.evidence!.find((e) => lines[e.line - 1]!.includes('strcmp'));
  assert.ok(call, 'the strcmp line has an address');
  const p = await openProgram({ path: P('hello-x64.elf') });
  const af = p.analyze(resolveFunction(p, 'check_password')!.addr)!;
  const ins = af.blocks.flatMap((b) => b.insns).find((i) => i.address === parseInt(call!.addr, 16));
  assert.equal(ins?.flow, 'call', 'the evidence address is the call instruction');
});

test('architectures without the structured decompiler fall back to the light lift and say so', async () => {
  const r = await disasmDecompile({ path: P('hello-x86.elf'), function: 'check_password' });
  assert.equal(r.engine, 'light');
  assert.match(r.notes.join(' '), /x86-64 and AArch64/);
  assert.match(r.code, /revlens-secret-key/);
  await assert.rejects(disasmDecompile({ path: P('hello-x86.elf'), function: 'main', engine: 'structured' }), /supports x86-64 and AArch64/);
  const l = await disasmDecompile({ path: P('hello-x64.elf'), function: 'main', engine: 'light' });
  assert.equal(l.engine, 'light');
});

test('exposed as the disasm_decompile tool and the decompile CLI command', async () => {
  const t = TOOLS.find((x) => x.name === 'disasm_decompile');
  assert.ok(t);
  const r = await t!.run({ path: P('switch-arm64.elf'), function: 'dense_switch' }) as { engine: string; code: string };
  assert.equal(r.engine, 'structured');
  assert.match(r.code, /switch \(a1\)/);
  const c = CLI_COMMANDS.find((x) => x.name === 'decompile');
  assert.ok(c);
  let out = '';
  const orig = process.stdout.write.bind(process.stdout);
  (process.stdout as unknown as { write: (s: string) => boolean }).write = (s: string) => { out += s; return true; };
  try { assert.equal(await c!.run([P('hello-x64.elf'), 'check_password', '--evidence']), 0); } finally { (process.stdout as unknown as { write: typeof orig }).write = orig; }
  assert.match(out, /0x[0-9a-f]+\s+v\d+ = strcmp\(a1, "revlens-secret-key"\);/);
});

// decomp.c (clang -O2 through zig cc): short circuits and ccmp chains, floating point compares,
// struct fields, nested loops, unknown-width call results
for (const file of ['decomp-x64.elf', 'decomp-arm64.elf']) {
  test(`${file}: decomp.c facts`, async () => {
    const box = await dec(file, 'in_box');
    assert.match(box.signature!, /^int32_t in_box\(int32_t a1, int32_t a2\)$/);
    assert.match(box.code, /\(uint32_t\)\(a1 - 0xa\) >= 0xb/, '10 <= x <= 20 as one unsigned range check');
    assert.match(box.code, /a2 <= 0/);
    assert.match(box.code, /\(a2 \| a1\) >> 0x1f/, 'x < 0 || y < 0 as the sign of x | y');
    if (file.includes('arm64')) assert.match(box.code, /a2 <= 0 \|\| /, 'the ccmp chain reads as ||');
    const t = await dec(file, 'classify_temp');
    assert.doesNotMatch(t.code, /__cond_|__flags/, 'floating point compares become C comparisons');
    assert.match(t.code, file.includes('arm64') ? /d0 < 0\.0 \? 0 : d0 > d1 \? 2 : 1/ : /xmm0 > \*\(double \*\)0x[0-9a-f]+/);
    const ps = await dec(file, 'point_score');
    assert.match(ps.signature!, /point_score\(uint8_t \*a1\)/);
    assert.match(ps.code, /= \*\(int64_t \*\)\(a1 \+ 8\);/, 'p->name at offset 8');
    assert.match(ps.code, /strcmp\(v\d+, "origin"\)/);
    assert.match(ps.code, /\*\(int32_t \*\)\(a1 \+ 4\)/, 'p->y at offset 4');
    const cp = await dec(file, 'count_pairs');
    assert.ok((cp.code.match(/\bwhile \(/g) ?? []).length >= 2, 'nested loops');
    assert.match(cp.code, /[=!]= a3/);
    assert.match(cp.code, /if \(a2 < 1\)|if \(a2 <= 0\)/);
    const cc = await dec(file, 'count_char');
    assert.match(cc.code, /do \{[\s\S]*\} while \(v\d+ != 0\);/);
    const dr = await dec(file, 'drain');
    assert.match(dr.signature!, /^int32_t drain\(int32_t a1\)$/);
    assert.match(dr.code, /a1 -= 7;/);
    assert.match(dr.code, /a1 > 7/);
    const mx = await dec(file, 'mix');
    assert.match(mx.code, /\(uint32_t\)a2 >> 3 \^ a1 << 5/);
    assert.match(mx.code, /0x3e8/);
    assert.match(mx.code, /\| 1;/);
    const m = await dec(file, 'main');
    assert.match(m.code, /drain\(a1 \* 0x32\)/, 'a parameter read only inside the callee loop is still an argument');
    assert.match(m.code, /char \*v\d+;/, 'the result of dup_upper is a char * (passed to puts)');
    assert.match(m.code, /count_pairs\(&local_[0-9a-f]+, 6, 7\)/);
    assert.match(m.code, /printf\("%u %d\\n", mix\(a1, 0x4d\)/);
  });
}

test('simplify: carry and overflow after add and neg are exact', async () => {
  const d = await dec('hello-x64.exe', 'sub_140026f10');
  assert.doesNotMatch(d.code, /__cond_|__flags\(/);
  assert.match(d.code, /== -0x80000000|== -0x8000000000000000/);
});
