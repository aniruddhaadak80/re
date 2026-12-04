// Security patch diff end to end on real compiled fixtures: samples/disasm/src/patchsrv.c built in a
// vulnerable (v1) and a fixed (v2) version with zig cc for x86-64 and AArch64 Linux, x86-64 Windows
// and AArch64 macOS. Ground truth: samples/disasm/patch-reference.json, with function addresses
// from pyelftools and macholib and the expected ranking written from the C source.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { patchDiffToSARIF, patchDiffToMarkdown, patchDiffToHTML, type PatchDiffReport } from '@revlens/core';
import { patchDiff, compactPatchDiff, PACKAGE_TOOLS, TOOL_GROUPS } from '../src/node.js';

const here = dirname(fileURLToPath(import.meta.url));
const dir = join(here, '..', '..', '..', 'samples', 'disasm');
const P = (n: string) => join(dir, n);
const ref = JSON.parse(readFileSync(P('patch-reference.json'), 'utf8')) as {
  files: Record<string, { sha256: string; symbols: Record<string, string> }>;
  expected: { ranked: string[]; signals: Record<string, string[]>; likelyFix: string[]; unchanged: string[]; dangerousImportsRemoved: string[] };
};
const E = ref.expected;
const strip = (n: string) => n.replace(/^_/, '');
const cache = new Map<string, Promise<PatchDiffReport>>();
const diffOf = (t: string) => {
  if (!cache.has(t)) cache.set(t, patchDiff({ path: P(`patchsrv-v1-${t}`), path2: P(`patchsrv-v2-${t}`), nameA: `patchsrv-v1-${t}`, nameB: `patchsrv-v2-${t}` }));
  return cache.get(t)!;
};

for (const t of ['x64.elf', 'arm64.elf', 'arm64.macho']) {
  test(`patchdiff ${t}: every patched function is ranked with its signal, at the reference addresses`, async () => {
    const r = await diffOf(t);
    const A = ref.files[`patchsrv-v1-${t}`]!, B = ref.files[`patchsrv-v2-${t}`]!;
    assert.equal(r.a.sha256, A.sha256);
    assert.equal(r.b.sha256, B.sha256);
    assert.equal(r.schema, 'revlens/patchdiff@1');
    const ranked = r.functions.filter((f) => f.score > 0);
    const byName = new Map(r.functions.map((f) => [strip(f.b.name), f]));
    for (const name of E.ranked) {
      const f = byName.get(name);
      assert.ok(f, `${name} is reported as changed`);
      assert.ok(f.score >= 30, `${name} scores ${f.score}`);
      // the pairing is right: both sides at the addresses the symbol tables give
      assert.equal(parseInt(f.a.addr, 16), parseInt(A.symbols[name]!, 16), `${name} old address`);
      assert.equal(parseInt(f.b.addr, 16), parseInt(B.symbols[name]!, 16), `${name} new address`);
      for (const s of E.signals[name]!) assert.ok(f.signals.some((x) => x.kind === s), `${name} has ${s}: ${f.signals.map((x) => x.kind).join()}`);
      for (const s of f.signals) for (const e of s.evidence) assert.match(e.addr, /^0x[0-9a-f]+$/);
    }
    for (const name of E.likelyFix) assert.equal(byName.get(name)!.verdict, 'likely security fix', name);
    // the four patched functions are the top four, ahead of compiler only changes (canary in main)
    assert.deepEqual(new Set(ranked.slice(0, 4).map((f) => strip(f.b.name))), new Set(E.ranked));
    for (const name of E.unchanged) { const f = byName.get(name); assert.ok(!f || f.score === 0, `${name} has no security signal`); }
    assert.deepEqual(r.imports.dangerousRemoved.map(strip), E.dangerousImportsRemoved);
    assert.deepEqual(r.imports.dangerousAdded, []);
    // the bounds check in parse_record points at the new compare and the memcpy call in the new build
    const bc = byName.get('parse_record')!.signals.find((s) => s.kind === 'bounds-check-before-copy')!;
    assert.ok(bc.evidence.some((e) => e.side === 'b' && /\bcmp\b|\bcbn?z\b|\btbn?z\b|\bccmp\b/.test(e.text)), JSON.stringify(bc.evidence));
    assert.ok(bc.evidence.some((e) => e.side === 'b' && /memcpy/.test(e.text)), JSON.stringify(bc.evidence));
    // side by side rows and pseudo code for the top function
    const top = ranked[0]!;
    assert.ok(top.asm.some((x) => x.op === '+' || x.op === '~'));
    assert.ok(top.pseudo && top.pseudo.length > 3);
    // stack canary: the new build checks it, the old one does not
    assert.ok(r.hardening.some((h) => h.name === 'Stack canary' && h.direction === 'improved'), JSON.stringify(r.hardening));
    if (t.endsWith('.elf')) {
      assert.ok(r.hardening.some((h) => h.name === 'RELRO' && h.before === 'none' && h.after === 'full' && h.direction === 'improved'));
      assert.ok(r.hardening.some((h) => h.name === 'FORTIFY_SOURCE' && h.direction === 'improved'));
    }
    assert.equal(r.hardening.filter((h) => h.direction === 'regressed').length, 0);
  });
}

test('patchdiff on a stripped PE (no symbols, memcpy linked in): the parser fix ranks first by code alone', async () => {
  const r = await diffOf('x64.exe');
  const ranked = r.functions.filter((f) => f.score > 0);
  // parse_record is the function whose new build compares the length against 0x41 (sizeof data + 1)
  const pr = ranked.find((f) => f.asm.some((x) => (x.op === '+' || x.op === '~') && /cmp \w+, 0x41/.test(x.b?.text ?? '')));
  assert.ok(pr, JSON.stringify(ranked.map((f) => f.b.name)));
  assert.ok(pr.score >= 30 && ranked.indexOf(pr) < 3, `${pr.score} at ${ranked.indexOf(pr)}`);
  assert.ok(pr.signals.some((s) => s.kind === 'new-compare'));
  assert.ok(pr.signals.some((s) => s.kind === 'new-error-return'));
  assert.ok(r.imports.dangerousRemoved.includes('strcpy'), JSON.stringify(r.imports));
  // functions that changed too much for the matcher are paired by position between matched neighbors
  const dup = r.functions.find((f) => f.signals.some((s) => s.kind === 'dangerous-call-removed' && /strcpy/.test(s.detail)));
  assert.ok(dup, `the strcpy fix is found: ${JSON.stringify(r.functions.map((f) => [f.b.name, f.match.method, f.signals.map((s) => s.kind)]))}`);
});

test('patchdiff renderers on a real diff: SARIF points at functions in the new file, Markdown and HTML carry the ranking', async () => {
  const r = await diffOf('x64.elf');
  const sarif = patchDiffToSARIF(r) as { version: string; runs: { results: { ruleId: string; locations: { physicalLocation: { artifactLocation: { uri: string }; region?: { byteOffset: number } }; logicalLocations?: { name: string }[] }[] }[]; artifacts: { hashes: { sha256: string } }[] }[] };
  assert.equal(sarif.version, '2.1.0');
  const res = sarif.runs[0]!.results;
  const names = res.flatMap((x) => x.locations[0]!.logicalLocations?.map((l) => l.name) ?? []);
  for (const n of E.ranked) assert.ok(names.includes(n), n);
  const pr = res.find((x) => x.locations[0]!.logicalLocations?.[0]?.name === 'parse_record')!;
  assert.equal(pr.locations[0]!.physicalLocation.artifactLocation.uri, 'patchsrv-v2-x64.elf');
  // the byte offset is the function's offset in the file: the entry bytes of parse_record live there
  const bytes = readFileSync(P('patchsrv-v2-x64.elf'));
  const off = pr.locations[0]!.physicalLocation.region!.byteOffset;
  assert.ok(off > 0 && off < bytes.length);
  assert.ok(res.some((x) => x.ruleId === 'patchdiff/hardening-improved'));
  assert.ok(res.some((x) => x.ruleId === 'patchdiff/dangerous-import-removed'));
  assert.equal(sarif.runs[0]!.artifacts[1]!.hashes.sha256, ref.files['patchsrv-v2-x64.elf']!.sha256);
  const md = patchDiffToMarkdown(r);
  assert.match(md, /\| 1 \| \S+ \|/);
  assert.match(md, /parse\\?_record/);
  assert.match(md, /```text/);
  const html = patchDiffToHTML(r);
  assert.match(html, /<h2>Ranked changes \(\d+\)<\/h2>/);
  assert.ok(!/<script/i.test(html));
  const c = compactPatchDiff(r, { top: 2, rows: 10 });
  assert.equal(c.functions.length, 2);
  assert.ok(c.functions.every((f) => (f.asm?.length ?? 0) <= 11));
  assert.ok(JSON.stringify(c).length < JSON.stringify(r).length);
});

test('patch_diff MCP tool and patchdiff command are registered', async () => {
  const t = PACKAGE_TOOLS.find((x) => x.name === 'patch_diff');
  assert.ok(t && t.group === 'patch');
  assert.ok(TOOL_GROUPS.find((g) => g.id === 'patch')!.commands.some((c) => c.name === 'patchdiff'));
  const out = await t.run({ path: P('patchsrv-v1-arm64.elf'), path2: P('patchsrv-v2-arm64.elf'), top: 3 }) as { functions: { name: string }[]; next: string };
  assert.equal(out.functions.length, 3);
  assert.match(out.next, /disasm_compare_functions/);
  const sarif = await t.run({ path: P('patchsrv-v1-arm64.elf'), path2: P('patchsrv-v2-arm64.elf'), format: 'sarif' }) as { version: string };
  assert.equal(sarif.version, '2.1.0');
  await assert.rejects(t.run({ path: P('patchsrv-v1-arm64.elf') }), /path2/);
});

test('patchdiff of a build against itself finds nothing', async () => {
  const r = await patchDiff({ path: P('patchsrv-v1-x64.elf'), path2: P('patchsrv-v1-x64.elf') });
  assert.equal(r.totals.changed, 0);
  assert.equal(r.functions.length, 0);
  assert.equal(r.summary, 'The two files are byte for byte identical.');
});
