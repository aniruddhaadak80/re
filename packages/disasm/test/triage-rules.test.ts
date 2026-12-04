// Capability rule parsing (capa format) and planning: no binaries needed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCapRules, parseAttack, parseMbc, planRules, builtinRules, STARTER_CAPA_RULES } from '../src/index.js';

test('the starter pack parses cleanly, every rule has a namespace, a description and an ATT&CK or MBC mapping', () => {
  const r = builtinRules();
  assert.deepEqual(r.errors, []);
  assert.deepEqual(r.warnings, []);
  assert.ok(r.rules.length >= 70, `starter pack has ${r.rules.length} rules`);
  const names = new Set<string>();
  for (const rule of r.rules) {
    assert.ok(!names.has(rule.name), `duplicate rule name ${rule.name}`);
    names.add(rule.name);
    assert.ok(rule.namespace, `${rule.name} has a namespace`);
    assert.ok(rule.description && rule.description.length > 10, `${rule.name} explains itself`);
    assert.ok(rule.attack.length + rule.mbc.length > 0, `${rule.name} maps to ATT&CK or MBC`);
    for (const a of rule.attack) assert.match(a.id, /^T\d{4}(\.\d{3})?$/);
    for (const m of rule.mbc) assert.match(m.id, /^[A-Z]\d{4}(\.\d{3})?$/);
  }
  const plan = planRules(r.rules);
  assert.deepEqual(plan.problems, [], 'every match in the pack resolves, with no cycles or scope inversions');
  assert.ok(STARTER_CAPA_RULES.includes('scopes: {static: function}'));
});

test('ATT&CK and MBC strings parse into tactic, technique and id', () => {
  assert.deepEqual(parseAttack('Defense Evasion::Process Injection::Process Hollowing [T1055.012]'),
    { tactic: 'Defense Evasion', technique: 'Process Injection :: Process Hollowing', id: 'T1055.012', text: 'Defense Evasion::Process Injection::Process Hollowing [T1055.012]' });
  assert.equal(parseMbc('Data::Encode Data::XOR [C0026.002]')?.id, 'C0026.002');
  assert.equal(parseMbc('Anti-Behavioral Analysis::Debugger Detection [B0001]')?.objective, 'Anti-Behavioral Analysis');
  assert.equal(parseAttack('no id here'), undefined);
});

test('capa rule syntax: operators, counts, subscopes, descriptions, dll qualified APIs, old style scope key', () => {
  const text = `
rule:
  meta:
    name: demo all syntax
    namespace: demo/all
    scopes:
      static: function
      dynamic: process
    att&ck:
      - Execution::Native API [T1106]
  features:
    - and:
      - description: the description key is ignored
      - api: kernel32.CreateFileA
      - number: 0x10 = sixteen
      - offset: -0x8
      - bytes: 4D 5A 90 00 = MZ
      - count(mnemonic(xor)): 2 or more
      - count(characteristic(nzxor)): (1, 4)
      - count(api(send)): 3 or fewer
      - optional:
        - string: /abc/i
      - 2 or more:
        - substring: foo
        - section: .text
        - mnemonic: CPUID
      - basic block:
        - characteristic: tight loop
      - instruction:
        - operand[1].number: 0x40
      - not:
        - match: demo/other
---
rule:
  meta:
    name: old style scope
    scope: basic block
  features:
    - export: DllMain
`;
  const r = parseCapRules(text, 'test');
  assert.deepEqual(r.errors, []);
  assert.equal(r.rules.length, 2);
  const [a, b] = r.rules;
  assert.equal(a!.scope, 'function');
  assert.equal(b!.scope, 'basic block');
  assert.deepEqual(a!.deps, ['demo/other']);
  const and = a!.node as { op: string; children: { op: string; f?: { kind: string; value: unknown; lib?: string; description?: string } }[] };
  assert.equal(and.op, 'and');
  const api = and.children.find((c) => c.f?.kind === 'api')!.f!;
  assert.equal(api.value, 'createfilea');
  assert.equal(api.lib, 'kernel32');
  const num = and.children.find((c) => c.f?.kind === 'number')!.f!;
  assert.equal(num.value, 16);
  assert.equal(num.description, 'sixteen');
  assert.equal(and.children.find((c) => c.f?.kind === 'offset')!.f!.value, -8);
  const counts = and.children.filter((c) => c.op === 'count') as unknown as { min: number; max: number }[];
  assert.deepEqual(counts.map((c) => [c.min, c.max]), [[2, Infinity], [1, 4], [0, 3]]);
  assert.ok(and.children.some((c) => c.op === 'scope'));
});

test('bad rules are reported one by one and the good ones still load', () => {
  const text = `
rule:
  meta: {name: good one, scopes: {static: file}}
  features: [{string: hello}]
---
rule:
  meta: {name: no features}
---
rule:
  meta: {name: bad scope, scope: galaxy}
  features: [{api: x}]
---
rule:
  meta: {name: bad number}
  features: [{number: twelve}]
---
rule:
  meta: {name: unsafe regex}
  features: [{string: "/(a+)+$/"}]
---
rule:
  meta: {name: two keys}
  features: [{api: a, string: b}]
---
rule: [unclosed
---
rule:
  meta: {name: unknown feature}
  features: [{property/read: Foo.Bar}]
`;
  const r = parseCapRules(text, 'mixed');
  assert.deepEqual(r.rules.map((x) => x.name), ['good one', 'unknown feature']);
  const byRule = Object.fromEntries(r.errors.map((e) => [e.rule, e.message]));
  assert.match(byRule['no features']!, /features/);
  assert.match(byRule['bad scope']!, /unknown scope/);
  assert.match(byRule['bad number']!, /not a number/);
  assert.match(byRule['unsafe regex']!, /exponential/);
  assert.match(byRule['two keys']!, /one key/);
  assert.ok(r.errors.some((e) => /YAML/.test(e.message)));
  assert.ok(r.warnings.some((w) => w.rule === 'unknown feature' && /not supported/.test(w.message)));
});

test('planning orders rules by match dependencies and reports cycles and scope inversions', () => {
  const text = `
rule:
  meta: {name: top, namespace: t/top, scopes: {static: file}}
  features: [{match: mid}]
---
rule:
  meta: {name: mid, namespace: t/mid, scopes: {static: function}}
  features: [{match: t/leaf}]
---
rule:
  meta: {name: leaf, namespace: t/leaf/x, scopes: {static: basic block}}
  features: [{mnemonic: xor}]
---
rule:
  meta: {name: loop a, scopes: {static: function}}
  features: [{match: loop b}]
---
rule:
  meta: {name: loop b, scopes: {static: function}}
  features: [{match: loop a}]
---
rule:
  meta: {name: inverted, scopes: {static: basic block}}
  features: [{match: mid}]
`;
  const r = parseCapRules(text);
  const plan = planRules(r.rules);
  assert.deepEqual(plan.byScope.get('basic block')!.map((x) => x.name), ['leaf', 'inverted']);
  assert.deepEqual(plan.byScope.get('function')!.map((x) => x.name), ['mid']);
  assert.deepEqual(plan.byScope.get('file')!.map((x) => x.name), ['top']);
  assert.ok(plan.problems.some((p) => /circular/.test(p.message)));
  assert.ok(plan.problems.some((p) => p.rule === 'inverted' && /cannot see/.test(p.message)));
});

test('hostile rule text is bounded', () => {
  assert.throws(() => parseCapRules('x'.repeat(5 * 1024 * 1024)), /limit/);
  const deep = 'rule:\n  meta: {name: deep}\n  features:\n' + Array.from({ length: 80 }, (_, i) => `${'  '.repeat(i + 2)}- and:`).join('\n') + `\n${'  '.repeat(82)}- api: x\n`;
  const r = parseCapRules(deep);
  assert.equal(r.rules.length, 0);
  assert.match(r.errors[0]!.message, /nested too deeply/);
  const bomb = 'a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\nd: [*c, *c, *c, *c, *c, *c, *c, *c, *c]\n';
  const t0 = Date.now();
  const rb = parseCapRules(bomb);
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(rb.rules.length, 0);
});
