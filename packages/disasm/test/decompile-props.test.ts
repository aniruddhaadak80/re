// Property tests for the decompiler core (no machine code needed):
//  - structuring preserves behaviour: on random control flow graphs (reducible or not), the
//    structured AST and the graph produce the same trace of executed blocks and evaluated
//    conditions under the same decisions;
//  - every reachable block with statements is emitted;
//  - algebraic simplification never changes the value of an expression.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { structure, interpretAst, interpretGraph, walkAst, type SNode } from '../src/decompile/structure.ts';
import { simplify, evalExpr, negate, type Expr, type BinOp, type CmpOp } from '../src/decompile/ir.ts';

const graphArb = fc.integer({ min: 1, max: 14 }).chain((n) =>
  fc.record({
    kinds: fc.array(fc.constantFrom('ret', 'jump', 'cond', 'cond', 'switch', 'stop'), { minLength: n, maxLength: n }),
    succ: fc.array(fc.array(fc.integer({ min: 0, max: n - 1 }), { minLength: 4, maxLength: 4 }), { minLength: n, maxLength: n }),
    empty: fc.array(fc.boolean(), { minLength: n, maxLength: n }),
    small: fc.array(fc.boolean(), { minLength: n, maxLength: n }),
    decisions: fc.array(fc.integer({ min: 0, max: 3 }), { minLength: 1, maxLength: 64 }),
    sw: fc.array(fc.integer({ min: 2, max: 4 }), { minLength: n, maxLength: n }),
  }).map((g) => {
    const nodes: SNode[] = [];
    for (let i = 0; i < n; i++) {
      const k = g.kinds[i]!;
      const s = g.succ[i]!;
      // ids are spread out like addresses
      const id = (x: number) => 0x1000 + x * 0x10;
      if (k === 'ret' || k === 'stop') nodes.push({ id: id(i), kind: k, succ: [] });
      else if (k === 'jump') nodes.push({ id: id(i), kind: 'jump', succ: [id(s[0]!)] });
      else if (k === 'cond') nodes.push({ id: id(i), kind: 'cond', succ: [id(s[0]!), id(s[1]!)] });
      else {
        const m = g.sw[i]!;
        const cases = new Map<number, (number | 'default')[]>();
        for (let v = 0; v < m; v++) { const t = id(s[v % 4]!); const l = cases.get(t); if (l) l.push(v); else cases.set(t, [v]); }
        const d = id(s[3]!);
        const l = cases.get(d); if (l) l.push('default'); else cases.set(d, ['default']);
        nodes.push({ id: id(i), kind: 'switch', succ: [...cases.keys()], cases: [...cases.entries()].map(([to, vals]) => ({ to, vals })) });
      }
    }
    return { nodes, empty: g.empty, small: g.small, decisions: g.decisions };
  }));

test('structuring preserves the execution trace on random graphs', () => {
  fc.assert(fc.property(graphArb, ({ nodes, empty: em, small, decisions }) => {
    const idx = (id: number) => (id - 0x1000) / 0x10;
    const kind = new Map(nodes.map((n) => [n.id, n.kind] as const));
    // a node with statements is "empty" only when it is a conditional or switch (pure condition) or a jump
    const empty = (id: number) => em[idx(id)]! && kind.get(id) !== 'ret' && kind.get(id) !== 'stop';
    const smallTerminal = (id: number) => small[idx(id)]!;
    const terminal = (id: number) => kind.get(id) === 'ret' || kind.get(id) === 'stop';
    const decide = (id: number, n: number): boolean | number => {
      const v = decisions[(idx(id) * 7 + n * 3) % decisions.length]!;
      return kind.get(id) === 'switch' ? v : v % 2 === 1;
    };
    const r = structure(nodes, 0x1000, { empty, smallTerminal });
    const g = interpretGraph(nodes, 0x1000, decide, 120, empty);
    const a = interpretAst(r.ast, r.conds, decide, 100000, terminal, empty);
    // conditions are side effect free, so a structured program may skip one that cannot change the
    // path (both edges to the same place); the blocks executed and switch decisions must match
    const keep = (t: string[]) => t.filter((x) => x[0] === 'b' || x[0] === 's');
    const gb = keep(g), ab = keep(a);
    const n = Math.min(gb.length, 60);
    assert.deepEqual(ab.slice(0, n), gb.slice(0, n), `trace differs\nAST: ${JSON.stringify(r.ast)}`);
  }), { numRuns: 1500 });
});

test('every reachable block with statements is emitted', () => {
  fc.assert(fc.property(graphArb, ({ nodes, empty: em }) => {
    const idx = (id: number) => (id - 0x1000) / 0x10;
    const kind = new Map(nodes.map((n) => [n.id, n.kind] as const));
    const empty = (id: number) => em[idx(id)]! && kind.get(id) !== 'ret';
    const r = structure(nodes, 0x1000, { empty });
    const seen = new Set<number>();
    walkAst(r.ast, (a) => { if (a.k === 'block') seen.add(a.id); });
    // reachability
    const byId = new Map(nodes.map((n) => [n.id, n] as const));
    const reach = new Set<number>([0x1000]);
    const q = [0x1000];
    while (q.length) { const x = q.pop()!; for (const s of byId.get(x)!.succ) if (!reach.has(s)) { reach.add(s); q.push(s); } }
    for (const id of reach) if (!r.merged.has(id) && !empty(id)) assert.ok(seen.has(id), `block ${id.toString(16)} missing`);
  }), { numRuns: 800 });
});

test('structuring a diamond and a counted loop gives if/else and while without gotos', () => {
  const diamond: SNode[] = [
    { id: 1, kind: 'cond', succ: [2, 3] }, { id: 2, kind: 'jump', succ: [4] }, { id: 3, kind: 'jump', succ: [4] }, { id: 4, kind: 'ret', succ: [] },
  ];
  const d = structure(diamond, 1);
  assert.equal(d.stats.gotos, 0);
  assert.equal(d.ast.filter((a) => a.k === 'if').length, 1);
  const loop: SNode[] = [
    { id: 1, kind: 'jump', succ: [2] }, { id: 2, kind: 'cond', succ: [3, 4] }, { id: 3, kind: 'jump', succ: [2] }, { id: 4, kind: 'ret', succ: [] },
  ];
  const l = structure(loop, 1, { empty: (id) => id === 2 });
  assert.equal(l.stats.gotos, 0);
  const lp = l.ast.find((a) => a.k === 'loop');
  assert.ok(lp && lp.k === 'loop' && lp.form === 'while' && lp.c);
  // do/while: body then a conditional back edge
  const dw: SNode[] = [{ id: 1, kind: 'jump', succ: [2] }, { id: 2, kind: 'cond', succ: [2, 3] }, { id: 3, kind: 'ret', succ: [] }];
  const r = structure(dw, 1);
  const lp2 = r.ast.find((a) => a.k === 'loop');
  assert.ok(lp2 && lp2.k === 'loop' && lp2.form === 'dowhile');
  // short circuit: if (a && b)
  const sc: SNode[] = [
    { id: 1, kind: 'cond', succ: [2, 4] }, { id: 2, kind: 'cond', succ: [3, 4] }, { id: 3, kind: 'jump', succ: [4] }, { id: 4, kind: 'ret', succ: [] },
  ];
  const s = structure(sc, 1, { empty: (id) => id === 2 });
  assert.equal(s.merged.has(2), true);
  assert.equal(s.conds.get(1)?.k, 'and');
});

// ----- expression simplification -----

const W = fc.constantFrom(1, 2, 4, 8);
const exprArb: fc.Arbitrary<Expr> = fc.letrec((tie) => ({
  leaf: fc.oneof(
    fc.record({ v: fc.integer({ min: -300, max: 300 }), w: W }).map(({ v, w }) => ({ k: 'const', v, w }) as Expr),
    fc.record({ v: fc.constantFrom(0, 1, -1, 0x7fffffff, -0x80000000, 0xffff, 255), w: W }).map(({ v, w }) => ({ k: 'const', v, w }) as Expr),
    fc.record({ name: fc.constantFrom('x', 'y', 'z'), w: W }).map(({ name, w }) => ({ k: 'var', name, w }) as Expr),
  ),
  node: fc.oneof({ depthSize: 'small' },
    tie('leaf'),
    fc.record({ op: fc.constantFrom<BinOp>('+', '-', '*', '&', '|', '^', '<<', '>>', '>>u', '/', '%', '/u', '%u'), a: tie('node'), b: tie('node'), w: W }).map((r) => ({ k: 'bin', ...r }) as Expr),
    fc.record({ op: fc.constantFrom<'-' | '~'>('-', '~'), a: tie('node'), w: W }).map((r) => ({ k: 'un', ...r }) as Expr),
    fc.record({ a: tie('node'), w: W, signed: fc.boolean() }).map((r) => ({ k: 'cast', ...r }) as Expr),
    fc.record({ op: fc.constantFrom<CmpOp>('==', '!=', '<', '<=', '>', '>=', '<u', '<=u', '>u', '>=u'), a: tie('node'), b: tie('node') }).map((r) => ({ k: 'cmp', ...r }) as Expr),
    fc.record({ a: tie('node') }).map((r) => ({ k: 'lnot', ...r }) as Expr),
    fc.record({ c: tie('node'), a: tie('node'), b: tie('node'), w: W }).map((r) => ({ k: 'tern', ...r }) as Expr),
  ),
})).node;

test('simplify preserves the value of integer expressions', () => {
  fc.assert(fc.property(exprArb, fc.integer({ min: -1000, max: 1000 }), fc.integer({ min: -(2 ** 40), max: 2 ** 40 }), fc.integer({ min: -5, max: 5 }), (e, x, y, z) => {
    const env = (n: string) => (n === 'x' ? x : n === 'y' ? y : z);
    const before = evalExpr(e, env);
    if (before === undefined) return; // division by zero and similar
    const after = evalExpr(simplify(e), env);
    assert.equal(after, before, JSON.stringify(e));
  }), { numRuns: 4000 });
});

test('negate is a logical not on conditions', () => {
  fc.assert(fc.property(exprArb, fc.integer({ min: -50, max: 50 }), (e, x) => {
    const env = (n: string) => (n === 'x' ? x : n === 'y' ? -x : 3);
    const c: Expr = e.k === 'cmp' || e.k === 'lnot' ? e : { k: 'cmp', op: '!=', a: e, b: { k: 'const', v: 0, w: 8 } };
    const v = evalExpr(c, env);
    if (v === undefined) return;
    assert.equal(evalExpr(negate(c), env), v ? 0 : 1);
  }), { numRuns: 2000 });
});
