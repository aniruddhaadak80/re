// Control flow structuring for the decompiler. Works on an abstract graph (node ids, successor
// lists, terminator kinds) so it can be tested on random graphs without any machine code.
//
// The approach is dominator driven, in the spirit of the classic structural analysis papers
// (Sharir 1980, Cifuentes 1994) and of "always fall back to a goto when a region is not well
// formed", so the output is complete for any graph:
//   - natural loops from back edges (the header dominates the latch), one exit chosen as the
//     break target; other exits stay inline when the loop body owns them, else become gotos;
//   - two-way conditionals use the immediate post-dominator as the join (follow) node;
//   - multi-way branches (recovered jump tables) become switch statements;
//   - short-circuit conditions (a && b, a || b) are merged before structuring;
//   - small blocks that end the function (return, trap) are duplicated instead of jumped to;
//   - every other node is emitted exactly once; anything that could not be placed is emitted
//     afterwards behind a label.
// A few AST rewrites then produce while (c), do { } while (c), drop trailing continue and
// flatten else branches that follow a jump.

export type NodeKind = 'cond' | 'jump' | 'ret' | 'switch' | 'stop';

export interface SNode {
  id: number;
  kind: NodeKind;
  /** cond: [taken, not taken]; jump: [target]; switch: distinct targets (incl. default) */
  succ: number[];
  /** switch: values per target, 'default' for the default target */
  cases?: { vals: (number | 'default')[]; to: number }[];
}

export type SCond =
  | { k: 'leaf'; id: number }
  | { k: 'not'; c: SCond }
  | { k: 'and' | 'or'; a: SCond; b: SCond };

export type SAst =
  | { k: 'block'; id: number }
  | { k: 'if'; c: SCond; then: SAst[]; else?: SAst[] }
  | { k: 'loop'; form: 'while' | 'dowhile'; c?: SCond; body: SAst[]; head: number }
  | { k: 'switch'; id: number; cases: { vals: (number | 'default')[]; body: SAst[] }[] }
  | { k: 'break' }
  | { k: 'continue' }
  | { k: 'goto'; to: number }
  | { k: 'label'; id: number };

export interface StructureOptions {
  /** node has no statements besides its terminator (its condition) */
  empty?: (id: number) => boolean;
  /** node ends the function and is small enough to duplicate at each use */
  smallTerminal?: (id: number) => boolean;
  /** max nesting depth before falling back to gotos */
  maxDepth?: number;
}

export interface StructureStats { gotos: number; loops: number; ifs: number; switches: number; labels: number }

export interface StructureResult {
  ast: SAst[];
  /** node id -> condition tree after short-circuit merging (cond nodes only) */
  conds: Map<number, SCond>;
  /** nodes merged into another node's condition */
  merged: Set<number>;
  stats: StructureStats;
}

export const notC = (c: SCond): SCond => (c.k === 'not' ? c.c : { k: 'not', c });

interface Ctx {
  follow?: number;
  loopHead?: number;
  loopExit?: number;
  loopBody?: Set<number>;
  /** where `break` goes: the innermost loop exit or switch follow */
  brk?: number;
  depth: number;
}

export function structure(nodesIn: SNode[], entry: number, opts: StructureOptions = {}): StructureResult {
  const empty = opts.empty ?? (() => false);
  const smallTermRaw = opts.smallTerminal ?? (() => false);
  const maxDepth = opts.maxDepth ?? 48;
  const nodes = new Map<number, SNode>();
  for (const n of nodesIn) nodes.set(n.id, { ...n, succ: [...n.succ], cases: n.cases?.map((c) => ({ vals: [...c.vals], to: c.to })) });
  // drop edges to unknown nodes (defensive: hostile or truncated graphs)
  for (const n of nodes.values()) {
    if (n.succ.some((s) => !nodes.has(s))) {
      n.succ = n.succ.filter((s) => nodes.has(s));
      if (n.cases) n.cases = n.cases.filter((c) => nodes.has(c.to));
    }
    if (n.kind === 'cond' && n.succ.length !== 2) n.kind = n.succ.length === 1 ? 'jump' : 'stop';
    if (n.kind === 'jump' && n.succ.length !== 1) n.kind = 'stop';
    if (n.kind === 'switch' && (n.succ.length === 0 || !n.cases?.length)) n.kind = 'stop';
    if ((n.kind === 'ret' || n.kind === 'stop')) n.succ = [];
    if (n.kind === 'cond' && n.succ[0] === n.succ[1]) { n.kind = 'jump'; n.succ = [n.succ[0]!]; }
  }
  const smallTerm = (id: number, depth = 0): boolean => {
    const n = nodes.get(id);
    if (!n || id === entry || depth > 3 || !smallTermRaw(id)) return false;
    if (n.kind === 'ret' || n.kind === 'stop') return true;
    // a short chain of jumps that ends the function (call; return)
    return n.kind === 'jump' && n.succ[0] !== id && smallTerm(n.succ[0]!, depth + 1);
  };
  const conds = new Map<number, SCond>();
  for (const n of nodes.values()) if (n.kind === 'cond') conds.set(n.id, { k: 'leaf', id: n.id });

  const reach = (): number[] => {
    const order: number[] = [];
    if (!nodes.has(entry)) return order;
    const seen = new Set<number>([entry]);
    const st: [number, number][] = [[entry, 0]];
    while (st.length) {
      const top = st[st.length - 1]!;
      const n = nodes.get(top[0])!;
      if (top[1] < n.succ.length) {
        const s = n.succ[top[1]++]!;
        if (!seen.has(s)) { seen.add(s); st.push([s, 0]); }
      } else { order.push(top[0]); st.pop(); }
    }
    return order.reverse();
  };
  const predsOf = (): Map<number, number[]> => {
    const p = new Map<number, number[]>();
    for (const id of nodes.keys()) p.set(id, []);
    for (const n of nodes.values()) for (const s of new Set(n.succ)) p.get(s)?.push(n.id);
    return p;
  };

  // ----- short-circuit merging: A ? X : Y where X (or Y) is an empty single-pred conditional -----
  const merged = new Set<number>();
  for (let changed = true, guard = 0; changed && guard < 10000; guard++) {
    changed = false;
    const preds = predsOf();
    for (const a of nodes.values()) {
      if (a.kind !== 'cond') continue;
      const [x, y] = a.succ as [number, number];
      for (const side of [0, 1] as const) {
        const bId = side === 0 ? x : y;
        const other = side === 0 ? y : x;
        const b = nodes.get(bId)!;
        if (b.kind !== 'cond' || bId === a.id || bId === entry || !empty(bId) || preds.get(bId)!.length !== 1) continue;
        const [bt, bf] = b.succ as [number, number];
        const ca = conds.get(a.id)!, cb = conds.get(bId)!;
        let nc: SCond | undefined, ns: [number, number] | undefined;
        if (side === 0) {
          if (bf === other) { nc = { k: 'and', a: ca, b: cb }; ns = [bt, other]; }
          else if (bt === other) { nc = { k: 'and', a: ca, b: notC(cb) }; ns = [bf, other]; }
        } else {
          if (bt === other) { nc = { k: 'or', a: ca, b: cb }; ns = [other, bf]; }
          else if (bf === other) { nc = { k: 'or', a: ca, b: notC(cb) }; ns = [other, bt]; }
        }
        if (!nc || !ns || ns[0] === ns[1] || ns.includes(a.id)) continue;
        conds.set(a.id, nc);
        a.succ = ns;
        nodes.delete(bId);
        conds.delete(bId);
        merged.add(bId);
        changed = true;
        break;
      }
      if (changed) break;
    }
  }

  // ----- dominators -----
  const rpo = reach();
  const live = new Set(rpo);
  const preds = predsOf();
  const rpoIdx = new Map(rpo.map((id, i) => [id, i] as const));
  const idom = dominators(rpo, rpoIdx, (id) => (preds.get(id) ?? []).filter((p) => live.has(p)));
  const dominates = (a: number, b: number): boolean => {
    for (let x: number | undefined = b, g = 0; x !== undefined && g < 1000000; g++) {
      if (x === a) return true;
      const d = idom.get(x);
      if (d === undefined || d === x) return false;
      x = d;
    }
    return false;
  };

  // ----- post-dominators on the reverse graph with a virtual exit -----
  const EXIT = -1;
  const rsucc = new Map<number, number[]>();
  rsucc.set(EXIT, []);
  for (const id of rpo) rsucc.set(id, []);
  for (const id of rpo) {
    const n = nodes.get(id)!;
    if (n.succ.length === 0) rsucc.get(EXIT)!.push(id);
    for (const s of new Set(n.succ)) if (live.has(s)) rsucc.get(s)!.push(id);
  }
  const rorder: number[] = [];
  {
    const seen = new Set<number>([EXIT]);
    const st: [number, number][] = [[EXIT, 0]];
    while (st.length) {
      const top = st[st.length - 1]!;
      const l = rsucc.get(top[0])!;
      if (top[1] < l.length) { const s = l[top[1]++]!; if (!seen.has(s)) { seen.add(s); st.push([s, 0]); } }
      else { rorder.push(top[0]); st.pop(); }
    }
    rorder.reverse();
  }
  const rIdx = new Map(rorder.map((id, i) => [id, i] as const));
  const ipdomRaw = dominators(rorder, rIdx, (id) => {
    if (id === EXIT) return [];
    const n = nodes.get(id)!;
    return n.succ.length === 0 ? [EXIT] : n.succ.filter((s) => rIdx.has(s));
  });
  const ipdom = (id: number): number | undefined => { const d = ipdomRaw.get(id); return d === undefined || d === EXIT || d === id ? undefined : d; };

  // ----- natural loops -----
  const loops = new Map<number, Set<number>>();
  for (const id of rpo) {
    for (const s of nodes.get(id)!.succ) {
      if (!dominates(s, id)) continue; // back edge id -> s
      let body = loops.get(s);
      if (!body) { body = new Set([s]); loops.set(s, body); }
      const stack = [id];
      while (stack.length) {
        const x = stack.pop()!;
        if (body.has(x)) continue;
        body.add(x);
        for (const p of preds.get(x) ?? []) if (live.has(p)) stack.push(p);
      }
    }
  }

  const stats: StructureStats = { gotos: 0, loops: 0, ifs: 0, switches: 0, labels: 0 };
  const emitted = new Set<number>();
  const openLoops = new Set<number>();
  const dup = (id: number): boolean => smallTerm(id) && !loops.has(id) && !loopMember(id);
  const loopMember = (id: number): boolean => { for (const b of loops.values()) if (b.has(id)) return true; return false; };
  /** the AST for a duplicated tail: its blocks in order */
  const dupNodes = (id: number): SAst[] => {
    const out: SAst[] = [];
    for (let x: number | undefined = id, g = 0; x !== undefined && g < 8; g++) {
      out.push({ k: 'block', id: x });
      const n: SNode = nodes.get(x)!;
      x = n.kind === 'jump' ? n.succ[0] : undefined;
    }
    return out;
  };

  const loopExit = (h: number, body: Set<number>): number | undefined => {
    const counts = new Map<number, number>();
    for (const x of body) for (const s of nodes.get(x)!.succ) if (!body.has(s)) counts.set(s, (counts.get(s) ?? 0) + 1);
    if (!counts.size) return undefined;
    const hn = nodes.get(h)!;
    if (hn.kind === 'cond') { const out = hn.succ.filter((s) => !body.has(s)); if (out.length === 1) return out[0]; }
    let best: number | undefined, bestScore = -Infinity;
    for (const [s, c] of counts) {
      const score = (dup(s) ? 0 : 1000) + c * 10 - (rpoIdx.get(s) ?? 0) / 1e6;
      if (score > bestScore) { bestScore = score; best = s; }
    }
    return best;
  };

  /** control transfer from the end of `owner` to `t`, either inline (when owner owns t) or a jump */
  const transfer = (t: number, ctx: Ctx, out: SAst[], owner: number, mayInline: boolean): number | undefined => {
    if (t === ctx.follow) return undefined;
    if (ctx.loopHead !== undefined && t === ctx.loopHead) { out.push({ k: 'continue' }); return undefined; }
    if (ctx.brk !== undefined && t === ctx.brk) { out.push({ k: 'break' }); return undefined; }
    if (dup(t)) { out.push(...dupNodes(t)); return undefined; }
    const inLoop = !ctx.loopBody || ctx.loopBody.has(t) || t !== ctx.loopExit;
    if (mayInline && !emitted.has(t) && inLoop && dominates(owner, t) && ctx.depth < maxDepth) return t;
    out.push({ k: 'goto', to: t });
    return undefined;
  };

  const seq = (start: number, ctx: Ctx, out: SAst[]): void => {
    let b: number | undefined = start;
    for (let guard = 0; b !== undefined && guard < 1000000; guard++) {
      if (b === ctx.follow) return;
      if (dup(b)) { out.push(...dupNodes(b)); return; }
      if (emitted.has(b) && !(loops.has(b) && !openLoops.has(b))) { out.push({ k: 'goto', to: b }); return; }
      const n: SNode = nodes.get(b)!;
      const body = loops.get(b);
      if (body && !openLoops.has(b)) {
        openLoops.add(b);
        stats.loops++;
        const exit = loopExit(b, body);
        out.push({ k: 'label', id: b });
        const lbody: SAst[] = [];
        const lctx: Ctx = { loopHead: b, loopExit: exit, loopBody: body, brk: exit, depth: ctx.depth + 1 };
        seq(b, lctx, lbody);
        // loop blocks reached only by gotos inside the body: place them at the end of the body
        for (let g = 0; g < 1000; g++) {
          const rest = rpo.filter((x) => body.has(x) && !emitted.has(x) && !dup(x) && dominates(b!, x) && (!loops.has(x) || !openLoops.has(x)));
          if (!rest.length) break;
          const last = lastReal(lbody);
          if (!last || !isJump(last, (id) => { const k = nodes.get(id)?.kind; return k === 'ret' || k === 'stop'; })) lbody.push({ k: 'continue' });
          seq(rest[0]!, lctx, lbody);
        }
        out.push({ k: 'loop', form: 'while', body: lbody, head: b });
        if (exit === undefined) return;
        const owner = b;
        b = transfer(exit, ctx, out, owner, ![...body].every((x) => x !== idom.get(exit)) || dominates(owner, exit));
        continue;
      }
      emitted.add(b);
      if (!body) out.push({ k: 'label', id: b });
      out.push({ k: 'block', id: b });
      if (n.kind === 'ret' || n.kind === 'stop') return;
      if (n.kind === 'jump') { b = transfer(n.succ[0]!, ctx, out, b, idom.get(n.succ[0]!) === b); continue; }
      let j = ipdom(b);
      if (j !== undefined) {
        if (ctx.loopBody && !ctx.loopBody.has(j) && j !== ctx.loopExit) j = undefined;
        else if (ctx.follow !== undefined && j !== ctx.follow && !dominates(b, j)) j = undefined;
      }
      // a duplicated tail is inlined into each branch, never used as the join
      if (j !== undefined && dup(j)) j = undefined;
      // joining at the loop exit: each branch says break itself, so "if (c) break;" can become the loop condition
      if (j !== undefined && ctx.brk !== undefined && j === ctx.brk && ctx.loopHead !== undefined) j = undefined;
      const follow = j ?? ctx.follow;
      if (ctx.depth >= maxDepth) {
        if (n.kind === 'cond') {
          stats.ifs++;
          out.push({ k: 'if', c: conds.get(b)!, then: [{ k: 'goto', to: n.succ[0]! }] });
          out.push({ k: 'goto', to: n.succ[1]! });
        } else {
          stats.switches++;
          out.push({ k: 'switch', id: b, cases: (n.cases ?? []).map((c) => ({ vals: c.vals, body: [{ k: 'goto', to: c.to }] })) });
        }
        return;
      }
      const inner: Ctx = { ...ctx, follow, depth: ctx.depth + 1 };
      const branch = (t: number, c: Ctx, o: SAst[]) => {
        const nx = transfer(t, c, o, b!, idom.get(t) === b);
        if (nx !== undefined) seq(nx, c, o);
      };
      if (n.kind === 'cond') {
        stats.ifs++;
        const th: SAst[] = [], el: SAst[] = [];
        branch(n.succ[0]!, inner, th);
        branch(n.succ[1]!, inner, el);
        if (th.length === 0 && el.length === 0) { /* both go straight to the join */ }
        else if (th.length === 0) out.push({ k: 'if', c: notC(conds.get(b)!), then: el });
        else out.push({ k: 'if', c: conds.get(b)!, then: th, ...(el.length ? { else: el } : {}) });
      } else {
        stats.switches++;
        const sctx: Ctx = { ...inner, brk: follow };
        const cases: { vals: (number | 'default')[]; body: SAst[] }[] = [];
        const cs = [...(n.cases ?? [])].sort((a, c) => (rpoIdx.get(a.to) ?? 0) - (rpoIdx.get(c.to) ?? 0));
        for (const c of cs) {
          const bodyC: SAst[] = [];
          if (c.to === follow) bodyC.push({ k: 'break' });
          else {
            branch(c.to, sctx, bodyC);
            const last = lastReal(bodyC);
            if (!last || !isJump(last, (id) => { const k = nodes.get(id)?.kind; return k === 'ret' || k === 'stop'; })) bodyC.push({ k: 'break' });
          }
          cases.push({ vals: c.vals, body: bodyC });
        }
        out.push({ k: 'switch', id: b, cases });
      }
      if (j === undefined) return;
      b = transfer(j, ctx, out, b, true);
    }
  };

  const ast: SAst[] = [];
  if (nodes.has(entry)) seq(entry, { depth: 0 }, ast);
  for (let round = 0; round < 100000; round++) {
    const next = rpo.find((id) => !emitted.has(id) && !dup(id) && !openLoops.has(id));
    if (next === undefined) break;
    seq(next, { depth: 0 }, ast);
  }

  let res = rewrite(ast, empty, (id) => { const k = nodes.get(id)?.kind; return k === 'ret' || k === 'stop'; });
  const targets = new Set<number>();
  walk(res, (a) => { if (a.k === 'goto') targets.add(a.to); });
  res = dropDead(filterLabels(res, targets));
  targets.clear();
  walk(res, (a) => { if (a.k === 'goto') targets.add(a.to); });
  res = filterLabels(res, targets);
  walk(res, (a) => { if (a.k === 'goto') stats.gotos++; if (a.k === 'label') stats.labels++; });
  return { ast: res, conds, merged, stats };
}

function dominators(order: number[], idx: Map<number, number>, predsOf: (id: number) => number[]): Map<number, number> {
  const idom = new Map<number, number>();
  if (!order.length) return idom;
  idom.set(order[0]!, order[0]!);
  const intersect = (a: number, b: number): number => {
    let x = a, y = b;
    for (let g = 0; x !== y && g < 1000000; g++) {
      while (idx.get(x)! > idx.get(y)!) x = idom.get(x)!;
      while (idx.get(y)! > idx.get(x)!) y = idom.get(y)!;
    }
    return x;
  };
  for (let changed = true, it = 0; changed && it < 1000; it++) {
    changed = false;
    for (let i = 1; i < order.length; i++) {
      const b = order[i]!;
      let nd: number | undefined;
      for (const p of predsOf(b)) {
        if (!idx.has(p) || !idom.has(p)) continue;
        nd = nd === undefined ? p : intersect(p, nd);
      }
      if (nd !== undefined && idom.get(b) !== nd) { idom.set(b, nd); changed = true; }
    }
  }
  return idom;
}

export function walkAst(list: SAst[], f: (a: SAst) => void): void { walk(list, f); }

function walk(list: SAst[], f: (a: SAst) => void): void {
  for (const a of list) {
    f(a);
    if (a.k === 'if') { walk(a.then, f); if (a.else) walk(a.else, f); }
    else if (a.k === 'loop') walk(a.body, f);
    else if (a.k === 'switch') for (const c of a.cases) walk(c.body, f);
  }
}

function filterLabels(list: SAst[], targets: Set<number>): SAst[] {
  const out: SAst[] = [];
  for (const a of list) {
    if (a.k === 'label' && !targets.has(a.id)) continue;
    if (a.k === 'if') out.push({ ...a, then: filterLabels(a.then, targets), ...(a.else ? { else: filterLabels(a.else, targets) } : {}) });
    else if (a.k === 'loop') out.push({ ...a, body: filterLabels(a.body, targets) });
    else if (a.k === 'switch') out.push({ ...a, cases: a.cases.map((c) => ({ ...c, body: filterLabels(c.body, targets) })) });
    else out.push(a);
  }
  return out;
}

/** statements after a goto, break or continue that no label makes reachable again */
function dropDead(list: SAst[]): SAst[] {
  const out: SAst[] = [];
  let dead = false;
  for (const a of list) {
    let hasLabel = false;
    walk([a], (x) => { if (x.k === 'label') hasLabel = true; });
    if (dead && !hasLabel) continue;
    dead = false;
    if (a.k === 'if') out.push({ ...a, then: dropDead(a.then), ...(a.else ? { else: dropDead(a.else) } : {}) });
    else if (a.k === 'loop') out.push({ ...a, body: dropDead(a.body) });
    else if (a.k === 'switch') out.push({ ...a, cases: a.cases.map((c) => ({ ...c, body: dropDead(c.body) })) });
    else out.push(a);
    if (a.k === 'goto' || a.k === 'break' || a.k === 'continue') dead = true;
  }
  return out;
}

function lastReal(list: SAst[]): SAst | undefined {
  for (let i = list.length - 1; i >= 0; i--) if (list[i]!.k !== 'label') return list[i];
  return undefined;
}

/** control never falls out of this statement */
function isJump(a: SAst, terminal: (id: number) => boolean): boolean {
  if (a.k === 'break' || a.k === 'continue' || a.k === 'goto') return true;
  if (a.k === 'block') return terminal(a.id);
  if (a.k === 'if') {
    if (!a.else) return false;
    const t = lastReal(a.then), e = lastReal(a.else);
    return !!t && !!e && isJump(t, terminal) && isJump(e, terminal);
  }
  return false;
}

/** a continue that belongs to the loop being rewritten (not to a nested loop) */
function hasOwnContinue(list: SAst[]): boolean {
  for (const a of list) {
    if (a.k === 'continue') return true;
    if (a.k === 'if' && (hasOwnContinue(a.then) || (a.else && hasOwnContinue(a.else)))) return true;
    if (a.k === 'switch' && a.cases.some((c) => hasOwnContinue(c.body))) return true;
  }
  return false;
}

function rewrite(list: SAst[], empty: (id: number) => boolean, terminal: (id: number) => boolean): SAst[] {
  const out: SAst[] = [];
  for (const a of list) {
    if (a.k === 'if') {
      let th = rewrite(a.then, empty, terminal);
      let el = a.else ? rewrite(a.else, empty, terminal) : undefined;
      let c = a.c;
      if (el && el.length === 0) el = undefined;
      if (th.length === 0 && el) { th = el; el = undefined; c = notC(c); }
      if (th.length === 0 && !el) continue; // conditions are side effect free
      const lt = lastReal(th);
      // if (c) { ...long... } else { break; }  ->  if (!c) break; ...
      if (el && el.length === 1 && (el[0]!.k === 'break' || el[0]!.k === 'continue' || el[0]!.k === 'goto') && th.length > 1) { out.push({ k: 'if', c: notC(c), then: el }); out.push(...th); continue; }
      if (el && lt && isJump(lt, terminal)) { out.push({ k: 'if', c, then: th }); out.push(...el); continue; }
      const le = el ? lastReal(el) : undefined;
      if (el && le && isJump(le, terminal)) { out.push({ k: 'if', c: notC(c), then: el }); out.push(...th); continue; }
      out.push({ k: 'if', c, then: th, ...(el ? { else: el } : {}) });
      continue;
    }
    if (a.k === 'switch') { out.push({ ...a, cases: a.cases.map((x) => ({ ...x, body: rewrite(x.body, empty, terminal) })) }); continue; }
    if (a.k === 'loop') {
      let body = stripTrailingContinue(rewrite(a.body, empty, terminal));
      let form: 'while' | 'dowhile' = a.form;
      let c = a.c;
      if (c === undefined) {
        // while (true) { H(empty); if (x) break; rest }  ->  while (!x) { rest }
        let i = 0;
        while (i < body.length && body[i]!.k === 'block' && (body[i] as { id: number }).id === a.head && empty(a.head)) i++;
        const f = body[i];
        const last = body[body.length - 1];
        if (f && f.k === 'if' && !f.else && f.then.length === 1 && f.then[0]!.k === 'break') {
          c = notC(f.c); body = body.slice(i + 1); form = 'while';
        } else if (last && last.k === 'if' && !last.else && last.then.length === 1 && last.then[0]!.k === 'break' && !hasOwnContinue(body.slice(0, -1))) {
          // while (true) { rest; if (x) break; }  ->  do { rest } while (!x)
          c = notC(last.c); body = body.slice(0, -1); form = 'dowhile';
        } else if (last && last.k === 'break' && body.length >= 2) {
          // while (true) { rest; if (x) continue; break; }  ->  do { rest } while (x)
          const prev = body[body.length - 2]!;
          if (prev.k === 'if' && !prev.else && prev.then.length === 1 && prev.then[0]!.k === 'continue' && !hasOwnContinue(body.slice(0, -2))) {
            c = prev.c; body = body.slice(0, -2); form = 'dowhile';
          }
        }
      }
      out.push({ k: 'loop', form, ...(c ? { c } : {}), body, head: a.head });
      continue;
    }
    out.push(a);
  }
  return out;
}

function stripTrailingContinue(body: SAst[]): SAst[] {
  const out = body.slice();
  while (out.length && out[out.length - 1]!.k === 'continue') out.pop();
  const last = out[out.length - 1];
  if (last && last.k === 'if') {
    const th = stripTrailingContinue(last.then);
    const el = last.else ? stripTrailingContinue(last.else) : undefined;
    if (th.length === 0 && (!el || el.length === 0)) out.pop();
    else if (th.length === 0 && el) out[out.length - 1] = { k: 'if', c: notC(last.c), then: el };
    else out[out.length - 1] = { k: 'if', c: last.c, then: th, ...(el && el.length ? { else: el } : {}) };
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Reference interpreters used by the property tests: run the graph and the structured AST
// against the same decision oracle and compare the traces of executed blocks and conditions.

export type Oracle = (id: number, n: number) => boolean | number;

export function interpretGraph(nodesIn: SNode[], entry: number, decide: Oracle, maxSteps: number, empty: (id: number) => boolean): string[] {
  const nodes = new Map(nodesIn.map((n) => [n.id, n] as const));
  const counts = new Map<number, number>();
  const trace: string[] = [];
  let b: number | undefined = entry;
  for (let s = 0; b !== undefined && s < maxSteps; s++) {
    const n = nodes.get(b);
    if (!n) break;
    if (!empty(b)) trace.push('b' + b);
    if (n.kind === 'ret' || n.kind === 'stop') break;
    if (n.kind === 'jump') { b = n.succ[0]; continue; }
    const k = counts.get(b) ?? 0; counts.set(b, k + 1);
    if (n.kind === 'cond') { trace.push('c' + b); b = decide(b, k) === true ? n.succ[0] : n.succ[1]; continue; }
    trace.push('s' + b);
    const v = decide(b, k);
    const c = n.cases!.find((x) => x.vals.includes(v as number)) ?? n.cases!.find((x) => x.vals.includes('default'));
    b = c?.to;
  }
  return trace;
}

export function interpretAst(ast: SAst[], conds: Map<number, SCond>, decide: Oracle, maxSteps: number, terminal: (id: number) => boolean, empty: (id: number) => boolean): string[] {
  type Sig = { t: 'normal' } | { t: 'break' } | { t: 'continue' } | { t: 'goto'; to: number } | { t: 'end' };
  const trace: string[] = [];
  const counts = new Map<number, number>();
  let steps = 0;
  const tick = (id: number) => { const n = counts.get(id) ?? 0; counts.set(id, n + 1); return n; };
  const evalC = (c: SCond): boolean => {
    if (c.k === 'leaf') { trace.push('c' + c.id); return decide(c.id, tick(c.id)) === true; }
    if (c.k === 'not') return !evalC(c.c);
    if (c.k === 'and') return evalC(c.a) && evalC(c.b);
    return evalC(c.a) || evalC(c.b);
  };
  const hasLabel = (a: SAst, id: number): boolean => { let f = false; walk([a], (x) => { if (x.k === 'label' && x.id === id) f = true; }); return f; };
  const find = (list: SAst[], id: number) => list.findIndex((a) => hasLabel(a, id));
  const run = (list: SAst[], seek?: number): Sig => {
    let i = 0;
    if (seek !== undefined) { i = find(list, seek); if (i < 0) return { t: 'goto', to: seek }; }
    while (i < list.length) {
      if (++steps > maxSteps) return { t: 'end' };
      const a = list[i]!;
      const sk = seek; seek = undefined;
      let s: Sig = { t: 'normal' };
      if (a.k === 'label') { i++; continue; }
      if (a.k === 'block') {
        if (!empty(a.id)) trace.push('b' + a.id);
        if (terminal(a.id)) return { t: 'end' };
        i++; continue;
      }
      if (a.k === 'break') return { t: 'break' };
      if (a.k === 'continue') return { t: 'continue' };
      if (a.k === 'goto') s = { t: 'goto', to: a.to };
      else if (a.k === 'if') {
        if (sk !== undefined) s = a.then.some((x) => hasLabel(x, sk)) ? run(a.then, sk) : run(a.else ?? [], sk);
        else s = evalC(a.c) ? run(a.then) : a.else ? run(a.else) : { t: 'normal' };
      } else if (a.k === 'switch') {
        let start = -1;
        if (sk !== undefined) start = a.cases.findIndex((c) => c.body.some((x) => hasLabel(x, sk)));
        else {
          trace.push('s' + a.id);
          const v = decide(a.id, tick(a.id));
          start = a.cases.findIndex((c) => c.vals.includes(v as number));
          if (start < 0) start = a.cases.findIndex((c) => c.vals.includes('default'));
        }
        if (start >= 0) {
          for (let k = start; k < a.cases.length; k++) {
            s = run(a.cases[k]!.body, k === start ? sk : undefined);
            if (s.t === 'goto' && a.cases.some((c) => c.body.some((x) => hasLabel(x, (s as { to: number }).to)))) {
              const to = s.to; k = a.cases.findIndex((c) => c.body.some((x) => hasLabel(x, to))) - 1; s = { t: 'normal' };
              // re-enter at the label
              const r = run(a.cases[k + 1]!.body, to); s = r; if (s.t !== 'normal') break; k++; continue;
            }
            if (s.t !== 'normal') break;
          }
        }
        if (s.t === 'break') s = { t: 'normal' };
      } else if (a.k === 'loop') {
        let reseek: number | undefined = sk;
        for (;;) {
          if (++steps > maxSteps) return { t: 'end' };
          if (a.form === 'while' && a.c && reseek === undefined && !evalC(a.c)) { s = { t: 'normal' }; break; }
          const r = run(a.body, reseek);
          reseek = undefined;
          if (r.t === 'goto' && a.body.some((x) => hasLabel(x, r.to))) { reseek = r.to; continue; }
          if (r.t === 'break') { s = { t: 'normal' }; break; }
          if (r.t === 'end' || r.t === 'goto') { s = r; break; }
          if (a.form === 'dowhile' && a.c && !evalC(a.c)) { s = { t: 'normal' }; break; }
        }
      }
      if (s.t === 'goto') {
        const k = find(list, s.to);
        if (k >= 0) { i = k; seek = s.to; continue; }
        return s;
      }
      if (s.t !== 'normal') return s;
      i++;
    }
    return { t: 'normal' };
  };
  void conds;
  for (let sig = run(ast), g = 0; g < 100000; g++) {
    if (sig.t === 'goto') { sig = run(ast, sig.to); continue; }
    break;
  }
  return trace;
}
