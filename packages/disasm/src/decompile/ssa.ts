// SSA-lite: reaching definitions over registers and flags, expression propagation (a definition
// used exactly once is folded into its use when nothing in between can change its value),
// constant propagation, dead code elimination, then out-of-SSA by def-use webs: every web of
// definitions connected through shared uses becomes one variable. Stack slots are not folded:
// they stay as named locals, which is what they are in the source.
import { hasCall, hasMem, readsOf, simplify, stmtExprs, mapStmt, mapExpr, size, type Expr, type Read, type Stmt } from './ir.js';
import type { LBlock } from './lift.js';

interface Def { id: number; loc: string; bi: number; si: number; kind: 'set' | 'clob' | 'entry' }

export interface SsaOptions {
  entryLocs?: string[];
  retReg: string;
  /** the function returns a value in retReg (decided by the caller when known) */
  returnsValue?: boolean;
  maxFoldSize?: number;
  /** argument registers of the calling convention */
  argRegs?: string[];
}

export interface SsaResult {
  /** variable names for register webs; params are a1..aN */
  vars: Map<string, { w: number; kind: 'param' | 'local' | 'reg' | 'undef'; firstAt: number }>;
  returnsValue: boolean;
  folded: number;
  removed: number;
  /** register parameters, in calling convention order */
  params: string[];
  /** width of the returned register as read at the returns */
  retW: number;
}

export class Ssa {
  readonly blocks: LBlock[];
  private defs: Def[] = [];
  private entryDef = new Map<string, number>();
  private inMaps: Map<string, number[]>[] = [];
  private idom: number[] = [];
  private params: string[];
  private retW = 0;
  private readonly opts: SsaOptions;

  constructor(blocks: LBlock[], params: string[], opts: SsaOptions) {
    this.blocks = blocks;
    this.params = params;
    this.opts = opts;
  }

  private bidx = new Map<number, number>();
  private preds: number[][] = [];

  private cfg(): void {
    this.blocks.forEach((b, i) => this.bidx.set(b.id, i));
    this.preds = this.blocks.map(() => []);
    this.blocks.forEach((b, i) => { for (const e of b.succ) { const j = this.bidx.get(e.to); if (j !== undefined && !this.preds[j]!.includes(i)) this.preds[j]!.push(i); } });
    // dominators over block indices (blocks are in BFS order from the entry; index 0 is the entry)
    const n = this.blocks.length;
    const idom = new Array<number>(n).fill(-1);
    if (n) idom[0] = 0;
    // reverse postorder
    const rpo: number[] = [];
    const seen = new Set<number>([0]);
    const st: [number, number][] = n ? [[0, 0]] : [];
    while (st.length) {
      const top = st[st.length - 1]!;
      const succ = this.blocks[top[0]]!.succ.map((e) => this.bidx.get(e.to)).filter((x): x is number => x !== undefined);
      if (top[1] < succ.length) { const s = succ[top[1]++]!; if (!seen.has(s)) { seen.add(s); st.push([s, 0]); } } else { rpo.push(top[0]); st.pop(); }
    }
    rpo.reverse();
    const ord = new Map(rpo.map((b, i) => [b, i] as const));
    const inter = (a: number, b: number) => { let x = a, y = b; for (let g = 0; x !== y && g < 100000; g++) { while (ord.get(x)! > ord.get(y)!) x = idom[x]!; while (ord.get(y)! > ord.get(x)!) y = idom[y]!; } return x; };
    for (let ch = true, it = 0; ch && it < 500; it++) {
      ch = false;
      for (const b of rpo.slice(1)) {
        let nd = -1;
        for (const p of this.preds[b]!) { if (idom[p] === -1 || !ord.has(p)) continue; nd = nd === -1 ? p : inter(p, nd); }
        if (nd !== -1 && idom[b] !== nd) { idom[b] = nd; ch = true; }
      }
    }
    this.idom = idom;
    this.rpo = rpo;
  }
  private rpo: number[] = [];

  private dominates(a: number, b: number): boolean {
    for (let x = b, g = 0; g < 100000; g++) {
      if (x === a) return true;
      const d = this.idom[x];
      if (d === undefined || d === -1 || d === x) return false;
      x = d;
    }
    return false;
  }

  private stmtDefs(s: Stmt): { loc: string; kind: 'set' | 'clob' }[] {
    const out: { loc: string; kind: 'set' | 'clob' }[] = [];
    if (s.k === 'set' && !s.dead) out.push({ loc: s.loc, kind: 'set' });
    if ((s.k === 'set' || s.k === 'expr') && s.clob) for (const c of s.clob) if (!(s.k === 'set' && c === s.loc)) out.push({ loc: c, kind: 'clob' });
    return out;
  }

  /** reaching definitions; annotates every register read with its reaching definitions */
  private reaching(): void {
    this.defs = [];
    this.entryDef.clear();
    const locs = new Set<string>(this.opts.entryLocs ?? []);
    const defAt: number[][][] = this.blocks.map((b) => b.stmts.map(() => []));
    this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
      for (const d of this.stmtDefs(s)) {
        const id = this.defs.length;
        this.defs.push({ id, loc: d.loc, bi, si, kind: d.kind });
        defAt[bi]![si]!.push(id);
        locs.add(d.loc);
        this.defInfo.set(id, { at: s.at, k: s.k, w: s.k === 'set' && d.kind === 'set' ? s.w : 0 });
        if (s.k === 'set' && d.kind === 'set') (s as { def?: number }).def = id;
      }
      for (const e of stmtExprs(s)) for (const r of readsOf(e)) locs.add(r.loc);
    }));
    for (const l of locs) { const id = this.defs.length; this.defs.push({ id, loc: l, bi: -1, si: -1, kind: 'entry' }); this.entryDef.set(l, id); }
    const n = this.blocks.length;
    const gen: Map<string, number>[] = this.blocks.map((_, bi) => {
      const g = new Map<string, number>();
      defAt[bi]!.forEach((ids) => { for (const id of ids) g.set(this.defs[id]!.loc, id); });
      return g;
    });
    const ins: Map<string, number[]>[] = this.blocks.map(() => new Map());
    const outs: Map<string, number[]>[] = this.blocks.map(() => new Map());
    if (n) for (const [l, id] of this.entryDef) ins[0]!.set(l, [id]);
    const apply = (bi: number): Map<string, number[]> => {
      const o = new Map(ins[bi]);
      for (const [l, id] of gen[bi]!) o.set(l, [id]);
      return o;
    };
    for (let ch = true, it = 0; ch && it < 400; it++) {
      ch = false;
      for (const bi of this.rpo) {
        {
          const m = new Map<string, number[]>();
          if (bi === 0) for (const [l, id] of this.entryDef) m.set(l, [id]);
          for (const p of this.preds[bi]!) for (const [l, ids] of outs[p]!) { const cur = m.get(l); m.set(l, cur ? union(cur, ids) : ids); }
          ins[bi] = m;
        }
        const o = apply(bi);
        if (!sameMap(o, outs[bi]!)) { outs[bi] = o; ch = true; }
      }
    }
    this.inMaps = ins;
    // annotate reads
    this.blocks.forEach((b, bi) => {
      const cur = new Map(ins[bi]);
      b.stmts.forEach((s, si) => {
        for (const e of stmtExprs(s)) for (const r of readsOf(e)) r.defs = cur.get(r.loc) ?? [this.entryDef.get(r.loc)!];
        for (const id of defAt[bi]![si]!) cur.set(this.defs[id]!.loc, [id]);
      });
    });
    this.defAt = defAt;
  }
  private defAt: number[][][] = [];

  /** reaching definitions of loc just before statement si of block bi */
  private rdAt(bi: number, si: number, loc: string): number[] {
    let cur = this.inMaps[bi]?.get(loc) ?? (this.entryDef.has(loc) ? [this.entryDef.get(loc)!] : []);
    for (let k = 0; k < si; k++) for (const id of this.defAt[bi]![k]!) if (this.defs[id]!.loc === loc && !this.isDeadDef(id)) cur = [id];
    return cur;
  }

  private isDeadDef(id: number): boolean {
    const d = this.defs[id]!;
    if (d.kind !== 'set') return false;
    const s = this.blocks[d.bi]!.stmts[d.si]!;
    return s.k === 'set' && !!s.dead;
  }

  private setStmt(id: number): (Stmt & { k: 'set' }) | undefined {
    const d = this.defs[id];
    if (!d || d.kind !== 'set') return undefined;
    const s = this.blocks[d.bi]!.stmts[d.si]!;
    return s.k === 'set' && !s.dead ? s : undefined;
  }

  private uses(): Map<number, { bi: number; si: number; r: Read }[]> {
    const u = new Map<number, { bi: number; si: number; r: Read }[]>();
    this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
      if (s.k === 'set' && s.dead) return;
      for (const e of stmtExprs(s)) for (const r of readsOf(e)) for (const id of r.defs ?? []) { const l = u.get(id); const x = { bi, si, r }; if (l) l.push(x); else u.set(id, [x]); }
    }));
    return u;
  }

  private sideEffect(s: Stmt): boolean {
    if (s.k === 'set') return !s.dead && (hasCall(s.e) || s.e.k === 'raw');
    return s.k === 'store' || s.k === 'setv' || s.k === 'expr' || s.k === 'asm';
  }

  private readsMem(s: Stmt): boolean {
    if (s.k === 'set' && s.dead) return false;
    return stmtExprs(s).some((e) => hasMem(e));
  }

  /** can definition `id` (expression E) be moved to statement (ub, us)? */
  private canMove(id: number, ub: number, us: number, multi: boolean): boolean {
    const d = this.defs[id]!;
    const s = this.setStmt(id);
    if (!s) return false;
    const E = s.e;
    if (size(E) > (this.opts.maxFoldSize ?? 48)) return false;
    const call = hasCall(E), mem = hasMem(E);
    const reads = readsOf(E);
    // flags of a compare that reads memory or an unmodelled register (ucomisd xmm0, [mem]) copied into
    // later conditions of the same block: fine when nothing in between has a side effect
    if (multi && mem && !call && s.loc === 'flags' && d.bi === ub && us > d.si) {
      for (let k = d.si + 1; k < us; k++) {
        const t = this.blocks[ub]!.stmts[k]!;
        if (t.k === 'set' && t.dead) continue;
        if (this.sideEffect(t)) return false;
        for (const dd of this.stmtDefs(t)) if (reads.some((r) => r.loc === dd.loc)) return false;
      }
      return true;
    }
    if (multi && (call || mem)) return false;
    if (d.bi === ub) {
      if (us <= d.si) return false;
      for (let k = d.si + 1; k < us; k++) {
        const t = this.blocks[ub]!.stmts[k]!;
        if (t.k === 'set' && t.dead) continue;
        for (const dd of this.stmtDefs(t)) if (reads.some((r) => r.loc === dd.loc)) return false;
        if ((call || mem) && this.sideEffect(t)) return false;
        if (call && this.readsMem(t)) return false;
      }
      return true;
    }
    if (call || mem) return false;
    if (!this.dominates(d.bi, ub)) return false;
    for (const r of reads) {
      const at = this.rdAt(ub, us, r.loc);
      const want = r.defs ?? [];
      if (at.length !== want.length || !at.every((x) => want.includes(x))) return false;
    }
    return true;
  }

  private substitute(bi: number, si: number, id: number, loc: string, E: Expr): void {
    const st = this.blocks[bi]!.stmts;
    st[si] = mapStmt(st[si]!, (e) => simplify(mapExpr(e, (x) => (x.k === 'loc' && x.loc === loc && x.defs?.length === 1 && x.defs[0] === id ? cloneExpr(E) : x))));
  }

  run(): SsaResult {
    this.cfg();
    this.reaching();
    // return values: a ret reads the return register when a real definition reaches it
    let returnsValue = this.opts.returnsValue;
    if (returnsValue === undefined) {
      returnsValue = false;
      this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
        if (s.k !== 'ret') return;
        if (this.rdAt(bi, si, this.opts.retReg).some((id) => this.defs[id]!.kind === 'set')) returnsValue = true;
      }));
      // a tail call to a function that returns something returns it too
      for (const b of this.blocks) for (const s of b.stmts) if (s.k === 'tail' && s.e.k === 'call' && s.e.w > 0) returnsValue = true;
    }
    if (returnsValue) {
      this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
        if (s.k !== 'ret') return;
        const defs = this.rdAt(bi, si, this.opts.retReg);
        let w = 0;
        for (const id of defs) { const st = this.setStmt(id); if (st && st.w > w) w = st.w; }
        b.stmts[si] = { ...s, e: { k: 'loc', loc: this.opts.retReg, w: w || 8, defs } };
        this.retW = Math.max(this.retW, w);
      }));
    }
    let folded = 0, removed = 0;
    for (let round = 0; round < 12; round++) {
      let changed = false;
      const uses = this.uses();
      // constant and address propagation (multiple uses)
      for (const [id, us] of uses) {
        const s = this.setStmt(id);
        if (!s || s.loc === 'flags') continue;
        const E = s.e;
        const cheap = E.k === 'const' || E.k === 'addr' || E.k === 'saddr';
        const copy = E.k === 'loc' && E.loc !== 'flags';
        if (cheap && us.length >= 1 && !us.every((u) => u.r.defs?.length === 1)) {
          // constants reach some uses alone (before a loop redefines the variable): put them there
          const only = us.filter((u) => u.r.defs?.length === 1);
          if (only.length) { for (const u of new Map(only.map((x) => [x.bi * 1e6 + x.si, x])).values()) this.substitute(u.bi, u.si, id, s.loc, E); folded++; changed = true; }
          continue;
        }
        if ((!cheap && !copy) || us.length < 2 || !us.every((u) => u.r.defs?.length === 1)) continue;
        if (copy && !us.every((u) => this.canMove(id, u.bi, u.si, true)) && !this.stableParam(E as Read)) continue;
        for (const u of new Map(us.map((x) => [x.bi * 1e6 + x.si, x])).values()) this.substitute(u.bi, u.si, id, s.loc, E);
        s.dead = true; folded++; changed = true;
      }
      if (changed) { continue; }
      // single use folding in program order
      const fresh = this.uses();
      const useLoc = new Map<number, { bi: number; si: number; r: Read }[]>(fresh);
      for (const bi of this.rpo) {
        const b = this.blocks[bi]!;
        for (let si = 0; si < b.stmts.length; si++) {
          const s = b.stmts[si]!;
          if (s.k !== 'set' || s.dead) continue;
          const id = this.defAt[bi]![si]!.find((x) => this.defs[x]!.kind === 'set');
          if (id === undefined) continue;
          const us = useLoc.get(id) ?? [];
          if (us.length === 1 && us[0]!.r.defs?.length === 1) {
            const u = us[0]!;
            if (this.canMove(id, u.bi, u.si, false)) {
              const E = s.e;
              this.substitute(u.bi, u.si, id, s.loc, E);
              s.dead = true;
              folded++;
              changed = true;
              // uses inside E now live at the use site
              for (const r of readsOf(E)) for (const d of r.defs ?? []) {
                const l = useLoc.get(d);
                if (l) for (const x of l) if (x.bi === bi && x.si === si) { x.bi = u.bi; x.si = u.si; }
              }
            }
          } else if (us.length > 1 && s.loc === 'flags' && us.every((u) => u.r.defs?.length === 1) && us.every((u) => this.canMove(id, u.bi, u.si, true))) {
            // flags read by several conditions (cmp; jl; je): copy the compare into each
            for (const u of us) this.substitute(u.bi, u.si, id, s.loc, s.e);
            s.dead = true; folded++; changed = true;
            break;
          }
        }
      }
      // dead code elimination
      for (let again = true, g = 0; again && g < 50; g++) {
        again = false;
        const u2 = this.uses();
        this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
          if (s.k !== 'set' || s.dead) return;
          const id = this.defAt[bi]![si]!.find((x) => this.defs[x]!.kind === 'set');
          if (id === undefined || (u2.get(id)?.length ?? 0) > 0) return;
          if (hasCall(s.e)) {
            // keep the call for its side effects, without the dead computation around it
            let e: Expr = s.e;
            if (e.k !== 'call') { const calls: Expr[] = []; outerCalls(e, calls); if (calls.length === 1) e = calls[0]!; }
            b.stmts[si] = { k: 'expr', e, at: s.at, ...(s.clob ? { clob: [...s.clob, s.loc] } : {}) };
            this.defAt[bi]![si] = this.defAt[bi]![si]!.filter((x) => x !== id); again = true; removed++; return;
          }
          if (s.e.k === 'raw' && s.e.text.startsWith('__asm(')) { b.stmts[si] = { k: 'asm', text: s.e.text.slice(7, -2), at: s.at }; again = true; removed++; return; }
          s.dead = true; again = true; removed++; changed = true;
        }));
      }
      if (!changed) break;
    }
    this.flagsToBool();
    // drop dead statements and simplify what is left
    for (const b of this.blocks) {
      b.stmts = b.stmts.filter((s) => !(s.k === 'set' && s.dead)).map((s) => mapStmt(s, (e) => simplify(e)));
    }
    // register parameters: argument registers read while still holding their entry value
    let last = -1;
    const argRegs = this.opts.argRegs ?? [];
    for (const b of this.blocks) for (const st of b.stmts) for (const e of stmtExprs(st)) for (const r of readsOf(e)) {
      const i = argRegs.indexOf(r.loc);
      if (i > last && (r.defs ?? []).some((d) => this.defs[d]!.kind === 'entry')) last = i;
    }
    for (const r of this.params) last = Math.max(last, argRegs.indexOf(r));
    this.params = argRegs.slice(0, last + 1);
    const retW = this.retW;
    const vars = this.name();
    return { vars, returnsValue, folded, removed, params: this.params, retW };
  }

  /** a read of an incoming parameter register that is never reassigned: as a C variable it keeps its value */
  private stableParam(r: Read): boolean {
    if (!this.params.includes(r.loc)) return false;
    const ent = this.entryDef.get(r.loc);
    if (ent === undefined || r.defs?.length !== 1 || r.defs[0] !== ent) return false;
    for (const b of this.blocks) for (const s of b.stmts) {
      if (s.k === 'set' && s.dead) continue;
      for (const e of stmtExprs(s)) for (const q of readsOf(e)) if (q.loc === r.loc && q.defs?.includes(ent) && q.defs.length > 1) return false;
    }
    return true;
  }

  /** flags that could not be folded into their branch become a boolean computed where they are set.
   *  Works on webs: flags set on several paths (each case does "test r, r") and read once at the join
   *  ("cmovns") become one boolean variable assigned on every path. */
  private flagsToBool(): void {
    const uses = this.uses();
    const done = new Set<number>();
    const pending: { D: number[]; codes: string[]; tag: string }[] = [];
    this.blocks.forEach((b, bi) => b.stmts.forEach((s, si) => {
      if (s.k !== 'set' || s.dead || s.loc !== 'flags') return;
      const id0 = this.defAt[bi]![si]!.find((x) => this.defs[x]!.kind === 'set');
      if (id0 === undefined || done.has(id0)) return;
      // the web: every def that shares a use with id0, transitively
      const D = new Set<number>([id0]);
      const U = new Map<string, { bi: number; si: number; r: Read }>();
      const queue = [id0];
      let ok = true;
      while (queue.length && ok) {
        const d = queue.pop()!;
        if (!this.setStmt(d) || this.setStmt(d)!.loc !== 'flags') { ok = false; break; }
        for (const u of uses.get(d) ?? []) {
          U.set(`${u.bi}:${u.si}:${(u.r.defs ?? []).join(',')}`, u);
          for (const x of u.r.defs ?? []) if (!D.has(x)) { D.add(x); queue.push(x); if (D.size > 64) ok = false; }
        }
      }
      for (const d of D) done.add(d);
      if (!ok || !U.size) return;
      const inWeb = (x: Expr) => x.k === 'loc' && x.loc === 'flags' && !!x.defs?.length && x.defs.every((d) => D.has(d));
      const touches = (x: Expr) => x.k === 'loc' && !!x.defs?.some((d) => D.has(d));
      // every use must be a condition code applied to these flags
      const codes = new Set<string>();
      const stmts = new Map<string, { bi: number; si: number }>();
      for (const u of U.values()) stmts.set(`${u.bi}:${u.si}`, u);
      for (const u of stmts.values()) for (const e of stmtExprs(this.blocks[u.bi]!.stmts[u.si]!)) {
        let inCc = 0, all = 0;
        mapExpr(e, (x) => {
          if (x.k === 'cc' && touches(x.f)) { if (!inWeb(x.f)) ok = false; inCc++; codes.add(x.cc); }
          if (touches(x)) all++;
          return x;
        });
        if (all !== inCc) ok = false;
      }
      if (!ok || !codes.size || codes.size > 4) return;
      const tag = `__fu${pending.length}`;
      for (const u of stmts.values()) (this.blocks[u.bi]!.stmts[u.si]! as unknown as Record<string, boolean>)[tag] = true;
      pending.push({ D: [...D], codes: [...codes], tag });
    }));
    // apply: each condition code gets its own boolean, assigned where the flags were set
    let fresh = 0;
    for (const { D, codes, tag } of pending) {
      const newIds = new Map<string, Map<number, number>>(); // code -> flags def -> boolean def
      codes.forEach((code, ci) => {
        const loc = ci === 0 ? 'flags' : `flags_${code}_${fresh++}`;
        const m = new Map<number, number>();
        for (const d of D) {
          const def = this.defs[d]!;
          const blk = this.blocks[def.bi]!;
          const st = blk.stmts.find((x) => x.k === 'set' && (x as { def?: number }).def === d) as (Stmt & { k: 'set' }) | undefined;
          if (!st) return;
          const orig = (st as { orig?: Expr }).orig ?? st.e;
          const e = simplify({ k: 'cc', cc: code, f: orig });
          if (ci === 0) {
            const idx = blk.stmts.indexOf(st);
            blk.stmts[idx] = { ...st, w: 1, e, orig } as Stmt;
            const info = this.defInfo.get(d); if (info) info.w = 1;
            m.set(d, d);
          } else {
            const id = this.defs.length;
            this.defs.push({ id, loc, bi: def.bi, si: def.si, kind: 'set' });
            const idx = blk.stmts.findIndex((x) => x.k === 'set' && (x as { def?: number }).def === d);
            blk.stmts.splice(idx + 1, 0, { k: 'set', loc, w: 1, e, at: st.at, def: id } as Stmt);
            this.defInfo.set(id, { at: st.at, k: 'set', w: 1 });
            m.set(d, id);
          }
        }
        newIds.set(code, m);
      });
      const Dset = new Set(D);
      for (const blk of this.blocks) blk.stmts = blk.stmts.map((st) => {
        if (!(st as unknown as Record<string, boolean>)[tag]) return st;
        const r = mapStmt(st, (e) => mapExpr(e, (x) => {
          if (x.k !== 'cc' || x.f.k !== 'loc' || !x.f.defs?.every((d) => Dset.has(d))) return x;
          const m = newIds.get(x.cc)!;
          const loc = codes.indexOf(x.cc) === 0 ? 'flags' : this.defs[m.get(x.f.defs[0]!)!]!.loc;
          return { ...x.f, loc, w: 1, defs: x.f.defs.map((d) => m.get(d)!) };
        }));
        return r;
      });
    }
    for (const b of this.blocks) for (const st of b.stmts) {
      delete (st as { orig?: Expr }).orig;
      for (let k = 0; k < pending.length; k++) delete (st as unknown as Record<string, boolean>)[`__fu${k}`];
    }
  }

  /** out of SSA: def-use webs become variables */
  private name(): SsaResult['vars'] {
    const parent = new Map<number, number>();
    const find = (x: number): number => { let r = x; while (parent.has(r) && parent.get(r) !== r) r = parent.get(r)!; let y = x; while (parent.get(y) !== undefined && parent.get(y) !== r) { const nx = parent.get(y)!; parent.set(y, r); y = nx; } return r; };
    const unite = (a: number, b: number) => { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(rb, ra); };
    const liveDefs = new Set<number>();
    for (const b of this.blocks) for (const s of b.stmts) {
      for (const e of stmtExprs(s)) for (const r of readsOf(e)) { const ds = r.defs ?? []; for (const d of ds) { liveDefs.add(d); if (!parent.has(d)) parent.set(d, d); } for (let i = 1; i < ds.length; i++) unite(ds[0]!, ds[i]!); }
    }
    const webs = new Map<number, number[]>();
    // also every live set statement
    this.blocks.forEach((b, bi) => b.stmts.forEach((s) => { void s; void bi; }));
    const setIds = new Map<Stmt, number>();
    this.blocks.forEach((b, bi) => {
      const orig = this.defAt[bi]!;
      void orig;
      for (const s of b.stmts) if (s.k === 'set') {
        // find its def id: the def whose statement object is this one
        const id = this.defIdOf(s);
        if (id !== undefined) { setIds.set(s, id); if (!parent.has(id)) parent.set(id, id); liveDefs.add(id); }
      }
    });
    for (const d of liveDefs) { const r = find(d); const l = webs.get(r); if (l) l.push(d); else webs.set(r, [d]); }
    // widest read per web: a variable only ever read as 32 bits is a 32 bit variable
    const readW = new Map<number, number>();
    for (const b of this.blocks) for (const s of b.stmts) for (const e of stmtExprs(s)) for (const r of readsOf(e)) {
      if (!r.defs?.length || r.w <= 0) continue;
      const root = find(r.defs[0]!);
      readW.set(root, Math.max(readW.get(root) ?? 0, r.w));
    }
    const vars: SsaResult['vars'] = new Map();
    const webName = new Map<number, string>();
    // order webs by first definition address
    const firstAt = (ids: number[]): number => {
      let m = Infinity;
      for (const id of ids) { const d = this.defs[id]!; if (d.kind === 'entry') return -1; const s = this.defStmtAt(id); if (s && s.at < m) m = s.at; }
      return m;
    };
    let vn = 0;
    const sorted = [...webs.entries()].sort((a, b) => firstAt(a[1]) - firstAt(b[1]));
    for (const [root, ids] of sorted) {
      let name: string | undefined;
      let kind: 'param' | 'local' | 'reg' | 'undef' = 'local';
      const entry = ids.map((i) => this.defs[i]!).find((d) => d.kind === 'entry');
      if (entry) {
        const pi = this.params.indexOf(entry.loc);
        if (pi >= 0) { name = 'a' + (pi + 1); kind = 'param'; }
        else if (ids.every((i) => this.defs[i]!.kind === 'entry')) { name = entry.loc === 'flags' ? '__flags' : entry.loc; kind = 'reg'; }
      }
      if (!name && ids.every((i) => this.defs[i]!.kind === 'clob')) { name = '__undef_' + this.defs[ids[0]!]!.loc; kind = 'undef'; }
      if (!name) { name = 'v' + ++vn; kind = 'local'; }
      webName.set(root, name);
      let w = 0;
      for (const id of ids) { const s = this.defStmtAt(id); if (s && s.k === 'set' && s.w > w) w = s.w; }
      const prev = vars.get(name);
      const rw = readW.get(root);
      // a definition of unknown width (a call to a function without a prototype) takes the width it is read at
      if (rw && kind === 'local') w = w > 0 ? Math.min(w, rw) : rw;
      vars.set(name, { w: Math.max(w, prev?.w ?? 0), kind, firstAt: firstAt(ids) });
    }
    const nameOf = (ids: number[] | undefined): string | undefined => (ids && ids.length ? webName.get(find(ids[0]!)) : undefined);
    // rewrite
    for (const b of this.blocks) {
      b.stmts = b.stmts.map((s) => {
        let t = mapStmt(s, (e) => mapExpr(e, (x) => {
          if (x.k !== 'loc') return x;
          const n = nameOf(x.defs) ?? x.loc;
          const v = vars.get(n);
          if (v && v.w === 0 && x.w > 0) v.w = x.w;
          return { k: 'var', name: n, w: x.w };
        }));
        if (t.k === 'set') {
          const id = setIds.get(s);
          const n = id !== undefined ? webName.get(find(id)) : undefined;
          t = { ...t, loc: n ?? t.loc };
        }
        return t;
      }).filter((s) => !(s.k === 'set' && s.e.k === 'var' && s.e.name === s.loc));
    }
    for (const v of vars.values()) if (v.w === 0) v.w = 8;
    return vars;
  }

  private defIdOf(s: Stmt): number | undefined { return s.k === 'set' ? (s as { def?: number }).def : undefined; }

  private defStmtAt(id: number): { at: number; k: string; w: number } | undefined {
    const d = this.defs[id]!;
    if (d.kind === 'entry') return undefined;
    return this.defInfo.get(id);
  }
  private defInfo = new Map<number, { at: number; k: string; w: number }>();
}

function union(a: number[], b: number[]): number[] {
  if (a === b) return a;
  const s = new Set(a);
  let added = false;
  for (const x of b) if (!s.has(x)) { s.add(x); added = true; }
  return added ? [...s].sort((x, y) => x - y) : a;
}

function sameMap(a: Map<string, number[]>, b: Map<string, number[]>): boolean {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) { const w = b.get(k); if (!w || w.length !== v.length || !v.every((x, i) => x === w[i])) return false; }
  return true;
}

function cloneExpr(e: Expr): Expr { return mapExpr(e, (x) => x); }

function outerCalls(e: Expr, out: Expr[]): void {
  if (e.k === 'call') { out.push(e); return; }
  switch (e.k) {
    case 'load': outerCalls(e.addr, out); break;
    case 'bin': case 'cmp': case 'land': case 'lor': case 'flags': outerCalls(e.a, out); outerCalls(e.b, out); break;
    case 'un': case 'cast': case 'lnot': outerCalls(e.a, out); break;
    case 'tern': outerCalls(e.c, out); outerCalls(e.a, out); outerCalls(e.b, out); break;
    case 'cc': outerCalls(e.f, out); break;
    default: break;
  }
}
