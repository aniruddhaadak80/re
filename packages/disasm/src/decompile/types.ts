// Basic type propagation for decompiled variables: integer widths from definitions, pointers
// from dereferences, char * from string literals and known library prototypes, and copies
// carry types both ways. Deliberately small: it never invents struct layouts.
import { protoOf, isPointerType, isStringType } from './protos.js';
import { isBool, type Expr, type Stmt } from './ir.js';

export interface VType {
  /** integer width in bytes when not a pointer */
  w: number;
  /** pointer: 'char' for strings, 'byte' for raw byte offsets, or the element width */
  ptr?: 'char' | 'byte' | number | 'void';
  unsigned?: boolean;
  /** only ever holds the result of a comparison */
  bool?: boolean;
}

export function intName(w: number, unsigned = false): string {
  const b = w === 1 ? 8 : w === 2 ? 16 : w === 4 ? 32 : 64;
  return `${unsigned ? 'u' : ''}int${b}_t`;
}

export function typeName(t: VType | undefined): string {
  if (!t) return 'int64_t';
  if (t.bool) return 'bool';
  if (t.ptr === 'char') return 'char *';
  if (t.ptr === 'byte') return 'uint8_t *';
  if (t.ptr === 'void') return 'void *';
  if (typeof t.ptr === 'number') return intName(t.ptr) + ' *';
  return intName(t.w, t.unsigned);
}

interface Evidence { str: number; derefW: Set<number>; offsets: boolean; ptrHint: boolean; arith?: boolean; boolDefs?: number; otherDefs?: number }

/** decompose an address expression into base + index * scale + offset */
export function splitAddr(e: Expr): { base?: Expr; index?: Expr; scale: number; off: number } {
  let off = 0, base: Expr | undefined, index: Expr | undefined, scale = 1;
  const terms: Expr[] = [];
  const walk = (x: Expr, sign: number) => {
    if (x.k === 'bin' && x.op === '+') { walk(x.a, sign); walk(x.b, sign); return; }
    if (x.k === 'bin' && x.op === '-' && x.b.k === 'const') { walk(x.a, sign); off -= sign * x.b.v; return; }
    if (x.k === 'const') { off += sign * x.v; return; }
    terms.push(x);
  };
  walk(e, 1);
  for (const t of terms) {
    if (!index && t.k === 'bin' && (t.op === '*' || t.op === '<<') && t.b.k === 'const' && base) { index = t.a; scale = t.op === '*' ? t.b.v : 2 ** t.b.v; continue; }
    if (!base) { base = t; continue; }
    if (!index) { index = t; scale = 1; continue; }
    return { scale: 1, off: 0, base: e };
  }
  if (base && base.k === 'bin' && (base.op === '*' || base.op === '<<') && base.b.k === 'const' && !index) { index = base.a; scale = base.op === '*' ? base.b.v : 2 ** base.b.v; base = undefined; }
  return { ...(base ? { base } : {}), ...(index ? { index } : {}), scale, off };
}

export function inferTypes(stmtsAll: Stmt[], vars: Map<string, { w: number; kind: string }>, slots: Map<number, number>, slotName: (off: number) => string): Map<string, VType> {
  const ev = new Map<string, Evidence>();
  const E = (n: string): Evidence => { let e = ev.get(n); if (!e) { e = { str: 0, derefW: new Set(), offsets: false, ptrHint: false }; ev.set(n, e); } return e; };
  const nameOf = (x: Expr): string | undefined => (x.k === 'var' ? x.name : x.k === 'slot' ? slotName(x.off) : undefined);
  const copies: [string, string][] = [];
  const noteDeref = (addr: Expr, w: number) => {
    const s = splitAddr(addr);
    const bn = s.base ? nameOf(s.base) : undefined;
    if (!bn) return;
    const e = E(bn);
    e.derefW.add(w);
    if (s.off !== 0 || (s.index && s.scale !== w)) e.offsets = true;
  };
  const scanAddr = (a: Expr): void => {
    const sp = splitAddr(a);
    if (sp.index) scan(sp.index);
    if (sp.base && sp.base.k !== 'var' && sp.base.k !== 'slot') scan(sp.base);
  };
  const scan = (x: Expr): void => {
    switch (x.k) {
      case 'load': noteDeref(x.addr, x.w); scanAddr(x.addr); return;
      case 'bin': {
        if (x.op === '+' || x.op === '-') for (const o of [x.a, x.b]) { const n = nameOf(o); if (n) E(n).arith = true; }
        scan(x.a); scan(x.b); return;
      }
      case 'call': {
        const p = protoOf(x.name);
        if (p) x.args.forEach((a, i) => {
          const n = nameOf(a); const pt = p.params[i];
          if (!n || !pt) return;
          if (isStringType(pt)) E(n).str++;
          else if (isPointerType(pt)) E(n).ptrHint = true;
        });
        // printf style format strings type the variadic arguments
        if (p?.variadic) {
          const fi = p.params.findIndex((t) => t === 'const char *' && true) ;
          const fmtIdx = p.params.length - 1;
          const f = x.args[fmtIdx];
          if (fi >= 0 && f && f.k === 'addr' && f.str !== undefined) {
            const convs = [...f.str.matchAll(/%[-+ #0]*(?:\*|\d+)?(?:\.(?:\*|\d+))?(hh|h|ll|l|z|j|t|L)?([diouxXeEfgGcspn%])/g)].filter((m) => m[2] !== '%');
            convs.forEach((m, i) => {
              const a = x.args[fmtIdx + 1 + i];
              const n = a ? nameOf(a) : undefined;
              if (!n) return;
              if (m[2] === 's') E(n).str++;
              else if (m[2] === 'p') E(n).ptrHint = true;
            });
          }
        }
        scan(x.fn); for (const a of x.args) scan(a); return;
      }
      default: for (const c of children(x)) scan(c);
    }
  };
  for (const s of stmtsAll) {
    switch (s.k) {
      case 'set': case 'setv': {
        const dn = s.k === 'set' ? s.loc : slotName(s.off);
        scan(s.e);
        if (isBool(s.e)) E(dn).boolDefs = (E(dn).boolDefs ?? 0) + 1; else E(dn).otherDefs = (E(dn).otherDefs ?? 0) + 1;
        if (s.e.k === 'addr' && s.e.str !== undefined) E(dn).str++;
        else if (s.e.k === 'addr' || s.e.k === 'saddr') E(dn).ptrHint = true;
        else if (s.e.k === 'call') { const p = protoOf(s.e.name); if (p && isStringType(p.ret)) E(dn).str++; else if (p && isPointerType(p.ret)) E(dn).ptrHint = true; }
        const sn = nameOf(s.e);
        if (sn) copies.push([dn, sn]);
        break;
      }
      case 'store': noteDeref(s.addr, s.w); scanAddr(s.addr); scan(s.e); break;
      default: for (const x of exprsOf(s)) scan(x);
    }
  }
  const out = new Map<string, VType>();
  const decide = (n: string, w: number): VType => {
    const e = ev.get(n);
    if (e && w === 1 && (e.boolDefs ?? 0) > 0 && !e.otherDefs) return { w, bool: true };
    if (!e || w < 8) return { w };
    if (e.str > 0 && ([...e.derefW].every((x) => x === 1))) return { w, ptr: 'char' };
    if (e.derefW.size) {
      if (e.derefW.size === 1 && !e.offsets && !e.arith) { const pw = [...e.derefW][0]!; return { w, ptr: pw === 1 ? 'byte' : pw }; }
      return { w, ptr: 'byte' };
    }
    if (e.str > 0) return { w, ptr: 'char' };
    if (e.ptrHint) return { w, ptr: 'void' };
    return { w };
  };
  for (const [n, v] of vars) out.set(n, decide(n, v.w));
  for (const [off, w] of slots) out.set(slotName(off), decide(slotName(off), w));
  // copies share pointer-ness (a few rounds)
  for (let r = 0; r < 4; r++) {
    let ch = false;
    for (const [a, b] of copies) {
      const ta = out.get(a), tb = out.get(b);
      if (!ta || !tb) continue;
      if (ta.ptr && !tb.ptr && tb.w === 8) { out.set(b, { ...tb, ptr: ta.ptr }); ch = true; }
      else if (tb.ptr && !ta.ptr && ta.w === 8) { out.set(a, { ...ta, ptr: tb.ptr }); ch = true; }
    }
    if (!ch) break;
  }
  return out;
}

function exprsOf(s: Stmt): Expr[] {
  switch (s.k) {
    case 'expr': case 'tail': case 'ijmp': case 'switch': return [s.e];
    case 'ret': return s.e ? [s.e] : [];
    case 'br': return [s.c];
    default: return [];
  }
}

function children(x: Expr): Expr[] {
  switch (x.k) {
    case 'load': return [x.addr];
    case 'bin': case 'cmp': case 'land': case 'lor': return [x.a, x.b];
    case 'flags': return [x.a, x.b, ...(x.pre ? [x.pre] : []), ...(x.cf ? [x.cf] : []), ...(x.of ? [x.of] : [])];
    case 'un': case 'cast': case 'lnot': return [x.a];
    case 'tern': return [x.c, x.a, x.b];
    case 'call': return [x.fn, ...x.args];
    case 'cc': return [x.f];
    default: return [];
  }
}
