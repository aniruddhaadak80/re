// Expression IR for the decompiler: a small typed tree that both lifters (x86-64, AArch64)
// produce, the SSA-lite pass rewrites and the C printer renders. Values are integers of a
// given byte width; constants are stored as signed JS numbers and folded with BigInt.

export type BinOp = '+' | '-' | '*' | '/' | '/u' | '%' | '%u' | '&' | '|' | '^' | '<<' | '>>' | '>>u';
export type CmpOp = '==' | '!=' | '<' | '<=' | '>' | '>=' | '<u' | '<=u' | '>u' | '>=u';

export interface Read {
  k: 'loc';
  /** canonical register name or 'flags' */
  loc: string;
  /** width read in bytes */
  w: number;
  /** reaching definitions (filled by the SSA-lite pass) */
  defs?: number[];
}

export type Expr =
  | { k: 'const'; v: number; w: number }
  | Read
  /** a variable after naming (register web, parameter or stack slot) */
  | { k: 'var'; name: string; w: number }
  /** a stack slot value, by offset from the stack pointer at entry */
  | { k: 'slot'; off: number; w: number }
  /** the address of a stack slot */
  | { k: 'saddr'; off: number }
  /** an address in the image: a string literal, a symbol, or a plain address */
  | { k: 'addr'; a: number; name?: string; str?: string; func?: boolean }
  | { k: 'load'; addr: Expr; w: number; signed?: boolean }
  | { k: 'bin'; op: BinOp; a: Expr; b: Expr; w: number }
  | { k: 'un'; op: '-' | '~'; a: Expr; w: number }
  /** zero or sign extension, or truncation, to w bytes */
  | { k: 'cast'; a: Expr; w: number; signed: boolean }
  | { k: 'cmp'; op: CmpOp; a: Expr; b: Expr }
  | { k: 'lnot'; a: Expr }
  | { k: 'land' | 'lor'; a: Expr; b: Expr }
  | { k: 'tern'; c: Expr; a: Expr; b: Expr; w: number }
  | { k: 'call'; fn: Expr; name?: string; args: Expr[]; at: number; w: number; note?: string }
  /** processor flags as set by a compare (cmp), a bit test (test) or an arithmetic result (res) */
  | {
    k: 'flags'; kind: 'cmp' | 'test' | 'res' | 'cmn' | 'opaque'; a: Expr; b: Expr; w: number;
    /** floating point compare (ucomisd, fcmp): carry style conditions mean less than */
    fp?: boolean;
    /** AArch64 ccmp/ccmn: when `pre` is false the flags are the constant `nzcv` instead */
    pre?: Expr; nzcv?: number;
    /** x86 carry out (CF) as a condition, when the instruction's carry is known (add: unsigned wrap; neg: operand != 0) */
    cf?: Expr;
    /** x86 signed overflow (OF) as a condition, when known (add, neg) */
    of?: Expr;
  }
  /** a condition code applied to flags: eq ne lt le gt ge b be a ae s ns (and anything else raw) */
  | { k: 'cc'; cc: string; f: Expr }
  | { k: 'raw'; text: string; w: number };

export type Stmt =
  /** register (or flags) definition; a call's clobbers are listed so the SSA pass can kill them */
  | { k: 'set'; loc: string; w: number; e: Expr; at: number; clob?: string[]; dead?: boolean }
  /** write to a stack slot (a local variable) */
  | { k: 'setv'; off: number; w: number; e: Expr; at: number }
  | { k: 'store'; addr: Expr; w: number; e: Expr; at: number }
  /** expression evaluated for its side effects (a call whose result is unused) */
  | { k: 'expr'; e: Expr; at: number; clob?: string[] }
  | { k: 'ret'; e?: Expr; at: number }
  /** conditional branch terminator: taken when c is true */
  | { k: 'br'; c: Expr; at: number }
  | { k: 'switch'; e: Expr; at: number }
  | { k: 'ijmp'; e: Expr; at: number }
  | { k: 'tail'; e: Expr; at: number }
  | { k: 'trap'; text: string; at: number }
  | { k: 'asm'; text: string; at: number; reads?: Read[] };

export const C = (v: number, w = 8): Expr => ({ k: 'const', v, w });

const MASK = (w: number) => (1n << BigInt(w * 8)) - 1n;

/** normalize a BigInt to a signed w byte value, as a JS number when exact */
function norm(v: bigint, w: number): number | undefined {
  const m = v & MASK(w);
  const s = m >= 1n << BigInt(w * 8 - 1) ? m - (1n << BigInt(w * 8)) : m;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : undefined;
}

export function widthOf(e: Expr): number {
  switch (e.k) {
    case 'const': case 'loc': case 'var': case 'slot': case 'load': case 'bin': case 'un': case 'cast': case 'tern': case 'raw': return e.w;
    case 'call': return e.w || 8;
    case 'saddr': case 'addr': return 8;
    case 'cmp': case 'lnot': case 'land': case 'lor': case 'cc': return 1;
    case 'flags': return e.w;
  }
}

export function isBool(e: Expr): boolean { return e.k === 'cmp' || e.k === 'lnot' || e.k === 'land' || e.k === 'lor' || e.k === 'cc'; }

const NEG_CMP: Record<CmpOp, CmpOp> = { '==': '!=', '!=': '==', '<': '>=', '>=': '<', '>': '<=', '<=': '>', '<u': '>=u', '>=u': '<u', '>u': '<=u', '<=u': '>u' };
const SWAP_CMP: Record<CmpOp, CmpOp> = { '==': '==', '!=': '!=', '<': '>', '>': '<', '<=': '>=', '>=': '<=', '<u': '>u', '>u': '<u', '<=u': '>=u', '>=u': '<=u' };

export function negate(e: Expr): Expr {
  if (e.k === 'cmp') return { k: 'cmp', op: NEG_CMP[e.op], a: e.a, b: e.b };
  if (e.k === 'lnot') return isBool(e.a) ? e.a : { k: 'cmp', op: '!=', a: e.a, b: C(0, widthOf(e.a)) };
  if (e.k === 'land') return { k: 'lor', a: negate(e.a), b: negate(e.b) };
  if (e.k === 'lor') return { k: 'land', a: negate(e.a), b: negate(e.b) };
  if (e.k === 'const') return C(e.v === 0 ? 1 : 0, 1);
  return { k: 'lnot', a: e };
}

export function equal(a: Expr, b: Expr): boolean {
  if (a.k !== b.k) return false;
  switch (a.k) {
    // widths matter: eax and rax are different values of one register
    case 'const': return a.v === (b as typeof a).v && widthOf(a) === widthOf(b);
    case 'loc': { const x = b as typeof a; return a.loc === x.loc && a.w === x.w && sameDefs(a.defs, x.defs); }
    case 'var': return a.name === (b as typeof a).name && a.w === (b as typeof a).w;
    case 'slot': return a.off === (b as typeof a).off && a.w === (b as typeof a).w;
    case 'saddr': return a.off === (b as typeof a).off;
    case 'addr': return a.a === (b as typeof a).a;
    case 'load': { const x = b as typeof a; return a.w === x.w && equal(a.addr, x.addr); }
    case 'bin': { const x = b as typeof a; return a.op === x.op && a.w === x.w && equal(a.a, x.a) && equal(a.b, x.b); }
    case 'un': { const x = b as typeof a; return a.op === x.op && a.w === x.w && equal(a.a, x.a); }
    case 'cast': { const x = b as typeof a; return a.w === x.w && a.signed === x.signed && equal(a.a, x.a); }
    case 'cmp': { const x = b as typeof a; return a.op === x.op && equal(a.a, x.a) && equal(a.b, x.b); }
    case 'lnot': return equal(a.a, (b as typeof a).a);
    case 'land': case 'lor': { const x = b as typeof a; return equal(a.a, x.a) && equal(a.b, x.b); }
    case 'raw': return a.text === (b as typeof a).text;
    default: return false;
  }
}

function sameDefs(a?: number[], b?: number[]): boolean {
  if (!a || !b) return a === b;
  if (a.length !== b.length) return false;
  const s = new Set(a);
  return b.every((x) => s.has(x));
}

/** visit every node (pre-order) */
export function visit(e: Expr, f: (x: Expr) => void): void {
  f(e);
  switch (e.k) {
    case 'load': visit(e.addr, f); break;
    case 'bin': case 'cmp': case 'land': case 'lor': visit(e.a, f); visit(e.b, f); break;
    case 'un': case 'cast': case 'lnot': visit(e.a, f); break;
    case 'tern': visit(e.c, f); visit(e.a, f); visit(e.b, f); break;
    case 'call': visit(e.fn, f); for (const a of e.args) visit(a, f); break;
    case 'flags': visit(e.a, f); visit(e.b, f); if (e.pre) visit(e.pre, f); if (e.cf) visit(e.cf, f); if (e.of) visit(e.of, f); break;
    case 'cc': visit(e.f, f); break;
    default: break;
  }
}

/** rebuild with children mapped (post-order) */
export function mapExpr(e: Expr, f: (x: Expr) => Expr): Expr {
  let n: Expr;
  switch (e.k) {
    case 'load': n = { ...e, addr: mapExpr(e.addr, f) }; break;
    case 'bin': n = { ...e, a: mapExpr(e.a, f), b: mapExpr(e.b, f) }; break;
    case 'cmp': n = { ...e, a: mapExpr(e.a, f), b: mapExpr(e.b, f) }; break;
    case 'land': case 'lor': n = { ...e, a: mapExpr(e.a, f), b: mapExpr(e.b, f) }; break;
    case 'un': n = { ...e, a: mapExpr(e.a, f) }; break;
    case 'cast': n = { ...e, a: mapExpr(e.a, f) }; break;
    case 'lnot': n = { ...e, a: mapExpr(e.a, f) }; break;
    case 'tern': n = { ...e, c: mapExpr(e.c, f), a: mapExpr(e.a, f), b: mapExpr(e.b, f) }; break;
    case 'call': n = { ...e, fn: mapExpr(e.fn, f), args: e.args.map((a) => mapExpr(a, f)) }; break;
    case 'flags': n = { ...e, a: mapExpr(e.a, f), b: mapExpr(e.b, f), ...(e.pre ? { pre: mapExpr(e.pre, f) } : {}), ...(e.cf ? { cf: mapExpr(e.cf, f) } : {}), ...(e.of ? { of: mapExpr(e.of, f) } : {}) }; break;
    case 'cc': n = { ...e, f: mapExpr(e.f, f) }; break;
    default: n = { ...e } as Expr;
  }
  return f(n);
}

export function size(e: Expr): number { let n = 0; visit(e, () => n++); return n; }

export function hasCall(e: Expr): boolean { let f = false; visit(e, (x) => { if (x.k === 'call') f = true; }); return f; }
/** reads memory (a load, or a stack slot) */
export function hasMem(e: Expr): boolean { let f = false; visit(e, (x) => { if (x.k === 'load' || x.k === 'slot' || x.k === 'raw') f = true; }); return f; }

export function readsOf(e: Expr): Read[] { const out: Read[] = []; visit(e, (x) => { if (x.k === 'loc') out.push(x); }); return out; }

export function stmtExprs(s: Stmt): Expr[] {
  switch (s.k) {
    case 'set': case 'setv': case 'expr': case 'tail': case 'ijmp': case 'switch': return [s.e];
    case 'store': return [s.addr, s.e];
    case 'ret': return s.e ? [s.e] : [];
    case 'br': return [s.c];
    case 'asm': return s.reads ?? [];
    default: return [];
  }
}

export function mapStmt(s: Stmt, f: (e: Expr) => Expr): Stmt {
  switch (s.k) {
    case 'set': case 'setv': case 'expr': case 'tail': case 'ijmp': case 'switch': return { ...s, e: f(s.e) } as Stmt;
    case 'store': return { ...s, addr: f(s.addr), e: f(s.e) };
    case 'ret': return s.e ? { ...s, e: f(s.e) } : s;
    case 'br': return { ...s, c: f(s.c) };
    default: return s;
  }
}

// ----- condition codes -----

/** turn a condition code over flags into a comparison */
/** a condition code over constant NZCV flags (AArch64 ccmp fallback value) */
function ccConst(cc: string, nzcv: number): boolean | undefined {
  const N = !!(nzcv & 8), Z = !!(nzcv & 4), Cf = !!(nzcv & 2), V = !!(nzcv & 1);
  switch (cc) {
    case 'eq': return Z; case 'ne': return !Z; case 'b': return !Cf; case 'ae': return Cf; case 's': return N; case 'ns': return !N;
    case 'a': return Cf && !Z; case 'be': return !Cf || Z; case 'ge': return N === V; case 'lt': return N !== V; case 'gt': return !Z && N === V; case 'le': return Z || N !== V;
    case 'o': return V; case 'no': return !V;
    default: return undefined;
  }
}

export function ccToCond(cc: string, f: Expr): Expr {
  if (f.k !== 'flags' || f.kind === 'opaque') return { k: 'cc', cc, f };
  if (f.pre) {
    const inner = ccToCond(cc, { ...f, pre: undefined, nzcv: undefined });
    const k = ccConst(cc, f.nzcv ?? 0);
    if (k === undefined) return { k: 'cc', cc, f };
    return simplify(k ? { k: 'lor', a: negate(f.pre), b: inner } : { k: 'land', a: f.pre, b: inner });
  }
  const w = f.w;
  if (f.fp) {
    // parity after a floating point compare: unordered, one side is NaN
    if (cc === 'p' || cc === 'np') {
      const nan = (x: Expr): Expr => ({ k: 'cmp', op: '!=', a: x, b: x });
      const un: Expr = equal(f.a, f.b) ? nan(f.a) : { k: 'lor', a: nan(f.a), b: nan(f.b) };
      return cc === 'p' ? un : negate(un);
    }
    const op = ({ eq: '==', ne: '!=', lt: '<', le: '<=', gt: '>', ge: '>=', b: '<', be: '<=', a: '>', ae: '>=', s: '<', ns: '>=' } as Record<string, CmpOp>)[cc];
    return op ? { k: 'cmp', op, a: f.a, b: f.b } : { k: 'cc', cc, f };
  }
  if (f.kind === 'cmp' || f.kind === 'cmn') {
    const a = f.a;
    const b = f.kind === 'cmn' ? simplify({ k: 'un', op: '-', a: f.b, w }) : f.b;
    const op = ({ eq: '==', ne: '!=', lt: '<', le: '<=', gt: '>', ge: '>=', b: '<u', be: '<=u', a: '>u', ae: '>=u' } as Record<string, CmpOp>)[cc];
    if (op) return simplify({ k: 'cmp', op, a, b });
    if (cc === 's' || cc === 'ns') return simplify({ k: 'cmp', op: cc === 's' ? '<' : '>=', a: { k: 'bin', op: '-', a, b, w }, b: C(0, w) });
    return { k: 'cc', cc, f };
  }
  // test a, b (logical: OF = CF = 0) or an arithmetic result compared with zero
  if (f.of && f.kind === 'res' && (cc === 'o' || cc === 'no')) return simplify(cc === 'o' ? f.of : negate(f.of));
  if (f.cf && f.kind === 'res') {
    const r0: Expr = { k: 'cmp', op: '==', a: f.a, b: C(0, w) };
    if (cc === 'b') return simplify(f.cf);
    if (cc === 'ae') return simplify(negate(f.cf));
    if (cc === 'a') return simplify({ k: 'land', a: negate(f.cf), b: negate(r0) });
    if (cc === 'be') return simplify({ k: 'lor', a: f.cf, b: r0 });
  }
  const v: Expr = f.kind === 'test' ? (equal(f.a, f.b) ? f.a : simplify({ k: 'bin', op: '&', a: f.a, b: f.b, w })) : f.a;
  const z = C(0, w);
  const exact = f.kind === 'test';
  switch (cc) {
    case 'eq': return simplify({ k: 'cmp', op: '==', a: v, b: z });
    case 'ne': return simplify({ k: 'cmp', op: '!=', a: v, b: z });
    case 's': return simplify({ k: 'cmp', op: '<', a: v, b: z });
    case 'ns': return simplify({ k: 'cmp', op: '>=', a: v, b: z });
    case 'lt': if (exact) return simplify({ k: 'cmp', op: '<', a: v, b: z }); break;
    case 'ge': if (exact) return simplify({ k: 'cmp', op: '>=', a: v, b: z }); break;
    case 'le': if (exact) return simplify({ k: 'cmp', op: '<=', a: v, b: z }); break;
    case 'gt': if (exact) return simplify({ k: 'cmp', op: '>', a: v, b: z }); break;
    case 'a': if (exact) return simplify({ k: 'cmp', op: '!=', a: v, b: z }); break;
    case 'be': if (exact) return simplify({ k: 'cmp', op: '==', a: v, b: z }); break;
    case 'b': if (exact) return C(0, 1); break;
    case 'ae': if (exact) return C(1, 1); break;
  }
  // signed and carry conditions after add/sub style results: approximate with the result's sign
  const approx = ({ lt: '<', ge: '>=', le: '<=', gt: '>', a: '!=', be: '==' } as Record<string, CmpOp>)[cc];
  if (approx) return simplify({ k: 'cmp', op: approx, a: v, b: z });
  return { k: 'cc', cc, f };
}

// ----- simplification -----

function isC(e: Expr, v?: number): e is { k: 'const'; v: number; w: number } { return e.k === 'const' && (v === undefined || e.v === v); }

function fold(op: BinOp, a: number, b: number, w: number): number | undefined {
  const A = BigInt(a), B = BigInt(b);
  const ua = A & MASK(w), ub = B & MASK(w);
  switch (op) {
    case '+': return norm(A + B, w);
    case '-': return norm(A - B, w);
    case '*': return norm(A * B, w);
    case '&': return norm(A & B, w);
    case '|': return norm(A | B, w);
    case '^': return norm(A ^ B, w);
    case '<<': return b >= 0 && b < 64 ? norm(A << B, w) : undefined;
    case '>>': return b >= 0 && b < 64 ? norm(A >> B, w) : undefined;
    case '>>u': return b >= 0 && b < 64 ? norm(ua >> B, w) : undefined;
    case '/': return b !== 0 ? norm(A / B, w) : undefined;
    case '%': return b !== 0 ? norm(A % B, w) : undefined;
    case '/u': return ub !== 0n ? norm(ua / ub, w) : undefined;
    case '%u': return ub !== 0n ? norm(ua % ub, w) : undefined;
  }
}

export function evalCmp(op: CmpOp, a: number, b: number, w: number): boolean {
  const ua = BigInt(a) & MASK(w), ub = BigInt(b) & MASK(w);
  switch (op) {
    case '==': return ua === ub;
    case '!=': return ua !== ub;
    case '<': return a < b;
    case '<=': return a <= b;
    case '>': return a > b;
    case '>=': return a >= b;
    case '<u': return ua < ub;
    case '<=u': return ua <= ub;
    case '>u': return ua > ub;
    case '>=u': return ua >= ub;
  }
}

/** local algebraic simplification; never changes the value (tested with fast-check) */
export function simplify(e: Expr): Expr {
  return mapExpr(e, simplifyNode);
}

function simplifyNode(e: Expr): Expr {
  switch (e.k) {
    case 'const': { const v = norm(BigInt(e.v), e.w); return v === undefined || v === e.v ? e : { ...e, v }; }
    case 'bin': {
      const { a, b, w } = e;
      if (isC(a) && isC(b)) { const v = fold(e.op, a.v, b.v, w); if (v !== undefined) return C(v, w); }
      // constant on the right for commutative ops
      if (isC(a) && !isC(b) && (e.op === '+' || e.op === '*' || e.op === '&' || e.op === '|' || e.op === '^')) return simplifyNode({ ...e, a: b, b: a });
      const fits = widthOf(a) <= w;
      // the identity keeps the operation's width: a narrower operand was sign extended into it
      const same = (x: Expr): Expr => (widthOf(x) === w ? x : { k: 'cast', a: x, w, signed: true });
      if (isC(b, 0) && fits && (e.op === '+' || e.op === '-' || e.op === '|' || e.op === '^' || e.op === '<<' || e.op === '>>' || e.op === '>>u')) return same(a);
      if (isC(b, 0) && (e.op === '*' || e.op === '&')) return C(0, w);
      if (isC(b, 1) && fits && (e.op === '*' || e.op === '/' || e.op === '/u')) return same(a);
      if (isC(b, -1) && e.op === '&' && fits) return same(a);
      if ((e.op === '^' || e.op === '-') && equal(a, b) && !hasCall(a)) return C(0, w);
      // x + (-k) -> x - k ; x - (-k) -> x + k
      if (isC(b) && b.v < 0 && (e.op === '+' || e.op === '-') && b.v !== -(2 ** (Math.min(b.w, 8) * 8 - 1))) return { ...e, op: e.op === '+' ? '-' : '+', b: C(-b.v, b.w) };
      // (x + k1) + k2
      if (isC(b) && (e.op === '+' || e.op === '-') && a.k === 'bin' && (a.op === '+' || a.op === '-') && isC(a.b) && a.w === w) {
        const k = (e.op === '+' ? b.v : -b.v) + (a.op === '+' ? a.b.v : -a.b.v);
        if (Number.isSafeInteger(k)) return simplifyNode({ k: 'bin', op: '+', a: a.a, b: C(k, w), w });
      }
      // &local + k -> &local_(k)
      if (a.k === 'saddr' && isC(b) && (e.op === '+' || e.op === '-')) return { k: 'saddr', off: a.off + (e.op === '+' ? b.v : -b.v) };
      // x * 2^n stays a multiply in C; x << n with small n reads better as a multiply in indexing, keep as is
      return e;
    }
    case 'un': {
      if (isC(e.a)) { const v = e.op === '-' ? fold('-', 0, e.a.v, e.w) : norm(~BigInt(e.a.v), e.w); if (v !== undefined) return C(v, e.w); }
      // ~~x and --x are x only when nothing was truncated on the way: all three at one width
      if (e.a.k === 'un' && e.a.op === e.op && e.a.w === e.w && widthOf(e.a.a) === e.w) return e.a.a;
      return e;
    }
    case 'cast': {
      const a = e.a;
      if (isC(a)) {
        const av = norm(BigInt(a.v), a.w);
        const v = av === undefined ? undefined : e.w <= a.w ? norm(BigInt(av), e.w) : e.signed ? norm(BigInt(av), e.w) : norm(BigInt(av) & MASK(a.w), e.w);
        if (v !== undefined) return C(v, e.w);
      }
      if (isBool(a)) return a; // booleans are 0/1 at any width
      if (a.k === 'cast' && !a.signed && !e.signed && e.w >= a.w && widthOf(a.a) <= a.w) return { ...a, w: e.w };
      if (widthOf(a) === e.w) return a;
      return e;
    }
    case 'cmp': {
      const { a, b } = e;
      if (isC(a) && isC(b)) return C(evalCmp(e.op, a.v, b.v, Math.max(a.w, b.w)) ? 1 : 0, 1);
      if (a.k === 'addr' && b.k === 'addr' && Number.isSafeInteger(a.a) && Number.isSafeInteger(b.a)) return C(evalCmp(e.op, a.a, b.a, 8) ? 1 : 0, 1);
      if (isC(a) && !isC(b)) return simplifyNode({ k: 'cmp', op: SWAP_CMP[e.op], a: b, b: a });
      // (x - y) == 0 -> x == y
      if (isC(b, 0) && (e.op === '==' || e.op === '!=') && a.k === 'bin' && a.op === '-' && widthOf(a.a) === a.w && widthOf(a.b) === a.w) return { k: 'cmp', op: e.op, a: a.a, b: a.b };
      // boolean compared with 0/1
      if (isBool(a) && isC(b, 0)) return e.op === '!=' || e.op === '>u' ? a : e.op === '==' ? negate(a) : e;
      if (isBool(a) && isC(b, 1)) return e.op === '==' ? a : e.op === '!=' ? negate(a) : e;
      // unsigned x < 1 -> x == 0 ; x >=u 1 -> x != 0
      if (isC(b, 1) && e.op === '<u') return { k: 'cmp', op: '==', a, b: C(0, b.w) };
      if (isC(b, 1) && e.op === '>=u') return { k: 'cmp', op: '!=', a, b: C(0, b.w) };
      if (isC(b, 0) && e.op === '>u') return { k: 'cmp', op: '!=', a, b };
      if (isC(b, 0) && e.op === '<=u') return { k: 'cmp', op: '==', a, b };
      return e;
    }
    case 'lnot': {
      if (isBool(e.a)) return negate(e.a);
      if (isC(e.a)) return C(e.a.v === 0 ? 1 : 0, 1);
      return e;
    }
    case 'land': case 'lor': return e;
    case 'cc': return ccToCond(e.cc, e.f);
    case 'tern': {
      if (isC(e.c)) { const x = e.c.v !== 0 ? e.a : e.b; return widthOf(x) === e.w ? x : { k: 'cast', a: x, w: e.w, signed: true }; }
      if (isC(e.a, 1) && isC(e.b, 0) && isBool(e.c)) return e.c;
      if (isC(e.a, 0) && isC(e.b, 1) && isBool(e.c)) return negate(e.c);
      return e;
    }
    default: return e;
  }
}

/** evaluate a closed expression (constants only) for tests; undefined when not closed */
export function evalExpr(e: Expr, env: (name: string) => number | undefined = () => undefined): number | undefined {
  switch (e.k) {
    case 'const': return norm(BigInt(e.v), e.w);
    case 'var': { const v = env(e.name); return v === undefined ? undefined : norm(BigInt(v), e.w); }
    case 'bin': { const a = evalExpr(e.a, env), b = evalExpr(e.b, env); return a === undefined || b === undefined ? undefined : fold(e.op, a, b, e.w); }
    case 'un': { const a = evalExpr(e.a, env); if (a === undefined) return undefined; return e.op === '-' ? fold('-', 0, a, e.w) : norm(~BigInt(a), e.w); }
    case 'cast': {
      const a = evalExpr(e.a, env); if (a === undefined) return undefined;
      const sw = widthOf(e.a);
      if (e.w <= sw) return norm(BigInt(a), e.w);
      return e.signed ? norm(BigInt(norm(BigInt(a), sw)!), e.w) : norm(BigInt(a) & MASK(sw), e.w);
    }
    case 'cmp': {
      const a = evalExpr(e.a, env), b = evalExpr(e.b, env); if (a === undefined || b === undefined) return undefined;
      const w = Math.max(widthOf(e.a), widthOf(e.b));
      return evalCmp(e.op, a, b, w) ? 1 : 0;
    }
    case 'lnot': { const a = evalExpr(e.a, env); return a === undefined ? undefined : a === 0 ? 1 : 0; }
    case 'land': { const a = evalExpr(e.a, env); if (a === undefined) return undefined; if (!a) return 0; const b = evalExpr(e.b, env); return b === undefined ? undefined : b ? 1 : 0; }
    case 'lor': { const a = evalExpr(e.a, env); if (a === undefined) return undefined; if (a) return 1; const b = evalExpr(e.b, env); return b === undefined ? undefined : b ? 1 : 0; }
    case 'tern': { const c = evalExpr(e.c, env); if (c === undefined) return undefined; const v = evalExpr(c ? e.a : e.b, env); return v === undefined ? undefined : norm(BigInt(v), e.w); }
    default: return undefined;
  }
}
