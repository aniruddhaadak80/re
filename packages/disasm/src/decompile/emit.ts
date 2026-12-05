// C printer for the decompiler IR: operator precedence, casts only where the value changes,
// string literals with C escapes, array indexing on typed pointers, byte offsets otherwise.
import { widthOf, isBool, type Expr, type Stmt } from './ir.js';
import { intName, splitAddr, typeName, type VType } from './types.js';

export interface PrintCtx {
  types: Map<string, VType>;
  slotName: (off: number) => string;
  slotWidth: (off: number) => number | undefined;
  /** symbol size when known, to print a global by name */
  symSize: (a: number) => number | undefined;
}

const PREC: Record<string, number> = {
  '*': 13, '/': 13, '%': 13, '/u': 13, '%u': 13, '+': 12, '-': 12, '<<': 11, '>>': 11, '>>u': 11,
  '<': 10, '<=': 10, '>': 10, '>=': 10, '<u': 10, '<=u': 10, '>u': 10, '>=u': 10, '==': 9, '!=': 9, '&': 8, '^': 7, '|': 6,
};

export function cString(s: string, max = 160): string {
  let out = '"';
  const n = Math.min(s.length, max);
  for (let i = 0; i < n; i++) {
    const c = s.charCodeAt(i);
    const ch = s[i]!;
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\r') out += '\\r';
    else if (c >= 0x20 && c < 0x7f) out += ch;
    else out += '\\' + (c & 0xff).toString(8).padStart(3, '0');
  }
  return out + '"' + (s.length > max ? ' /* ... */' : '');
}

function num(v: number): string {
  const a = Math.abs(v);
  const t = a > 9 ? '0x' + a.toString(16) : String(a);
  return v < 0 ? '-' + t : t;
}

export class Printer {
  constructor(private readonly c: PrintCtx) {}

  private varType(e: Expr): VType | undefined {
    if (e.k === 'var') return this.c.types.get(e.name);
    if (e.k === 'slot') return this.c.types.get(this.c.slotName(e.off));
    return undefined;
  }

  /** declared width of a variable */
  private declW(e: Expr): number | undefined {
    const t = this.varType(e);
    if (!t) return e.k === 'slot' ? this.c.slotWidth(e.off) : undefined;
    return t.ptr ? 8 : t.w;
  }

  expr(e: Expr, prec = 0): string {
    const wrap = (s: string, p: number) => (p < prec ? `(${s})` : s);
    switch (e.k) {
      case 'const': return wrap(num(e.v), e.v < 0 ? 14 : 16);
      case 'var': case 'slot': {
        const n = e.k === 'var' ? e.name : this.c.slotName(e.off);
        const dw = this.declW(e);
        const t = this.varType(e);
        if (dw !== undefined && e.w > 0 && e.w < dw && !t?.ptr) return wrap(`(${intName(e.w)})${n}`, 14);
        return n;
      }
      case 'saddr': return wrap('&' + this.c.slotName(e.off), 14);
      case 'addr': {
        if (e.str !== undefined) return cString(e.str);
        if (e.name) {
          if (e.name.startsWith('[')) return wrap('&__got_' + e.name.slice(1, -1), 14);
          const plus = e.name.indexOf('+');
          if (plus > 0) return wrap(`(uint8_t *)&${e.name.slice(0, plus)} + ${e.name.slice(plus + 1)}`, 12);
          return e.func ? e.name : wrap('&' + e.name, 14);
        }
        return wrap(`(void *)${num(e.a)}`, 14);
      }
      case 'load': return this.lvalue(e.addr, e.w, prec, e.signed);
      case 'bin': {
        const p = PREC[e.op]!;
        const op = e.op.replace(/u$/, '');
        const uns = e.op.endsWith('u') && e.op !== '/u' ? true : e.op === '/u' || e.op === '%u';
        let a = this.expr(e.a, p);
        if (uns) a = `(${intName(e.w, true)})${this.expr(e.a, 14)}`;
        else if ((e.op === '+' || e.op === '-') && ((e.a.k === 'addr' && e.a.str === undefined && !e.a.func && e.a.name && !e.a.name.includes('+')) || e.a.k === 'saddr')) a = `(uint8_t *)${this.expr(e.a, 14)}`;
        const b = this.expr(e.b, p + 1);
        return wrap(`${a} ${op} ${b}`, p);
      }
      case 'un': return wrap(`${e.op}${this.expr(e.a, 14)}`, 14);
      case 'cast': {
        const iw = widthOf(e.a);
        if (isBool(e.a)) return this.expr(e.a, prec);
        if (e.a.k === 'load' && e.w > e.a.w) return this.lvalue(e.a.addr, e.a.w, prec, e.signed);
        if (e.w > iw) {
          if (e.signed) return this.expr(e.a, prec);
          if ((e.a.k === 'var' || e.a.k === 'slot') && (this.declW(e.a) ?? 0) > iw) return wrap(`(${intName(iw, true)})${e.a.k === 'var' ? e.a.name : this.c.slotName(e.a.off)}`, 14);
          if ((e.a.k === 'var' || e.a.k === 'slot')) {
            const t = this.varType(e.a);
            if (t?.unsigned || t?.ptr) return this.expr(e.a, prec);
          }
          return wrap(`(${intName(iw, true)})${this.expr(e.a, 14)}`, 14);
        }
        return wrap(`(${intName(e.w, !e.signed && e.w === 1)})${this.expr(e.a, 14)}`, 14);
      }
      case 'cmp': {
        const p = PREC[e.op]!;
        const op = e.op.replace(/u$/, '');
        const uns = e.op.endsWith('u');
        const w = Math.max(widthOf(e.a), widthOf(e.b));
        const ta = this.varType(e.a);
        let a = this.expr(e.a, p);
        if (uns && !ta?.ptr && !ta?.unsigned && e.a.k !== 'addr') a = `(${intName(w, true)})${this.expr(e.a, 14)}`;
        return wrap(`${a} ${op} ${this.expr(e.b, p + 1)}`, p);
      }
      case 'lnot': return wrap(`!${this.expr(e.a, 14)}`, 14);
      case 'land': return wrap(`${this.expr(e.a, 5)} && ${this.expr(e.b, 6)}`, 5);
      case 'lor': return wrap(`${this.expr(e.a, 4)} || ${this.expr(e.b, 5)}`, 4);
      case 'tern': return wrap(`${this.expr(e.c, 4)} ? ${this.expr(e.a, 3)} : ${this.expr(e.b, 3)}`, 3);
      case 'call': {
        const fn = e.name ?? (e.fn.k === 'load' && e.fn.w === 8 ? `((void (*)())${this.lvalue(e.fn.addr, 8, 14)})` : `((void (*)())${this.expr(e.fn, 14)})`);
        return `${fn}(${e.args.map((a) => this.expr(a, 2)).join(', ')})${e.note ? ` /* ${e.note.replace(/\*\//g, '* /')} */` : ''}`;
      }
      case 'loc': return e.loc;
      case 'flags': return e.kind === 'opaque' ? `__flags_of(${cString(e.a.k === 'raw' ? e.a.text : '?')})` : `__flags(${this.expr(e.a)}, ${this.expr(e.b)})`;
      case 'cc': return `__cond_${e.cc}(${this.expr(e.f)})`;
      case 'raw': return e.text;
    }
  }

  /** *(T *)addr, a global by name, p[i] or *p */
  lvalue(addr: Expr, w: number, prec = 0, signed?: boolean): string {
    const wrap = (s: string, p: number) => (p < prec ? `(${s})` : s);
    const T = w === 1 && !signed ? 'uint8_t' : intName(w > 8 ? 8 : w);
    if (addr.k === 'addr' && addr.str === undefined && addr.name && !addr.name.includes('+')) {
      if (addr.name.startsWith('[')) return addr.name.slice(1, -1);
      if (this.c.symSize(addr.a) === w) return addr.name;
      return wrap(`*(${T} *)&${addr.name}`, 14);
    }
    // a load through an import's GOT slot: the slot holds &name
    if (addr.k === 'load' && addr.addr.k === 'addr' && addr.addr.name?.startsWith('[')) return addr.addr.name.slice(1, -1);
    if (addr.k === 'saddr') {
      const sw = this.c.slotWidth(addr.off);
      const n = this.c.slotName(addr.off);
      return sw === w ? n : wrap(`*(${T} *)&${n}`, 14);
    }
    const s = splitAddr(addr);
    if (s.base && s.base.k === 'addr' && s.base.name && !s.base.name.includes('+') && !s.base.name.startsWith('[') && s.base.str === undefined && s.off % w === 0 && (!s.index || s.scale === w) && w <= 8) {
      const k = s.off / w;
      const ix = s.index ? (k ? `${this.expr(s.index, 12)} + ${num(k)}` : this.expr(s.index)) : num(k);
      return `((${T} *)&${s.base.name})[${ix}]`;
    }
    if (s.base && s.base.k === 'saddr' && s.index && s.scale === w && w <= 8) {
      const n = this.c.slotName(s.base.off + (s.off % w === 0 ? 0 : s.off));
      const k = s.off % w === 0 ? s.off / w : 0;
      return `((${T} *)&${n})[${k ? `${this.expr(s.index, 12)} + ${num(k)}` : this.expr(s.index)}]`;
    }
    if (s.base && (s.base.k === 'var' || s.base.k === 'slot')) {
      const t = this.varType(s.base);
      const bn = this.expr(s.base, 16);
      if (t && typeof t.ptr === 'number' && t.ptr === w && s.off % w === 0 && (!s.index || s.scale === w)) {
        const k = s.off / w;
        if (!s.index && k === 0) return wrap(`*${bn}`, 14);
        const ix = s.index ? (k ? `${this.expr(s.index, 12)} + ${num(k)}` : this.expr(s.index)) : num(k);
        return `${bn}[${ix}]`;
      }
      if (t && (t.ptr === 'char' || t.ptr === 'byte') && w === 1 && (!s.index || s.scale === 1)) {
        if (!s.index && s.off === 0) return wrap(`*${bn}`, 14);
        const ix = s.index ? (s.off ? `${this.expr(s.index, 12)} ${s.off < 0 ? '-' : '+'} ${num(Math.abs(s.off))}` : this.expr(s.index)) : num(s.off);
        return `${bn}[${ix}]`;
      }
    }
    return wrap(`*(${T} *)${this.expr(addr, 14)}`, 14);
  }

  stmt(s: Stmt, returnsValue: boolean): string[] {
    switch (s.k) {
      case 'set': {
        // compound assignment: v = v + k  ->  v += k ; v = v + 1 -> v++
        const e = s.e;
        if (e.k === 'bin' && e.a.k === 'var' && e.a.name === s.loc && (e.a.w === 0 || e.a.w >= (this.declW(e.a) ?? 0)) && !e.op.endsWith('u')) {
          if ((e.op === '+' || e.op === '-') && e.b.k === 'const' && e.b.v === 1) return [`${s.loc}${e.op}${e.op};`];
          return [`${s.loc} ${e.op}= ${this.expr(e.b, 2)};`];
        }
        return [`${s.loc} = ${this.expr(s.e, 2)};`];
      }
      case 'setv': {
        const sw = this.c.slotWidth(s.off);
        const n = this.c.slotName(s.off);
        if (sw === s.w || sw === undefined) {
          const e = s.e;
          if (e.k === 'bin' && e.a.k === 'slot' && e.a.off === s.off && e.a.w === s.w && !e.op.endsWith('u')) {
            if ((e.op === '+' || e.op === '-') && e.b.k === 'const' && e.b.v === 1) return [`${n}${e.op}${e.op};`];
            return [`${n} ${e.op}= ${this.expr(e.b, 2)};`];
          }
          return [`${n} = ${this.expr(s.e, 2)};`];
        }
        return [`*(${intName(s.w, s.w === 1)} *)&${n} = ${this.expr(s.e, 2)};`];
      }
      case 'store': return [`${this.lvalue(s.addr, s.w)} = ${this.expr(s.e, 2)};`];
      case 'expr': return [`${this.expr(s.e)};`];
      case 'ret': return [s.e && returnsValue ? `return ${this.expr(s.e)};` : 'return;'];
      case 'tail': {
        const call = this.expr(s.e);
        const isVoid = s.e.k === 'call' && s.e.w === -1;
        return returnsValue && !isVoid ? [`return ${call};`] : [`${call};`, 'return;'];
      }
      case 'trap': return [`__builtin_trap(); // ${s.text}`];
      case 'asm': return [`__asm__("${s.text.replace(/["\\]/g, '')}");`];
      case 'ijmp': return [`goto *${this.expr(s.e, 14)}; // unresolved indirect jump`];
      default: return [];
    }
  }

  typeOf(name: string): string { return typeName(this.c.types.get(name)); }
}
