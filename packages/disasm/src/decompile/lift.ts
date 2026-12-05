// Instruction semantics: lifts x86-64 (iced-x86 or Capstone Intel syntax) and AArch64
// (Capstone syntax) instructions of one analyzed function into the expression IR.
// Unknown instructions are kept as __asm("...") statements (their written registers get an
// opaque value), so nothing is silently dropped.
import type { AnalyzedFunction, Arch, BasicBlock, Edge, Insn } from '../types.js';
import type { Program } from '../analysis/program.js';
import { canon, callClobbered, writes } from '../analysis/regs.js';
import { parseImm as parseImm0, splitOperands } from '../util.js';

/** immediates as signed 64 bit values: "0xfffffffffffffffc" is -4, not 1.8e19 */
function parseImm(op: string | undefined): number | undefined {
  if (!op) return undefined;
  const t = op.trim().replace(/^#/, '');
  const m = /^(-)?0x([0-9a-f]{14,16})$/i.exec(t);
  if (m) {
    const v = BigInt.asIntN(64, BigInt('0x' + m[2]));
    const n = Number(m[1] ? -v : v);
    return Number.isSafeInteger(n) ? n : undefined;
  }
  return parseImm0(op);
}
import { C, simplify, type CmpOp, type Expr, type Read, type Stmt, type BinOp } from './ir.js';
import { protoOf, typeWidth } from './protos.js';

export interface LBlock {
  id: number;
  stmts: Stmt[];
  insns: Insn[];
  succ: Edge[];
  exit?: BasicBlock['exit'];
}

export interface LiftEnv {
  p: Program;
  af: AnalyzedFunction;
  arch: Arch;
  argRegs: string[];
  retReg: string;
  ptr: number;
  clob: string[];
  /** parameter count of another function in the program, when known */
  paramsOf: (addr: number) => number | undefined;
  /** false when another function of the program never sets the return register */
  returnsValue: (addr: number) => boolean | undefined;
}

interface Frame { sp?: number; fp?: number }

const X86_CC: Record<string, string> = {
  e: 'eq', z: 'eq', ne: 'ne', nz: 'ne', l: 'lt', nge: 'lt', le: 'le', ng: 'le', g: 'gt', nle: 'gt', ge: 'ge', nl: 'ge',
  b: 'b', nae: 'b', c: 'b', be: 'be', na: 'be', a: 'a', nbe: 'a', ae: 'ae', nb: 'ae', nc: 'ae', s: 's', ns: 'ns', o: 'o', no: 'no', p: 'p', pe: 'p', np: 'np', po: 'np',
};
const ARM_CC: Record<string, string> = {
  eq: 'eq', ne: 'ne', lt: 'lt', le: 'le', gt: 'gt', ge: 'ge', lo: 'b', cc: 'b', ls: 'be', hi: 'a', hs: 'ae', cs: 'ae', mi: 's', pl: 'ns', vs: 'o', vc: 'no', al: 'al',
};
const ARM_INV: Record<string, string> = { eq: 'ne', ne: 'eq', lt: 'ge', ge: 'lt', le: 'gt', gt: 'le', b: 'ae', ae: 'b', be: 'a', a: 'be', s: 'ns', ns: 's', o: 'no', no: 'o' };

const X86_SIZE: Record<string, number> = { byte: 1, word: 2, dword: 4, qword: 8, tbyte: 10, xmmword: 16, ymmword: 32, zmmword: 64, fword: 6 };
const X86_CALLEE_SAVED = new Set(['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15']);
const A64_CALLEE_SAVED = /^x(19|2[0-9]|30)$/;

export function liftBlocks(env: LiftEnv): LBlock[] {
  const { af } = env;
  const blocks = [...af.blocks].sort((a, b) => a.start - b.start);
  const byStart = new Map(blocks.map((b) => [b.start, b] as const));
  // stack frame offsets per block entry, propagated in a forward walk from the entry
  const frames = new Map<number, Frame>();
  const entryBlock = byStart.get(af.addr) ?? blocks[0];
  const out: LBlock[] = [];
  if (!entryBlock) return out;
  frames.set(entryBlock.start, { sp: 0, fp: undefined });
  const order: BasicBlock[] = [];
  {
    const seen = new Set<number>([entryBlock.start]);
    const q = [entryBlock];
    while (q.length) {
      const b = q.shift()!;
      order.push(b);
      for (const e of b.succ) { const n = byStart.get(e.to); if (n && !seen.has(n.start)) { seen.add(n.start); q.push(n); } }
    }
  }
  const lifter = env.arch === 'arm64' ? new A64(env) : new X64(env);
  for (const b of order) {
    const fr: Frame = { ...(frames.get(b.start) ?? {}) };
    const stmts = lifter.block(b, fr);
    for (const e of b.succ) if (!frames.has(e.to)) frames.set(e.to, { ...fr });
    out.push({ id: b.start, stmts, insns: b.insns, succ: b.succ, ...(b.exit ? { exit: b.exit } : {}) });
  }
  return out;
}

abstract class Base {
  protected readonly env: LiftEnv;
  protected fr: Frame = {};
  protected stmts: Stmt[] = [];
  /** argument registers written in the current block since the last call, with their width */
  protected argW = new Map<string, number>();
  protected isEntry = false;
  protected isExitBlock = false;
  constructor(env: LiftEnv) { this.env = env; }

  block(b: BasicBlock, fr: Frame): Stmt[] {
    this.fr = fr;
    this.stmts = [];
    this.argW.clear();
    this.isEntry = b.start === this.env.af.addr;
    this.isExitBlock = b.exit === 'ret' || b.exit === 'tail';
    for (let i = 0; i < b.insns.length; i++) {
      const ins = b.insns[i]!;
      const last = i === b.insns.length - 1;
      try { this.insn(ins, last, b); } catch { this.asm(ins); }
    }
    return this.stmts;
  }

  protected abstract insn(ins: Insn, last: boolean, b: BasicBlock): void;

  protected reg(r: string, w: number): Read { return { k: 'loc', loc: r, w }; }

  protected set(loc: string, w: number, e: Expr, at: number, clob?: string[]): void {
    if (loc === 'zr') return;
    this.stmts.push({ k: 'set', loc, w, e: simplify(e), at, ...(clob ? { clob } : {}) });
    if (this.env.argRegs.includes(loc)) this.argW.set(loc, w);
  }

  /** does an instruction we do not model change the condition flags? */
  protected setsFlags(_ins: Insn): boolean { return false; }

  protected asm(ins: Insn): void {
    const text = `${ins.mnemonic} ${ins.operands}`.trim();
    if (this.setsFlags(ins)) this.stmts.push({ k: 'set', loc: 'flags', w: 8, e: { k: 'flags', kind: 'opaque', a: { k: 'raw', text, w: 8 }, b: C(0), w: 8 }, at: ins.address });
    const ws = writes(this.env.arch, ins).filter((r) => r !== 'rsp' && r !== 'sp' && r !== 'esp');
    if (ws.length === 1) { this.set(ws[0]!, 8, { k: 'raw', text: `__asm("${text}")`, w: 8 }, ins.address); return; }
    this.stmts.push({ k: 'asm', text, at: ins.address });
    for (const r of ws) this.set(r, 8, { k: 'raw', text: `__asm_out("${text}")`, w: 8 }, ins.address);
  }

  /** address constant with symbol / string literal information */
  protected addrOf(ins: Insn, a: number): Expr {
    const { p, af } = this.env;
    const sref = af.dataRefs.find((d) => d.at === ins.address && d.kind === 'string' && d.addr === a && d.value !== undefined);
    if (sref) return { k: 'addr', a, str: sref.value! };
    const name = p.symbolize(a);
    const func = p.functions.has(a) || p.importByStub.has(a);
    return { k: 'addr', a, ...(name ? { name } : {}), ...(func ? { func } : {}) };
  }

  /** the call expression for a call (or tail jump) instruction */
  protected callExpr(ins: Insn, fnFallback: () => Expr): { e: Expr; w: number; noreturn: boolean } {
    const { p, af } = this.env;
    const site = af.calls.find((c) => c.at === ins.address);
    let name: string | undefined;
    let fn: Expr | undefined;
    let note: string | undefined;
    let target: number | undefined = ins.target;
    if (target !== undefined) name = p.nameOf(target) ?? 'sub_' + target.toString(16);
    else if (ins.viaMemory && ins.memAddr !== undefined && p.importBySlot.has(ins.memAddr)) name = p.importBySlot.get(ins.memAddr)!.name;
    else if (site?.target !== undefined) { target = site.target; name = p.nameOf(site.target) ?? 'sub_' + site.target.toString(16); note = `indirect, ${site.resolvedBy ?? 'resolved'}`; }
    else if (site?.candidates?.length) note = `one of: ${site.candidates.slice(0, 6).map((t) => p.nameOf(t) ?? '0x' + t.toString(16)).join(', ')}${site.candidates.length > 6 ? ', ...' : ''} (${site.resolvedBy})`;
    if (name) fn = { k: 'addr', a: target ?? 0, name, func: true };
    else fn = fnFallback();
    const proto = protoOf(name);
    let n: number;
    const written = this.env.argRegs.filter((r) => this.argW.has(r));
    let consecutive = 0;
    while (consecutive < this.env.argRegs.length && this.argW.has(this.env.argRegs[consecutive]!)) consecutive++;
    if (proto) n = proto.variadic ? Math.max(proto.params.length, consecutive) : proto.params.length;
    else if (target !== undefined && !p.importByStub.has(target) && !p.functions.get(target)?.isImportStub) n = this.env.paramsOf(target) ?? consecutive;
    else n = consecutive;
    void written;
    n = Math.min(n, this.env.argRegs.length);
    const args: Expr[] = [];
    for (let i = 0; i < n; i++) {
      const r = this.env.argRegs[i]!;
      const pw = proto?.params[i] !== undefined ? typeWidth(proto.params[i]!, this.env.ptr) : undefined;
      args.push(this.reg(r, pw ?? this.argW.get(r) ?? 0));
    }
    let w = proto ? typeWidth(proto.ret, this.env.ptr) : 0;
    let isVoid = proto ? w === 0 : false;
    if (!proto && target !== undefined && !p.importByStub.has(target) && this.env.returnsValue(target) === false) { isVoid = true; w = 0; }
    this.argW.clear();
    const noreturn = !!proto?.noreturn;
    return { e: { k: 'call', fn, ...(name ? { name } : {}), args, at: ins.address, w: isVoid ? -1 : w, ...(note ? { note } : {}) }, w, noreturn };
  }

  protected emitCall(ins: Insn, fnFallback: () => Expr, tail: boolean): void {
    const { e } = this.callExpr(ins, fnFallback);
    if (tail) { this.stmts.push({ k: 'tail', e, at: ins.address }); return; }
    const clob = [...this.env.clob, 'flags'].filter((r) => r !== this.env.retReg);
    const ret = (e as { w: number }).w;
    if (ret === -1) this.stmts.push({ k: 'expr', e, at: ins.address, clob: [...clob, this.env.retReg] });
    else this.stmts.push({ k: 'set', loc: this.env.retReg, w: ret, e, at: ins.address, clob });
  }
}

// ------------------------------------------------------------------------------------------------
// x86-64

interface X86Mem { w: number; seg?: string; base?: string; index?: string; scale: number; disp: number; rip: boolean }

class X64 extends Base {
  protected setsFlags(ins: Insn): boolean {
    const m = ins.mnemonic.split(' ').pop()!;
    if (/^(ptest|vptest|v?pcmp[ei]str[im]|f[u]?comip?|v?u?comis[sd])$/.test(m)) return true;
    // SSE, AVX and x87 arithmetic leave EFLAGS alone; so do moves, lea, push, pop, nop and friends
    if (/[xyz]mm|\bk\d|\bst\(/.test(ins.operands) || /^(f|v)/.test(m)) return false;
    if (/^(mov\w*|lea|push\w*|pop|nop\w*|xchg|bswap|cmov\w+|set\w+|cpuid|rdtsc\w*|prefetch\w*|lfence|mfence|sfence|pause|endbr\d+|cwd|cdq|cqo|cbw|cwde|cdqe|not|leave|enter|stos\w*|lods\w*|movs\w*|cld|std)$/.test(m)) return false;
    return true;
  }

  /** size of the current instruction's memory operand (iced omits "dword ptr" when a register gives the size) */
  private memSize = 0;
  private parseMem(op: string): X86Mem | undefined {
    const b = op.indexOf('[');
    if (b < 0) return undefined;
    const pre = op.slice(0, b).trim();
    const sz = /^(\w+) ptr/.exec(pre);
    const seg = /(\w+):$/.exec(pre)?.[1];
    const inner = op.slice(b + 1, op.lastIndexOf(']')).replace(/\s+/g, '');
    const m: X86Mem = { w: sz ? X86_SIZE[sz[1]!] ?? 0 : this.memSize, ...(seg ? { seg } : {}), scale: 1, disp: 0, rip: false };
    for (const t0 of inner.replace(/-/g, '+-').split('+')) {
      if (!t0) continue;
      if (t0.includes('*')) { const [r, s] = t0.split('*'); m.index = r; m.scale = Number(s) || 1; continue; }
      const imm = parseImm(t0);
      if (imm !== undefined) { m.disp += imm; continue; }
      if (t0 === 'rip') { m.rip = true; continue; }
      if (!m.base) m.base = t0; else { m.index = t0; m.scale = 1; }
    }
    return m;
  }

  /** stack offset of a memory operand from the stack pointer at entry, when the base is rsp/rbp with a known frame */
  private stackOff(m: X86Mem): number | undefined {
    if (m.index || m.seg || m.rip) return undefined;
    if ((m.base === 'rsp' || m.base === 'esp') && this.fr.sp !== undefined) return this.fr.sp + m.disp;
    if ((m.base === 'rbp' || m.base === 'ebp') && this.fr.fp !== undefined) return this.fr.fp + m.disp;
    return undefined;
  }

  private addrExpr(ins: Insn, m: X86Mem): Expr {
    const off = this.stackOff(m);
    if (off !== undefined) return { k: 'saddr', off };
    if (m.seg && !m.base && !m.index) return { k: 'raw', text: `${m.seg}:${'0x' + m.disp.toString(16)}`, w: 8 };
    if ((m.rip || (!m.base && !m.index)) && ins.memAddr !== undefined) return this.addrOf(ins, ins.memAddr);
    let e: Expr | undefined;
    if (m.base) { const c = canon('x86_64', m.base); e = c ? this.reg(c, 8) : { k: 'raw', text: m.base, w: 8 }; }
    if (m.index) {
      const c = canon('x86_64', m.index);
      const ix: Expr = c ? this.reg(c, 8) : { k: 'raw', text: m.index, w: 8 };
      const scaled: Expr = m.scale === 1 ? ix : { k: 'bin', op: '*', a: ix, b: C(m.scale), w: 8 };
      e = e ? { k: 'bin', op: '+', a: e, b: scaled, w: 8 } : scaled;
    }
    if (m.disp || !e) e = e ? { k: 'bin', op: '+', a: e, b: C(m.disp), w: 8 } : C(m.disp);
    if (m.seg) return { k: 'raw', text: `${m.seg}:`, w: 8 };
    return simplify(e);
  }

  private opWidth(op: string | undefined, fallback = 8): number {
    if (!op) return fallback;
    const m = this.parseMem(op);
    if (m) return m.w || fallback;
    const r = op.trim();
    if (/^(al|bl|cl|dl|ah|bh|ch|dh|sil|dil|bpl|spl|r\d+b)$/.test(r)) return 1;
    if (/^(ax|bx|cx|dx|si|di|bp|sp|r\d+w)$/.test(r)) return 2;
    if (/^(e[a-z]{2}|r\d+d)$/.test(r)) return 4;
    if (/^(r[a-z]{2}|r\d+)$/.test(r)) return 8;
    return fallback;
  }

  private val(ins: Insn, op: string | undefined, w: number): Expr {
    if (op === undefined) return { k: 'raw', text: '?', w };
    const m = this.parseMem(op);
    if (m) {
      const mw = m.w || w;
      if (m.seg === 'fs' && m.disp === 0x28 && !m.base) return { k: 'raw', text: '__stack_cookie', w: mw };
      const off = this.stackOff(m);
      if (off !== undefined) return { k: 'slot', off, w: mw };
      return { k: 'load', addr: this.addrExpr(ins, m), w: mw };
    }
    let imm = parseImm(op);
    if (imm !== undefined) {
      // the decoder's own immediate is exact for 64 bit moves (the formatted text can be truncated)
      if (ins.imms.length === 1 && Number.isSafeInteger(ins.imms[0]) && (BigInt.asIntN(32, BigInt(ins.imms[0]!)) === BigInt.asIntN(32, BigInt(imm)))) imm = ins.imms[0]!;
      if (imm > 0xffff && this.env.p.mem.isMapped(imm)) return this.addrOf(ins, imm);
      return C(imm, w);
    }
    const c = canon('x86_64', op);
    if (!c) return { k: 'raw', text: op, w };
    if (c === 'rsp' && this.fr.sp !== undefined) return { k: 'saddr', off: this.fr.sp };
    if (c === 'rbp' && this.fr.fp !== undefined) return { k: 'saddr', off: this.fr.fp };
    if (/^(ah|bh|ch|dh)$/.test(op.trim())) return { k: 'cast', a: { k: 'bin', op: '>>u', a: this.reg(c, 2), b: C(8), w: 2 }, w: 1, signed: false };
    return this.reg(c, this.opWidth(op));
  }

  /** write `e` to operand `op` (register, stack slot or memory) */
  private put(ins: Insn, op: string, e: Expr, w?: number): void {
    const m = this.parseMem(op);
    if (m) {
      const mw = m.w || w || 8;
      const off = this.stackOff(m);
      if (off !== undefined) this.stmts.push({ k: 'setv', off, w: mw, e: simplify(e), at: ins.address });
      else this.stmts.push({ k: 'store', addr: this.addrExpr(ins, m), w: mw, e: simplify(e), at: ins.address });
      return;
    }
    const c = canon('x86_64', op);
    if (!c) { this.asm(ins); return; }
    const ow = this.opWidth(op);
    // 8 and 16 bit writes keep the upper bits: modelled as a full write of the narrow value
    this.set(c, ow, e, ins.address);
  }

  private flags(kind: 'cmp' | 'test' | 'res', a: Expr, b: Expr, w: number, at: number, cf?: Expr, of?: Expr): void {
    this.stmts.push({ k: 'set', loc: 'flags', w, e: { k: 'flags', kind, a, b, w, ...(cf ? { cf } : {}), ...(of ? { of } : {}) }, at });
  }

  protected insn(ins: Insn, last: boolean, b: BasicBlock): void {
    const full = ins.mnemonic;
    const m = full.split(' ').pop()!;
    this.memSize = ins.memSize && ins.memSize <= 8 ? ins.memSize : 0;
    const ops = splitOperands(ins.operands);
    const [d, s, t] = ops;
    const at = ins.address;
    const fr = this.fr;
    if (ins.flow === 'invalid') { this.stmts.push({ k: 'trap', text: `undecodable bytes at 0x${at.toString(16)}`, at }); return; }
    if (ins.flow === 'trap') { this.stmts.push({ k: 'trap', text: m, at }); return; }
    if (ins.flow === 'call' || ins.flow === 'icall') {
      this.emitCall(ins, () => this.val(ins, d, 8), false);
      return;
    }
    if (ins.flow === 'ret') { this.stmts.push({ k: 'ret', at }); return; }
    if (ins.flow === 'jump' || ins.flow === 'ijump') {
      if (b.exit === 'tail' && last) { this.emitCall(ins, () => this.val(ins, d, 8), true); return; }
      if (ins.flow === 'ijump' && last) {
        const sw = this.env.af.switches?.find((x) => x.at === at && x.kind === 'switch');
        if (sw) { const c = sw.indexReg ? canon('x86_64', sw.indexReg) : undefined; this.stmts.push({ k: 'switch', e: c ? this.reg(c, 8) : { k: 'raw', text: 'index', w: 8 }, at }); return; }
        this.stmts.push({ k: 'ijmp', e: this.val(ins, d, 8), at });
      }
      return;
    }
    if (ins.flow === 'cjump') {
      const cc = X86_CC[m.slice(1)];
      if (m === 'jrcxz' || m === 'jecxz') { this.stmts.push({ k: 'br', c: { k: 'cmp', op: '==', a: this.reg('rcx', m === 'jrcxz' ? 8 : 4), b: C(0) }, at }); return; }
      this.stmts.push({ k: 'br', c: { k: 'cc', cc: cc ?? m, f: this.reg('flags', 8) }, at });
      return;
    }
    if (/^(nop|endbr64|endbr32|pause|lfence|mfence|sfence|prefetch\w*|fwait|wait|cld|std|vzeroupper|emms)$/.test(m)) return;
    const w = this.opWidth(d);
    switch (m) {
      case 'push':
        if (fr.sp !== undefined) fr.sp -= 8;
        return;
      case 'pop': {
        if (fr.sp !== undefined) fr.sp += 8;
        const c = d ? canon('x86_64', d) : undefined;
        if (c === 'rbp') { fr.fp = undefined; return; }
        if (c && !X86_CALLEE_SAVED.has(c)) this.set(c, 8, { k: 'raw', text: 'pop()', w: 8 }, at);
        return;
      }
      case 'leave':
        if (fr.fp !== undefined) fr.sp = fr.fp + 8; else fr.sp = undefined;
        fr.fp = undefined;
        return;
      case 'mov': case 'movabs': {
        const dc = canon('x86_64', d ?? '');
        if (dc === 'rbp' && canon('x86_64', s ?? '') === 'rsp') { fr.fp = fr.sp; return; }
        if (dc === 'rsp' && canon('x86_64', s ?? '') === 'rbp') { fr.sp = fr.fp; return; }
        if (dc === 'rsp' || dc === 'rbp') { if (dc === 'rsp') fr.sp = undefined; else fr.fp = undefined; return; }
        if (this.isEntry && d && this.parseMem(d) && s && X86_CALLEE_SAVED.has(canon('x86_64', s) ?? '') && this.stackOff(this.parseMem(d)!) !== undefined) return; // callee saved spill
        this.put(ins, d!, this.val(ins, s, w), w);
        return;
      }
      case 'movzx': case 'movsx': case 'movsxd': {
        const sw = this.opWidth(s, m === 'movsxd' ? 4 : 1);
        this.put(ins, d!, { k: 'cast', a: this.val(ins, s, sw), w, signed: m !== 'movzx' }, w);
        return;
      }
      case 'cdqe': this.set('rax', 8, { k: 'cast', a: this.reg('rax', 4), w: 8, signed: true }, at); return;
      case 'cwde': this.set('rax', 4, { k: 'cast', a: this.reg('rax', 2), w: 4, signed: true }, at); return;
      case 'cbw': this.set('rax', 2, { k: 'cast', a: this.reg('rax', 1), w: 2, signed: true }, at); return;
      case 'cdq': this.set('rdx', 4, { k: 'bin', op: '>>', a: this.reg('rax', 4), b: C(31), w: 4 }, at); return;
      case 'cqo': this.set('rdx', 8, { k: 'bin', op: '>>', a: this.reg('rax', 8), b: C(63), w: 8 }, at); return;
      case 'lea': {
        const mm = this.parseMem(s ?? '');
        if (!mm || !d) { this.asm(ins); return; }
        const dc = canon('x86_64', d);
        const off = this.stackOff(mm);
        if (dc === 'rsp' && off !== undefined) { fr.sp = off; return; }
        if (dc === 'rbp' && off !== undefined) { fr.fp = off; return; }
        this.put(ins, d, this.addrExpr(ins, mm), w);
        return;
      }
      case 'add': case 'sub': case 'and': case 'or': case 'xor': case 'adc': case 'sbb': {
        const dc = canon('x86_64', d ?? '');
        if (dc === 'rsp' && s) { const k = parseImm(s); if (fr.sp !== undefined && k !== undefined) fr.sp += m === 'add' ? k : -k; else if (m === 'and') { /* alignment */ } else fr.sp = undefined; return; }
        if (dc === 'rbp' && s) { const k = parseImm(s); if (fr.fp !== undefined && k !== undefined && (m === 'add' || m === 'sub')) fr.fp += m === 'add' ? k : -k; else fr.fp = undefined; return; }
        if (m === 'xor' && d === s && dc) { this.set(dc, w, C(0, w), at); this.flags('test', C(0, w), C(0, w), w, at); return; }
        if (m === 'adc' || m === 'sbb') {
          // d = d +/- s +/- CF, with CF read from the flags of the previous compare
          const cf: Expr = { k: 'cast', a: { k: 'cc', cc: 'b', f: this.reg('flags', 8) }, w, signed: false };
          const a0 = this.val(ins, d, w), b0 = this.val(ins, s, w);
          const r: Expr = m === 'adc' ? { k: 'bin', op: '+', a: { k: 'bin', op: '+', a: a0, b: b0, w }, b: cf, w } : { k: 'bin', op: '-', a: { k: 'bin', op: '-', a: a0, b: b0, w }, b: cf, w };
          // through a temporary: the result reads the old flags, the new flags read the result
          this.set('tmp', w, r, at);
          // the carry out of a carry chain is not modelled: the flags stay those of the instruction
          const text = `${ins.mnemonic} ${ins.operands}`.trim();
          this.stmts.push({ k: 'set', loc: 'flags', w: 8, e: { k: 'flags', kind: 'opaque', a: { k: 'raw', text, w: 8 }, b: C(0), w: 8 }, at });
          this.put(ins, d!, this.reg('tmp', w), w);
          return;
        }
        const a = this.val(ins, d, w), bb = this.val(ins, s, w);
        const op: BinOp = m === 'add' ? '+' : m === 'sub' ? '-' : m === 'and' ? '&' : m === 'or' ? '|' : '^';
        const r: Expr = { k: 'bin', op, a, b: bb, w };
        if (m === 'sub') this.flags('cmp', a, bb, w, at);
        else if (m === 'add') this.flags('res', r, C(0, w), w, at, { k: 'cmp', op: '<u', a: r, b: a }, { k: 'cmp', op: '<', a: { k: 'bin', op: '&', a: { k: 'bin', op: '^', a: r, b: a, w }, b: { k: 'bin', op: '^', a: r, b: bb, w }, w }, b: C(0, w) });
        else this.flags('test', r, r, w, at);
        this.put(ins, d!, r, w);
        return;
      }
      case 'inc': case 'dec': case 'neg': case 'not': {
        const a = this.val(ins, d, w);
        const r: Expr = m === 'inc' ? { k: 'bin', op: '+', a, b: C(1, w), w } : m === 'dec' ? { k: 'bin', op: '-', a, b: C(1, w), w } : { k: 'un', op: m === 'neg' ? '-' : '~', a, w };
        // neg overflows only on the most negative value
        if (m === 'neg') this.flags('res', r, C(0, w), w, at, { k: 'cmp', op: '!=', a, b: C(0, w) }, { k: 'cmp', op: '==', a, b: C(-(2 ** (w * 8 - 1)), w) });
        else if (m !== 'not') this.flags('res', r, C(0, w), w, at);
        this.put(ins, d!, r, w);
        return;
      }
      case 'shl': case 'sal': case 'shr': case 'sar': {
        const a = this.val(ins, d, w);
        const cnt = s === undefined ? C(1, 1) : this.val(ins, s, 1);
        const r: Expr = { k: 'bin', op: m === 'shr' ? '>>u' : m === 'sar' ? '>>' : '<<', a, b: cnt, w };
        this.flags('res', r, C(0, w), w, at);
        this.put(ins, d!, r, w);
        return;
      }
      case 'imul': {
        // overflow of a signed multiply (seto, jo) stays the instruction's flags: not expressible in plain C
        if (ops.length >= 2) { const text = `${ins.mnemonic} ${ins.operands}`.trim(); this.stmts.push({ k: 'set', loc: 'flags', w: 8, e: { k: 'flags', kind: 'opaque', a: { k: 'raw', text, w: 8 }, b: C(0), w: 8 }, at }); }
        if (ops.length === 3) { this.put(ins, d!, { k: 'bin', op: '*', a: this.val(ins, s, w), b: this.val(ins, t, w), w }, w); return; }
        if (ops.length === 2) { this.put(ins, d!, { k: 'bin', op: '*', a: this.val(ins, d, w), b: this.val(ins, s, w), w }, w); return; }
        this.asm(ins); return;
      }
      case 'div': case 'idiv': {
        const sw = this.opWidth(d, 4);
        if (sw < 4) { this.asm(ins); return; }
        const dv = this.val(ins, d, sw);
        const ax = this.reg('rax', sw);
        const sgn = m === 'idiv';
        this.set('rdx', sw, { k: 'bin', op: sgn ? '%' : '%u', a: ax, b: dv, w: sw }, at);
        this.set('rax', sw, { k: 'bin', op: sgn ? '/' : '/u', a: ax, b: dv, w: sw }, at);
        return;
      }
      case 'cmp': this.flags('cmp', this.val(ins, d, w), this.val(ins, s, w), w, at); return;
      case 'test': this.flags('test', this.val(ins, d, w), this.val(ins, s, w), w, at); return;
      case 'ucomiss': case 'ucomisd': case 'comiss': case 'comisd': case 'vucomiss': case 'vucomisd': case 'vcomiss': case 'vcomisd': {
        const fw = m.endsWith('ss') ? 4 : 8;
        const fpv = (op: string | undefined): Expr => {
          if (!op) return { k: 'raw', text: '?', w: fw };
          const mm = this.parseMem(op);
          if (mm) { const e = this.val(ins, op, fw); return e.k === 'load' ? { k: 'raw', text: `*(${fw === 4 ? 'float' : 'double'} *)${e.addr.k === 'addr' && e.addr.name ? '&' + e.addr.name : '0x' + (ins.memAddr ?? 0).toString(16)}`, w: fw } : e; }
          return { k: 'raw', text: op, w: fw };
        };
        this.stmts.push({ k: 'set', loc: 'flags', w: fw, e: { k: 'flags', kind: 'cmp', fp: true, a: fpv(d), b: fpv(s), w: fw }, at });
        return;
      }
      case 'xchg': {
        if (d === s) return;
        const dc = canon('x86_64', d ?? ''), sc = canon('x86_64', s ?? '');
        if (dc && sc) {
          this.set('tmp', w, this.reg(dc, w), at);
          this.set(dc, w, this.reg(sc, w), at);
          this.set(sc, w, this.reg('tmp', w), at);
          return;
        }
        this.asm(ins); return;
      }
      default:
        if (m.startsWith('set') && X86_CC[m.slice(3)]) { this.put(ins, d!, { k: 'cc', cc: X86_CC[m.slice(3)]!, f: this.reg('flags', 8) }, 1); return; }
        if (m.startsWith('cmov') && X86_CC[m.slice(4)]) {
          this.put(ins, d!, { k: 'tern', c: { k: 'cc', cc: X86_CC[m.slice(4)]!, f: this.reg('flags', 8) }, a: this.val(ins, s, w), b: this.val(ins, d, w), w }, w);
          return;
        }
        this.asm(ins);
    }
  }
}

// ------------------------------------------------------------------------------------------------
// AArch64

interface A64Mem { base: string; disp: number; idx?: string; shift: number; ext?: string; pre: boolean; post?: number }

class A64 extends Base {
  protected setsFlags(ins: Insn): boolean { return /^(adcs|sbcs|ngcs|bics|ccmp|ccmn|fcmpe?|fccmpe?|setf\d+|rmif|cfinv|axflag|xaflag|msr)$/.test(ins.mnemonic); }

  private w(r: string | undefined): number { return r && /^w(\d+|zr|sp)$/.test(r.trim()) ? 4 : 8; }

  private val(_ins: Insn, op: string | undefined, w: number): Expr {
    if (op === undefined) return { k: 'raw', text: '?', w };
    const imm = parseImm(op);
    if (imm !== undefined) return C(imm, w);
    const c = canon('arm64', op);
    if (c === 'zr') return C(0, w);
    if (c === 'sp') return this.fr.sp !== undefined ? { k: 'saddr', off: this.fr.sp } : { k: 'raw', text: 'sp', w: 8 };
    if (c === 'x29' && this.fr.fp !== undefined) return { k: 'saddr', off: this.fr.fp };
    if (!c) return { k: 'raw', text: op, w };
    return this.reg(c, this.w(op));
  }

  /** second operand with an optional shift or extend: "x1, lsl #3", "w2, sxtw #2" */
  private operand2(ins: Insn, op: string | undefined, mod: string | undefined, w: number): Expr {
    let e = this.val(ins, op, w);
    if (!mod) return e;
    const mm = /^(lsl|lsr|asr|ror|sxtw|uxtw|sxtb|uxtb|sxth|uxth|sxtx|uxtx)(?:\s+#?(\w+))?$/.exec(mod.trim());
    if (!mm) return { k: 'raw', text: `${op}, ${mod}`, w };
    const amt = mm[2] ? parseImm(mm[2]) ?? 0 : 0;
    const k = mm[1]!;
    if (k.endsWith('tb') || k.endsWith('th') || k.endsWith('tw')) {
      const sw = k.endsWith('b') ? 1 : k.endsWith('h') ? 2 : 4;
      e = { k: 'cast', a: e.k === 'loc' ? { ...e, w: sw } : e, w, signed: k.startsWith('s') };
    }
    if (k === 'ror') return { k: 'raw', text: `${op}, ${mod}`, w };
    if (amt) e = { k: 'bin', op: k === 'lsr' ? '>>u' : k === 'asr' ? '>>' : '<<', a: e, b: C(amt), w };
    return e;
  }

  private parseMem(ops: string[], i: number): A64Mem | undefined {
    const op = ops[i];
    if (!op || !op.startsWith('[')) return undefined;
    const close = op.lastIndexOf(']');
    const parts = op.slice(1, close).split(',').map((x) => x.trim());
    const m: A64Mem = { base: parts[0] ?? '', disp: 0, shift: 0, pre: op.slice(close + 1).trim() === '!' };
    if (parts[1] !== undefined) {
      const imm = parseImm(parts[1]);
      if (imm !== undefined) m.disp = imm;
      else {
        m.idx = parts[1];
        const ex = parts[2] ? /^(lsl|sxtw|uxtw|sxtx|uxtx)(?:\s+#?(\w+))?$/.exec(parts[2]) : null;
        if (ex) { m.ext = ex[1]; m.shift = ex[2] ? parseImm(ex[2]) ?? 0 : 0; }
      }
    }
    if (ops[i + 1] !== undefined) { const post = parseImm(ops[i + 1]); if (post !== undefined) m.post = post; }
    return m;
  }

  private baseOff(m: A64Mem): number | undefined {
    const c = canon('arm64', m.base);
    if (m.idx) return undefined;
    if (c === 'sp' && this.fr.sp !== undefined) return this.fr.sp;
    if (c === 'x29' && this.fr.fp !== undefined) return this.fr.fp;
    return undefined;
  }

  /** address of the access (before post index) as an expression, or a stack offset */
  private access(ins: Insn, m: A64Mem): { off?: number; addr?: Expr } {
    const bo = this.baseOff(m);
    if (bo !== undefined) return { off: bo + (m.post !== undefined ? 0 : m.disp) };
    if (ins.memAddr !== undefined && !m.idx) return { addr: this.addrOf(ins, ins.memAddr) };
    let e: Expr = this.val(ins, m.base, 8);
    if (m.idx) {
      let ix: Expr = this.val(ins, m.idx, 8);
      if (m.ext === 'sxtw' || m.ext === 'uxtw') ix = { k: 'cast', a: ix.k === 'loc' ? { ...ix, w: 4 } : ix, w: 8, signed: m.ext === 'sxtw' };
      if (m.shift) ix = { k: 'bin', op: '*', a: ix, b: C(2 ** m.shift), w: 8 };
      e = { k: 'bin', op: '+', a: e, b: ix, w: 8 };
    } else if (m.post === undefined && m.disp) e = { k: 'bin', op: '+', a: e, b: C(m.disp), w: 8 };
    return { addr: simplify(e) };
  }

  private writeback(ins: Insn, m: A64Mem): void {
    if (!m.pre && m.post === undefined) return;
    const delta = m.post ?? m.disp;
    const c = canon('arm64', m.base);
    if (c === 'sp') { if (this.fr.sp !== undefined) this.fr.sp += delta; return; }
    if (c === 'x29' && this.fr.fp !== undefined) { this.fr.fp += delta; return; }
    if (c) this.set(c, 8, { k: 'bin', op: '+', a: this.reg(c, 8), b: C(delta), w: 8 }, ins.address);
  }

  private flags(kind: 'cmp' | 'test' | 'res' | 'cmn', a: Expr, b: Expr, w: number, at: number): void {
    this.stmts.push({ k: 'set', loc: 'flags', w, e: { k: 'flags', kind, a, b, w }, at });
  }

  private ccOf(s: string | undefined): string | undefined { return s ? ARM_CC[s.trim()] : undefined; }

  private dst(ins: Insn, d: string | undefined, e: Expr): void {
    const c = d ? canon('arm64', d) : undefined;
    if (!c) { this.asm(ins); return; }
    if (c === 'zr') return;
    this.set(c, this.w(d), e, ins.address);
  }

  protected insn(ins: Insn, last: boolean, b: BasicBlock): void {
    const m = ins.mnemonic.replace(/\.[wn]$/, '');
    const ops = splitOperands(ins.operands);
    const [d, s, t, u] = ops;
    const at = ins.address;
    const fr = this.fr;
    const W = this.w(d);
    if (ins.flow === 'invalid') { this.stmts.push({ k: 'trap', text: `undecodable bytes at 0x${at.toString(16)}`, at }); return; }
    if (ins.flow === 'trap') { this.stmts.push({ k: 'trap', text: m, at }); return; }
    if (ins.flow === 'call' || ins.flow === 'icall') { this.emitCall(ins, () => this.val(ins, d, 8), false); return; }
    if (ins.flow === 'ret') { this.stmts.push({ k: 'ret', at }); return; }
    if (ins.flow === 'jump' || ins.flow === 'ijump') {
      if (b.exit === 'tail' && last) { this.emitCall(ins, () => this.val(ins, d, 8), true); return; }
      if (ins.flow === 'ijump' && last) {
        const sw = this.env.af.switches?.find((x) => x.at === at && x.kind === 'switch');
        if (sw) { const c = sw.indexReg ? canon('arm64', sw.indexReg) : undefined; this.stmts.push({ k: 'switch', e: c ? this.reg(c, 8) : { k: 'raw', text: 'index', w: 8 }, at }); return; }
        this.stmts.push({ k: 'ijmp', e: this.val(ins, d, 8), at });
      }
      return;
    }
    if (ins.flow === 'cjump') {
      if (m === 'cbz' || m === 'cbnz') { this.stmts.push({ k: 'br', c: { k: 'cmp', op: m === 'cbz' ? '==' : '!=', a: this.val(ins, d, W), b: C(0, W) }, at }); return; }
      if (m === 'tbz' || m === 'tbnz') {
        const bit = parseImm(s) ?? 0;
        const tw = this.w(d);
        const masked: Expr = { k: 'bin', op: '&', a: this.val(ins, d, tw), b: C(2 ** bit, tw), w: tw };
        // testing the sign bit reads as a sign test
        const c: Expr = bit === tw * 8 - 1 ? { k: 'cmp', op: m === 'tbz' ? '>=' : '<', a: this.val(ins, d, tw), b: C(0, tw) } : { k: 'cmp', op: m === 'tbz' ? '==' : '!=', a: masked, b: C(0, tw) };
        this.stmts.push({ k: 'br', c, at });
        return;
      }
      const cc = m.startsWith('b.') ? m.slice(2) : m.startsWith('bc.') ? m.slice(3) : m.slice(1);
      this.stmts.push({ k: 'br', c: { k: 'cc', cc: ARM_CC[cc] ?? cc, f: this.reg('flags', 8) }, at });
      return;
    }
    if (/^(nop|paciasp|autiasp|pacibsp|autibsp|bti|hint|dmb|dsb|isb|prfm|prfum|yield|xpaclri|clrex)$/.test(m)) return;
    // frame bookkeeping
    const dc = d ? canon('arm64', d) : undefined;
    const sc = s ? canon('arm64', s) : undefined;
    if (dc === 'sp' || (dc === 'x29' && (sc === 'sp' || m === 'mov'))) {
      const k = t !== undefined ? parseImm(t) : 0;
      if ((m === 'add' || m === 'sub' || m === 'mov') && k !== undefined) {
        const srcOff = sc === 'sp' ? fr.sp : sc === 'x29' ? fr.fp : undefined;
        const v = srcOff === undefined ? undefined : srcOff + (m === 'sub' ? -k : k);
        if (dc === 'sp') fr.sp = v; else fr.fp = v;
        return;
      }
      if (dc === 'sp') { fr.sp = undefined; return; }
      fr.fp = undefined; return;
    }
    // loads and stores
    if (/^(ldr|ldrb|ldrh|ldrsb|ldrsh|ldrsw|ldur|ldurb|ldurh|ldursb|ldursh|ldursw|ldp|ldpsw|ldar|ldarb|ldarh|ldapr|str|strb|strh|stur|sturb|sturh|stp|stlr|stlrb|stlrh)$/.test(m)) {
      const memIdx = ops.findIndex((o) => o.startsWith('['));
      const pair = m === 'ldp' || m === 'stp' || m === 'ldpsw';
      const store = m.startsWith('st');
      const bw = /b$/.test(m) && !m.startsWith('ldp') ? 1 : /h$/.test(m) && m !== 'ldrsh' ? 2 : m === 'ldrsh' || m === 'ldursh' ? 2 : m === 'ldrsw' || m === 'ldursw' || m === 'ldpsw' ? 4 : this.w(d);
      const signed = /^ld(u)?rs[bhw]$|^ldpsw$/.test(m);
      if (memIdx < 0) {
        if (!store && ins.memAddr !== undefined) { this.dst(ins, d, { k: 'load', addr: this.addrOf(ins, ins.memAddr), w: bw }); return; }
        this.asm(ins); return;
      }
      const mem = this.parseMem(ops, memIdx)!;
      const acc = this.access(ins, mem);
      const regs = pair ? [d, s] : [d];
      // floating point and vector registers are not modelled: one asm statement for the whole access
      if (regs.some((r) => r && /^[qdshbv]\d+/.test(r.trim()))) {
        this.stmts.push({ k: 'asm', text: `${ins.mnemonic} ${ins.operands}`.trim(), at });
        this.writeback(ins, mem);
        return;
      }
      // callee saved register spills and reloads
      if (acc.off !== undefined && regs.every((r) => r && A64_CALLEE_SAVED.test(canon('arm64', r) ?? '')) && (store ? this.isEntry || !this.isExitBlock : this.isExitBlock)) { this.writeback(ins, mem); return; }
      regs.forEach((r, i) => {
        if (!r) return;
        const rw = signed ? this.w(r) : bw;
        const ew = pair ? this.w(regs[0]) : bw;
        if (store) {
          const v = this.val(ins, r, ew);
          if (acc.off !== undefined) this.stmts.push({ k: 'setv', off: acc.off + i * ew, w: ew, e: v, at });
          else this.stmts.push({ k: 'store', addr: i ? simplify({ k: 'bin', op: '+', a: acc.addr!, b: C(ew), w: 8 }) : acc.addr!, w: ew, e: v, at });
        } else {
          const lw = pair ? (m === 'ldpsw' ? 4 : this.w(regs[0])) : bw;
          let v: Expr = acc.off !== undefined ? { k: 'slot', off: acc.off + i * lw, w: lw } : { k: 'load', addr: i ? simplify({ k: 'bin', op: '+', a: acc.addr!, b: C(lw), w: 8 }) : acc.addr!, w: lw };
          if (lw < rw || signed) v = { k: 'cast', a: v, w: rw, signed };
          this.dst(ins, r, v);
        }
      });
      this.writeback(ins, mem);
      return;
    }
    if (ins.memAddr !== undefined && (m === 'adrp' || m === 'adr' || ((m === 'add') && !this.isStackOp(s)))) { this.dst(ins, d, this.addrOf(ins, ins.memAddr)); return; }
    if ((m === 'adrp' || m === 'adr') && parseImm(s) !== undefined) { this.dst(ins, d, this.addrOf(ins, parseImm(s)!)); return; }
    const two = (op: BinOp) => this.dst(ins, d, { k: 'bin', op, a: this.val(ins, s, W), b: this.operand2(ins, t, u, W), w: W });
    switch (m) {
      case 'mov': case 'movz': this.dst(ins, d, this.operand2(ins, s, t, W)); return;
      case 'movn': { const k = parseImm(s) ?? 0; const sh = t ? parseImm(t.replace(/^lsl\s*/, '')) ?? 0 : 0; this.dst(ins, d, C(Number(~(BigInt(k) << BigInt(sh))), W)); return; }
      case 'movk': {
        const k = parseImm(s) ?? 0; const sh = t ? parseImm(t.replace(/^lsl\s*/, '')) ?? 0 : 0;
        const mask = ~(0xffffn << BigInt(sh));
        this.dst(ins, d, { k: 'bin', op: '|', a: { k: 'bin', op: '&', a: this.val(ins, d, W), b: C(Number(BigInt.asIntN(64, mask)), W), w: W }, b: C(k * 2 ** sh, W), w: W });
        return;
      }
      case 'mvn': this.dst(ins, d, { k: 'un', op: '~', a: this.operand2(ins, s, t, W), w: W }); return;
      case 'neg': this.dst(ins, d, { k: 'un', op: '-', a: this.operand2(ins, s, t, W), w: W }); return;
      case 'negs': { const r: Expr = { k: 'un', op: '-', a: this.operand2(ins, s, t, W), w: W }; this.flags('cmp', C(0, W), this.operand2(ins, s, t, W), W, at); this.dst(ins, d, r); return; }
      case 'add': two('+'); return;
      case 'sub': two('-'); return;
      case 'and': two('&'); return;
      case 'orr': two('|'); return;
      case 'eor': two('^'); return;
      case 'bic': this.dst(ins, d, { k: 'bin', op: '&', a: this.val(ins, s, W), b: { k: 'un', op: '~', a: this.operand2(ins, t, u, W), w: W }, w: W }); return;
      case 'orn': this.dst(ins, d, { k: 'bin', op: '|', a: this.val(ins, s, W), b: { k: 'un', op: '~', a: this.operand2(ins, t, u, W), w: W }, w: W }); return;
      case 'mul': two('*'); return;
      case 'sdiv': two('/'); return;
      case 'udiv': two('/u'); return;
      case 'lsl': case 'lslv': two('<<'); return;
      case 'lsr': case 'lsrv': two('>>u'); return;
      case 'asr': case 'asrv': two('>>'); return;
      case 'madd': case 'msub': {
        const prod: Expr = { k: 'bin', op: '*', a: this.val(ins, s, W), b: this.val(ins, t, W), w: W };
        this.dst(ins, d, { k: 'bin', op: m === 'madd' ? '+' : '-', a: this.val(ins, u, W), b: prod, w: W });
        return;
      }
      case 'mneg': this.dst(ins, d, { k: 'un', op: '-', a: { k: 'bin', op: '*', a: this.val(ins, s, W), b: this.val(ins, t, W), w: W }, w: W }); return;
      case 'smull': case 'umull': this.dst(ins, d, { k: 'bin', op: '*', a: { k: 'cast', a: this.val(ins, s, 4), w: 8, signed: m === 'smull' }, b: { k: 'cast', a: this.val(ins, t, 4), w: 8, signed: m === 'smull' }, w: 8 }); return;
      case 'adds': case 'subs': case 'ands': {
        const a = this.val(ins, s, W), bb = this.operand2(ins, t, u, W);
        const op: BinOp = m === 'adds' ? '+' : m === 'subs' ? '-' : '&';
        const r: Expr = { k: 'bin', op, a, b: bb, w: W };
        if (m === 'subs') this.flags('cmp', a, bb, W, at); else if (m === 'adds') this.flags('cmn', a, bb, W, at); else this.flags('test', a, bb, W, at);
        this.dst(ins, d, r);
        return;
      }
      case 'cmp': this.flags('cmp', this.val(ins, d, W), this.operand2(ins, s, t, W), W, at); return;
      case 'cmn': this.flags('cmn', this.val(ins, d, W), this.operand2(ins, s, t, W), W, at); return;
      case 'tst': this.flags('test', this.val(ins, d, W), this.operand2(ins, s, t, W), W, at); return;
      case 'cset': case 'csetm': {
        const cc = this.ccOf(s);
        if (!cc) break;
        const c: Expr = { k: 'cc', cc, f: this.reg('flags', 8) };
        this.dst(ins, d, m === 'cset' ? { k: 'cast', a: c, w: W, signed: false } : { k: 'tern', c, a: C(-1, W), b: C(0, W), w: W });
        return;
      }
      case 'csel': case 'csinc': case 'csneg': case 'csinv': {
        const cc = this.ccOf(u);
        if (!cc) break;
        const a = this.val(ins, s, W);
        let bb = this.val(ins, t, W);
        if (m === 'csinc') bb = { k: 'bin', op: '+', a: bb, b: C(1, W), w: W };
        if (m === 'csneg') bb = { k: 'un', op: '-', a: bb, w: W };
        if (m === 'csinv') bb = { k: 'un', op: '~', a: bb, w: W };
        this.dst(ins, d, { k: 'tern', c: { k: 'cc', cc, f: this.reg('flags', 8) }, a, b: bb, w: W });
        return;
      }
      case 'cinc': case 'cneg': case 'cinv': {
        const cc = this.ccOf(t);
        if (!cc) break;
        const a = this.val(ins, s, W);
        const alt: Expr = m === 'cinc' ? { k: 'bin', op: '+', a, b: C(1, W), w: W } : { k: 'un', op: m === 'cneg' ? '-' : '~', a, w: W };
        this.dst(ins, d, { k: 'tern', c: { k: 'cc', cc, f: this.reg('flags', 8) }, a: alt, b: a, w: W });
        return;
      }
      case 'ccmp': case 'ccmn': {
        // flags = cond ? compare(a, b) : nzcv
        const nz = parseImm(t), cc = this.ccOf(u);
        if (nz === undefined || !cc) break;
        const pre: Expr = { k: 'cc', cc, f: this.reg('flags', 8) };
        this.stmts.push({ k: 'set', loc: 'flags', w: W, e: { k: 'flags', kind: m === 'ccmp' ? 'cmp' : 'cmn', a: this.val(ins, d, W), b: this.val(ins, s, W), w: W, pre, nzcv: nz }, at });
        return;
      }
      case 'fcmp': case 'fcmpe': {
        const raw = (o: string | undefined): Expr => (o === undefined ? { k: 'raw', text: '?', w: 8 } : /^#/.test(o) ? { k: 'raw', text: o.slice(1).replace(/^0\.0+e\+00$/, '0.0'), w: 8 } : { k: 'raw', text: o, w: 8 });
        this.stmts.push({ k: 'set', loc: 'flags', w: 8, e: { k: 'flags', kind: 'cmp', fp: true, a: raw(d), b: raw(s), w: 8 }, at });
        return;
      }
      case 'sxtw': case 'sxth': case 'sxtb': case 'uxtw': case 'uxth': case 'uxtb': {
        const sw = m.endsWith('w') ? 4 : m.endsWith('h') ? 2 : 1;
        const v = this.val(ins, s, sw);
        this.dst(ins, d, { k: 'cast', a: v.k === 'loc' ? { ...v, w: sw } : v, w: W, signed: m.startsWith('s') });
        return;
      }
      case 'ubfx': case 'sbfx': {
        const lsb = parseImm(t) ?? 0, width = parseImm(u) ?? 1;
        const v = this.val(ins, s, W);
        if (m === 'ubfx') { this.dst(ins, d, { k: 'bin', op: '&', a: { k: 'bin', op: '>>u', a: v, b: C(lsb), w: W }, b: C(2 ** width - 1, W), w: W }); return; }
        const up = W * 8 - lsb - width;
        this.dst(ins, d, { k: 'bin', op: '>>', a: { k: 'bin', op: '<<', a: v, b: C(up), w: W }, b: C(up + lsb), w: W });
        return;
      }
      case 'ubfiz': {
        const lsb = parseImm(t) ?? 0, width = parseImm(u) ?? 1;
        this.dst(ins, d, { k: 'bin', op: '<<', a: { k: 'bin', op: '&', a: this.val(ins, s, W), b: C(2 ** width - 1, W), w: W }, b: C(lsb), w: W });
        return;
      }
      case 'sbfiz': {
        const lsb = parseImm(t) ?? 0, width = parseImm(u) ?? 1;
        const v = this.val(ins, s, W);
        const ext: Expr = width === 32 ? { k: 'cast', a: v.k === 'loc' ? { ...v, w: 4 } : v, w: W, signed: true } : width === 16 || width === 8 ? { k: 'cast', a: v.k === 'loc' ? { ...v, w: width / 8 } : v, w: W, signed: true } : v;
        if (ext === v) break;
        this.dst(ins, d, { k: 'bin', op: '<<', a: ext, b: C(lsb), w: W });
        return;
      }
      default: break;
    }
    void ARM_INV; void (null as unknown as CmpOp);
    this.asm(ins);
  }

  private isStackOp(s: string | undefined): boolean { const c = s ? canon('arm64', s) : undefined; return c === 'sp' || c === 'x29'; }
}

export function liftEnv(p: Program, af: AnalyzedFunction): LiftEnv {
  const abi = p.abi();
  return {
    p, af, arch: p.arch, argRegs: abi.argRegs, retReg: abi.retReg, ptr: p.img.bits / 8,
    clob: [...callClobbered(p.arch, abi.win64)],
    paramsOf: (a) => {
      try {
        const f = p.flow(a);
        const callee = p.analyze(a);
        if (!f || !callee) return undefined;
        let last = f.params.length - 1;
        // arguments passed straight through to a known library call are parameters too
        for (const [at, cf] of f.calls) {
          const site = callee.calls.find((c) => c.at === at);
          const name = site?.name ?? (site?.target !== undefined ? p.nameOf(site.target) : undefined);
          const n = protoOf(name)?.params.length ?? 0;
          cf.args.slice(0, n).forEach((v, i) => { if (v.t === 'entry' && v.r === abi.argRegs[i] && i > last) last = i; });
        }
        return last + 1;
      } catch { return undefined; }
    },
    returnsValue: (a) => {
      try {
        const f = p.flow(a);
        if (!f || !f.returns.length) return undefined;
        return !f.returns.every((r) => r.value.t === 'entry' && r.value.r === abi.retReg);
      } catch { return undefined; }
    },
  };
}
