// Feature extraction for capability triage: what each instruction, basic block, function and the
// whole file shows (API calls, constants, strings, mnemonics, characteristics), with the address of
// every occurrence so each matched capability can point at its evidence.
//
// Locations are numbers: a virtual address when the bytes are mapped, or -(fileOffset + 1) for
// evidence that only has a file offset (file wide strings, embedded PE headers).
import type { AnalyzedFunction, BasicBlock, Insn } from '../types.js';
import type { Program } from '../analysis/program.js';
import { apiAliases, normApi } from './rules.js';

export const MAX_LOCS = 32;

export class FeatureSet {
  /** exact features: "api:createfile", "number:23", "mnemonic:xor", "characteristic:loop" ... */
  readonly m = new Map<string, number[]>();
  /** strings, kept apart because regex and substring features scan all of them */
  readonly strings = new Map<string, number[]>();
  /** bytes read at referenced data addresses */
  readonly bytes: { at: number; data: Uint8Array }[] = [];

  add(key: string, loc: number): void {
    let l = this.m.get(key);
    if (!l) { l = []; this.m.set(key, l); }
    if (l.length < MAX_LOCS && !l.includes(loc)) l.push(loc);
  }
  addString(s: string, loc: number): void {
    let l = this.strings.get(s);
    if (!l) { l = []; this.strings.set(s, l); }
    if (l.length < MAX_LOCS && !l.includes(loc)) l.push(loc);
  }
  merge(o: FeatureSet): void {
    for (const [k, v] of o.m) for (const x of v) this.add(k, x);
    for (const [k, v] of o.strings) for (const x of v) this.addString(k, x);
    if (this.bytes.length < 4096) for (const b of o.bytes) this.bytes.push(b);
  }
}

export const fileLoc = (off: number) => -(off + 1);

const STACK_BASE = /^(rsp|esp|rbp|ebp|sp|x29|fp|r11|r7)$/;
const NO_OFFSET_BASE = /^(rsp|esp|rbp|ebp|rip|eip|sp|x29|fp|pc)$/;
const XOR_MN = new Set(['xor', 'pxor', 'xorps', 'xorpd', 'vpxor', 'vxorps', 'vxorpd', 'eor', 'eors', 'veor']);

function isPrintable(b: number): boolean { return b >= 0x20 && b < 0x7f; }

/** Bytes of an immediate that would form text when stored: all printable, or printable plus trailing zeros. */
function printableBytes(v: number, width: number): number {
  let n = 0;
  let seenZero = false;
  let x = BigInt.asUintN(64, BigInt(Math.trunc(v)));
  for (let i = 0; i < width; i++) {
    const b = Number(x & 0xffn);
    x >>= 8n;
    if (b === 0) { seenZero = true; continue; }
    if (seenZero || !isPrintable(b)) return 0;
    n++;
  }
  return n;
}

function storeWidth(ins: Insn): number {
  const m = ins.mnemonic;
  if (/byte ptr/.test(ins.operands) || m === 'strb' || m === 'sturb') return 1;
  if (/^word ptr/.test(ins.operands) || m === 'strh' || m === 'sturh') return 2;
  if (/qword ptr/.test(ins.operands)) return 8;
  if (/dword ptr/.test(ins.operands)) return 4;
  if (m === 'str' || m === 'stur') return /^x/.test(ins.operands) ? 8 : 4;
  return ins.memSize ?? 4;
}

/** Memory displacement of an operand such as [rcx + 0x30] or [x0, #0x30], when the base is not a stack or pc register. */
function operandOffsets(ins: Insn): number[] {
  const out: number[] = [];
  for (const m of ins.operands.matchAll(/\[\s*([a-z][a-z0-9]*)(?:\s*\+\s*[a-z][a-z0-9]*(?:\s*\*\s*\d)?)?\s*([+-])\s*(0x[0-9a-f]+|\d+)\s*\]/g)) {
    if (NO_OFFSET_BASE.test(m[1]!)) continue;
    const v = m[3]!.startsWith('0x') ? parseInt(m[3]!, 16) : parseInt(m[3]!, 10);
    out.push(m[2] === '-' ? -v : v);
  }
  for (const m of ins.operands.matchAll(/\[\s*([xwr][0-9]+)\s*,\s*#(-?)(0x[0-9a-f]+|\d+)\s*\]/g)) {
    if (NO_OFFSET_BASE.test(m[1]!)) continue;
    const v = m[3]!.startsWith('0x') ? parseInt(m[3]!, 16) : parseInt(m[3]!, 10);
    out.push(m[2] ? -v : v);
  }
  return out;
}

export interface FileContext {
  p: Program;
  /** import name (normalized) to library (lowercase, without extension) */
  libOf: Map<string, string>;
  /** PLT style stubs the loader left unnamed, by address, with the import they jump to */
  stubAlias: Map<number, string>;
}

export function makeContext(p: Program): FileContext {
  const libOf = new Map<string, string>();
  for (const imp of p.img.imports) if (imp.library) libOf.set(normApi(imp.name), imp.library.toLowerCase().replace(/\.(dll|so(\.\d+)*|dylib)$/, '').replace(/^.*\//, ''));
  return { p, libOf, stubAlias: new Map() };
}

function addApi(fs: FeatureSet, ctx: FileContext, name: string, loc: number): void {
  const lib = ctx.libOf.get(normApi(name));
  for (const a of apiAliases(name)) {
    fs.add(`api:${a}`, loc);
    if (lib) fs.add(`api:${lib}.${a}`, loc);
  }
}

/** Features of one instruction. */
export function insnFeatures(ctx: FileContext, af: AnalyzedFunction, ins: Insn, dataAt: Map<number, AnalyzedFunction['dataRefs']>, callAt: Map<number, AnalyzedFunction['calls'][number]>): FeatureSet {
  const { p } = ctx;
  const fs = new FeatureSet();
  const a = ins.address;
  const mn = ins.mnemonic.toLowerCase();
  fs.add(`mnemonic:${mn}`, a);
  const refs = dataAt.get(a) ?? [];
  const refAddrs = new Set(refs.map((r) => r.addr));
  // API calls: through import stubs or slots, and direct calls to named functions (static builds)
  const call = callAt.get(a);
  if (call) {
    const name = (call.target !== undefined ? ctx.stubAlias.get(call.target) : undefined) ?? call.name ?? (call.target !== undefined ? p.nameOf(call.target) : undefined);
    if (name && !/^sub_[0-9a-f]+$/.test(name)) addApi(fs, ctx, name, a);
    if (call.target === af.addr && !call.tail) fs.add('characteristic:recursive call', a);
    if (call.indirect && !call.name && !call.candidates?.length) fs.add('characteristic:indirect call', a);
  }
  for (const r of refs) {
    if (r.kind === 'import-slot' && r.value) addApi(fs, ctx, r.value, a);
    else if (r.kind === 'string' && r.value) fs.addString(r.value, a);
    else if (r.kind === 'data' && fs.bytes.length < 8) {
      const b = p.mem.view(r.addr, 0x100);
      if (b.length) fs.bytes.push({ at: a, data: b.slice() });
    }
  }
  // immediates: skip addresses already seen as references and stack frame adjustments
  const stackDest = /^(rsp|esp|sp)\b/.test(ins.operands) && (mn === 'sub' || mn === 'add');
  if (!stackDest) for (const v of ins.imms) if (!refAddrs.has(v)) fs.add(`number:${v}`, a);
  for (const o of operandOffsets(ins)) fs.add(`offset:${o}`, a);
  // characteristics
  if (XOR_MN.has(mn)) {
    const ops = ins.operands.split(',').map((x) => x.trim());
    const same = ops.length >= 2 && (ops[0] === ops[1] || (ops.length === 3 && ops[1] === ops[2] && ops[0] === ops[1]));
    const cookie = /\b(rsp|esp|rbp|ebp)\b/.test(ins.operands) && !/\[/.test(ins.operands);
    if (!same && !cookie && !(ops.length === 3 && ops[1] === ops[2])) fs.add('characteristic:nzxor', a);
  }
  if (/\bfs:/.test(ins.operands)) {
    fs.add('characteristic:fs access', a);
    if (/fs:\[0x30\]/.test(ins.operands)) fs.add('characteristic:peb access', a);
  }
  if (/\bgs:/.test(ins.operands)) {
    fs.add('characteristic:gs access', a);
    if (/gs:\[0x60\]/.test(ins.operands)) fs.add('characteristic:peb access', a);
  }
  if (ins.flow === 'call' && ins.target === a + ins.size) fs.add('characteristic:call $+5', a);
  if ((ins.flow === 'call' || ins.flow === 'jump') && ins.target !== undefined && !p.importByStub.has(ins.target)) {
    const s1 = p.mem.sectionName(a), s2 = p.mem.sectionName(ins.target);
    if (s1 && s2 && s1 !== s2) fs.add('characteristic:cross section flow', a);
  }
  return fs;
}

/** Characteristics only a whole block shows: tight loops and stack strings. */
export function blockCharacteristics(b: BasicBlock, fs: FeatureSet): void {
  if (b.succ.some((e) => e.to === b.start)) fs.add('characteristic:tight loop', b.start);
  // stack strings: printable immediates stored to the stack, directly or through a register
  const regImm = new Map<string, number>();
  let chars = 0;
  let first: number | undefined;
  for (const ins of b.insns) {
    const mn = ins.mnemonic;
    const ops = ins.operands.split(/,\s*/);
    if ((mn === 'mov' || mn === 'movabs' || mn === 'movz' || mn === 'movk' || mn === 'movw') && ops.length >= 2 && !ops[0]!.includes('[') && ins.imms.length) {
      if (mn === 'movk') regImm.delete(ops[0]!); else regImm.set(ops[0]!, ins.imms[0]!);
      continue;
    }
    const isStore = (mn === 'mov' && /^\w*\s*(byte|word|dword|qword)? ?ptr \[/.test(ins.operands)) || /^(str|strb|strh|stur|sturb|sturh)$/.test(mn);
    if (!isStore) continue;
    const mem = /\[\s*([a-z0-9]+)/.exec(ins.operands)?.[1];
    if (!mem || !STACK_BASE.test(mem)) continue;
    let v: number | undefined;
    if (mn === 'mov') v = ins.imms[0] ?? regImm.get(ops[1] ?? '');
    else v = regImm.get(ops[0] ?? '');
    if (v === undefined) continue;
    const n = printableBytes(v, storeWidth(ins));
    if (n) { chars += n; first ??= ins.address; }
  }
  if (chars >= 8 && first !== undefined) fs.add('characteristic:stack string', first);
}

/** Function wide characteristics: loops (back edges) and calls to other functions. */
export function functionCharacteristics(af: AnalyzedFunction, fs: FeatureSet): void {
  const byStart = new Map(af.blocks.map((b) => [b.start, b]));
  const state = new Map<number, 1 | 2>();
  const entry = byStart.get(af.addr) ?? af.blocks[0];
  let loopAt: number | undefined;
  if (entry) {
    // iterative DFS: an edge to a block still on the stack is a back edge
    const stack: { b: BasicBlock; i: number }[] = [{ b: entry, i: 0 }];
    state.set(entry.start, 1);
    while (stack.length && loopAt === undefined) {
      const top = stack[stack.length - 1]!;
      if (top.i >= top.b.succ.length) { state.set(top.b.start, 2); stack.pop(); continue; }
      const e = top.b.succ[top.i++]!;
      const s = state.get(e.to);
      if (s === 1) { loopAt = top.b.insns[top.b.insns.length - 1]?.address ?? top.b.start; break; }
      if (s === undefined) { const nb = byStart.get(e.to); if (nb) { state.set(nb.start, 1); stack.push({ b: nb, i: 0 }); } }
    }
  }
  if (loopAt !== undefined) fs.add('characteristic:loop', loopAt);
  const out = af.calls.find((c) => c.target !== undefined && c.target !== af.addr && !c.tail);
  if (out) fs.add('characteristic:calls from', out.at);
}

/** Printable ASCII and UTF-16LE runs of at least `min` characters across the whole file. */
export function fileStrings(b: Uint8Array, min = 4, cap = 50_000): { value: string; off: number }[] {
  const out: { value: string; off: number }[] = [];
  let start = -1;
  for (let i = 0; i <= b.length && out.length < cap; i++) {
    const c = i < b.length ? b[i]! : 0;
    if (isPrintable(c) || c === 9) { if (start < 0) start = i; continue; }
    if (start >= 0 && i - start >= min) out.push({ value: String.fromCharCode(...b.subarray(start, Math.min(i, start + 1024))), off: start });
    start = -1;
  }
  // UTF-16LE
  for (let par = 0; par < 2 && out.length < cap; par++) {
    let s = '';
    let st = -1;
    for (let i = par; i + 1 < b.length + 2 && out.length < cap; i += 2) {
      const lo = i < b.length ? b[i]! : 0, hi = i + 1 < b.length ? b[i + 1]! : 1;
      if (hi === 0 && (isPrintable(lo) || lo === 9)) { if (st < 0) st = i; if (s.length < 1024) s += String.fromCharCode(lo); continue; }
      if (st >= 0 && s.length >= min) out.push({ value: s, off: st });
      s = ''; st = -1;
    }
  }
  return out;
}

/** Offsets of PE images embedded after the start of the file (MZ header with a valid PE signature). */
export function embeddedPEs(b: Uint8Array, cap = 16): number[] {
  const out: number[] = [];
  for (let i = b.indexOf(0x4d, 1); i >= 0 && i + 0x40 <= b.length && out.length < cap; i = b.indexOf(0x4d, i + 1)) {
    if (b[i + 1] !== 0x5a) continue;
    const lfanew = b[i + 0x3c]! | (b[i + 0x3d]! << 8) | (b[i + 0x3e]! << 16) | (b[i + 0x3f]! << 24);
    const pe = i + lfanew;
    if (lfanew > 0 && lfanew < 0x1000 && pe + 4 <= b.length && b[pe] === 0x50 && b[pe + 1] === 0x45 && b[pe + 2] === 0 && b[pe + 3] === 0) out.push(i);
  }
  return out;
}
