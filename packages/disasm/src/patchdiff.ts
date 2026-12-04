// Patch diffing producer: pairs the functions of two builds with the cross binary matcher, then
// hands every changed pair (instructions, call sites with argument values, return blocks) to the
// architecture neutral ranker in @revlens/core, and adds side by side pseudo code for the top ranked
// functions. Works on ELF, PE and Mach-O, x86, x86-64, AArch64 and ARM, in Node and in browsers.
import { rankPatch, pseudoRows, sha256, type HardeningCheck, type PatchDiffInput, type PatchDiffReport, type PatchFunctionInput, type PatchFunctionSide, type PatchInsn } from '@revlens/core';
import type { AnalyzedFunction, Insn } from './types.js';
import type { Program } from './analysis/program.js';
import { fingerprintAll, matchFunctions, similarity, type FingerprintSet, type FunctionMatch } from './analysis/match.js';
import { liftFunction } from './analysis/lift.js';
import { describeVal } from './flowapi.js';
import { openProgram, readPath, type BinaryInput } from './api.js';
import { Budget, clampInt, hx, splitOperands } from './util.js';

export interface PatchDiffOptions extends BinaryInput {
  /** second (new) binary */
  path2?: string;
  bytes2?: Uint8Array | ArrayBuffer;
  arch2?: string;
  /** display names of the two files (default: the paths) */
  nameA?: string;
  nameB?: string;
  /** match equal symbol names first (default true) */
  useNames?: boolean;
  /** functions kept in the report (default 200, max 5000) */
  limit?: number;
  /** changed pairs analyzed in detail (default 600, max 5000); the rest are counted only */
  maxFunctions?: number;
  /** top ranked functions that get a side by side pseudo code diff (default 5, max 50) */
  pseudocode?: number;
  /** context lines around changes (default 3) */
  context?: number;
  /** max side by side rows per function (default 400) */
  maxRows?: number;
  /** total time budget in ms (default 60000) */
  budgetMs?: number;
  /** binary hardening checks of a file (the engine passes checksec); without it the hardening section stays empty */
  hardening?: (bytes: Uint8Array) => HardeningCheck[];
}

const SINKISH = /(mem(cpy|move|set)|str(n?cpy|n?cat|dup)|sn?printf|gets|read|recv|alloc|new|_chk|scanf|copy)/i;

async function bytesOf(path: string | undefined, bytes: Uint8Array | ArrayBuffer | undefined): Promise<Uint8Array> {
  if (bytes) return bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (path) return readPath(path);
  throw new Error('pass path or bytes for both binaries');
}

function calleeName(p: Program, ins: Insn): string | undefined {
  if (ins.target !== undefined) {
    const imp = p.importByStub.get(ins.target);
    if (imp) return imp.name;
    if (ins.flow === 'call' || ins.flow === 'jump') {
      const n = p.nameOf(ins.target);
      if (ins.flow === 'call' || (n && p.functions.has(ins.target))) return n ?? hx(ins.target);
    }
  }
  if (ins.viaMemory && ins.memAddr !== undefined) { const imp = p.importBySlot.get(ins.memAddr); if (imp) return imp.name; }
  return undefined;
}

/** Instruction text without addresses or branch targets (relocation alone is not a change); callees by name. */
function norm(p: Program, ins: Insn, callee: string | undefined): string {
  const m = ins.mnemonic;
  if (callee && (ins.flow === 'call' || ins.flow === 'jump' || ins.viaMemory)) return `${m} ${/^sub_[0-9a-f]+$|^0x/.test(callee) ? 'F' : callee}`;
  if (ins.flow === 'cjump' || ins.flow === 'jump') return `${m} L`;
  const ops = splitOperands(ins.operands).map((o) => o.replace(/0x[0-9a-f]+/g, (h) => (parseInt(h.slice(2), 16) >= 0x1000 ? 'A' : h)).replace(/#-?\d{5,}/g, '#A'));
  return `${m} ${ops.join(', ')}`.trim();
}

function side(p: Program, af: AnalyzedFunction): PatchFunctionSide {
  const blocks = [...af.blocks].sort((a, b) => a.start - b.start);
  const insns: PatchInsn[] = [];
  for (const b of blocks) for (const i of b.insns) {
    if (i.mnemonic === 'nop' || i.mnemonic.startsWith('nop') || i.mnemonic === 'int3') continue;
    if (insns.length >= 4000) break;
    const callee = calleeName(p, i);
    insns.push({ addr: hx(i.address), text: `${i.mnemonic} ${i.operands}`.trim(), norm: norm(p, i, callee), flow: i.flow, ...(callee ? { callee } : {}) });
  }
  const fl = p.flow(af.addr);
  const abi = p.abi();
  const calls = af.calls.slice(0, 2000).map((c) => {
    const imp = c.target !== undefined ? p.importByStub.get(c.target) : undefined;
    const callee = imp?.name ?? c.name ?? (c.target !== undefined ? p.nameOf(c.target) ?? hx(c.target) : '(indirect)');
    const facts = fl?.calls.get(c.at);
    // argument values only where they matter for the ranking, to keep the cost flat
    const args = facts && SINKISH.test(callee) ? facts.args.slice(0, Math.min(4, abi.argRegs.length)).map((v) => describeVal(p, v, fl, 2).text.slice(0, 80)) : [];
    return { at: hx(c.at), callee, args };
  }).sort((x, y) => parseInt(x.at, 16) - parseInt(y.at, 16));
  const off = p.mem.toOffset(af.addr);
  return {
    name: af.name, addr: hx(af.addr), ...(off >= 0 ? { fileOffset: off + p.img.fileOffset } : {}),
    insns, blocks: af.blocks.length, edges: af.blocks.reduce((n, b) => n + b.succ.length, 0),
    returns: af.blocks.filter((b) => b.exit === 'ret').length, calls,
  };
}

/**
 * Pair the functions the matcher left over when they sit alone in the same gap between two matched
 * neighbors on both sides (same count in the gap, paired in address order). Patched functions often
 * change too much for the fuzzy phase, and this is where they end up in a stripped build.
 */
function gapPairs(A: FingerprintSet, B: FingerprintSet, matches: FunctionMatch[]): FunctionMatch[] {
  const ma = new Map(matches.map((m) => [m.a, m.b]));
  const usedB = new Set(matches.map((m) => m.b));
  const sa = [...A.fps.keys()].sort((x, y) => x - y), sb = [...B.fps.keys()].sort((x, y) => x - y);
  const out: FunctionMatch[] = [];
  let i = 0;
  while (i < sa.length) {
    if (ma.has(sa[i]!)) { i++; continue; }
    let j = i;
    while (j < sa.length && !ma.has(sa[j]!)) j++;
    const prev = i > 0 ? ma.get(sa[i - 1]!) : undefined, next = j < sa.length ? ma.get(sa[j]!) : undefined;
    if (prev !== undefined && next !== undefined && prev < next) {
      const ga = sa.slice(i, j);
      const gb = sb.filter((x) => x > prev && x < next);
      if (ga.length === gb.length && ga.length <= 8 && gb.every((x) => !usedB.has(x))) {
        ga.forEach((x, k) => {
          const fa = A.fps.get(x)!, fb = B.fps.get(gb[k]!)!;
          const sim = similarity(fa, fb);
          if (sim >= 0.3) out.push({ a: x, b: gb[k]!, confidence: Math.round(Math.min(0.6, sim) * 100) / 100, method: 'neighbor', similarity: sim });
        });
      }
    }
    i = j;
  }
  return out;
}

function imports(p: Program): string[] { return [...new Set(p.img.imports.map((i) => i.name).filter(Boolean))].slice(0, 20000); }

/**
 * Patch diff of two builds of a native program: functions paired by the matcher, changed functions
 * ranked by security relevance (new bounds checks before copies, changed allocation sizes, new error
 * paths, dangerous calls removed, canaries and fortified calls), with side by side disassembly and
 * pseudo code, import and hardening changes. Returns a revlens/patchdiff@1 report.
 */
export async function disasmPatchDiff(input: PatchDiffOptions): Promise<PatchDiffReport> {
  const t0 = Date.now();
  const budgetMs = clampInt(input.budgetMs, 60000, 2000, 600000);
  const ba = await bytesOf(input.path, input.bytes);
  const bb = await bytesOf(input.path2, input.bytes2);
  const a = await openProgram({ ...input, bytes: ba });
  const b = await openProgram({ path: input.path2, bytes: bb, arch: (input.arch2 ?? input.arch) as never });
  const notes: string[] = [];
  if (a.arch !== b.arch) notes.push(`the two files have different architectures (${a.arch}, ${b.arch}); matching relies on names, strings and call graph`);
  const A: FingerprintSet = fingerprintAll(a, budgetMs * 0.3);
  const B: FingerprintSet = fingerprintAll(b, budgetMs * 0.3);
  const left = Math.max(1000, budgetMs * 0.75 - (Date.now() - t0));
  const matches = matchFunctions(A, B, { useNames: input.useNames ?? true, budgetMs: left });
  const gap = gapPairs(A, B, matches);
  if (gap.length) { matches.push(...gap); notes.push(`${gap.length} function pair${gap.length === 1 ? '' : 's'} matched by position between matched neighbors (method neighbor, low confidence)`); }
  const changed = matches.filter((m) => A.fps.get(m.a)!.exact !== B.fps.get(m.b)!.exact);
  // detail work goes first to pairs that touch copy, allocation or check routines, then small ones
  const touch = (m: typeof matches[number]) => [...A.fps.get(m.a)!.imports, ...B.fps.get(m.b)!.imports].some((n) => SINKISH.test(n) || /abort|exit|assert|stack_chk|fail|cookie/i.test(n));
  const order = changed.map((m) => ({ m, t: touch(m), n: A.fps.get(m.a)!.insns + B.fps.get(m.b)!.insns })).sort((x, y) => Number(y.t) - Number(x.t) || x.n - y.n);
  const maxF = clampInt(input.maxFunctions, 600, 1, 5000);
  const budget = new Budget(Math.max(1000, budgetMs - (Date.now() - t0)));
  const functions: PatchFunctionInput[] = [];
  let skipped = 0;
  for (const { m } of order) {
    if (functions.length >= maxF || budget.expired) { skipped++; continue; }
    const fa = a.analyze(m.a), fb = b.analyze(m.b);
    if (!fa || !fb) { skipped++; continue; }
    functions.push({ a: side(a, fa), b: side(b, fb), match: { method: m.method, confidence: m.confidence, similarity: Math.round(m.similarity * 1000) / 1000 } });
  }
  if (skipped) notes.push(`${skipped} changed function pairs were not analyzed in detail (maxFunctions or time budget)`);
  if (!A.complete || !B.complete) notes.push('fingerprinting ran out of time: some functions were not compared');
  const matchedA = new Set(matches.map((m) => m.a)), matchedB = new Set(matches.map((m) => m.b));
  const name = (x: string | undefined, d: string) => (x ? x.split(/[\\/]/).pop()! : d);
  const pinput: PatchDiffInput = {
    a: { name: input.nameA ?? name(input.path, 'old'), sha256: sha256(ba), format: a.img.format, arch: a.arch, size: ba.length },
    b: { name: input.nameB ?? name(input.path2, 'new'), sha256: sha256(bb), format: b.img.format, arch: b.arch, size: bb.length },
    functions, matched: matches.length, identical: matches.length - changed.length,
    onlyInA: [...A.fps.values()].filter((f) => !matchedA.has(f.addr)).slice(0, 200).map((f) => ({ name: f.name, addr: hx(f.addr), insns: f.insns })),
    onlyInB: [...B.fps.values()].filter((f) => !matchedB.has(f.addr)).slice(0, 200).map((f) => ({ name: f.name, addr: hx(f.addr), insns: f.insns })),
    importsA: imports(a), importsB: imports(b),
    complete: A.complete && B.complete && !skipped, notes,
  };
  if (input.hardening) {
    try { pinput.hardeningA = input.hardening(ba); pinput.hardeningB = input.hardening(bb); } catch (e) { notes.push(`hardening checks failed: ${(e as Error).message.slice(0, 200)}`); }
  }
  const report = rankPatch(pinput, { limit: input.limit, context: input.context, maxRows: input.maxRows });
  // side by side pseudo code for the top ranked functions
  const nPseudo = clampInt(input.pseudocode, 5, 0, 50);
  for (const f of report.functions.slice(0, nPseudo)) {
    if (f.score <= 0) break;
    try {
      const fa = a.analyze(parseInt(f.a.addr, 16)), fb = b.analyze(parseInt(f.b.addr, 16));
      if (!fa || !fb) continue;
      const la = liftFunction(a, fa, 300, a.flow(fa.addr)).text.split('\n');
      const lb = liftFunction(b, fb, 300, b.flow(fb.addr)).text.split('\n');
      f.pseudo = pseudoRows(la, lb, input.context ?? 3, input.maxRows ?? 400);
    } catch (e) { report.notes.push(`pseudo code for ${f.b.name} failed: ${(e as Error).message.slice(0, 120)}`); }
  }
  report.ms = Date.now() - t0;
  return report;
}
