// Structured C decompiler (TypeScript only, no Ghidra): lift -> SSA-lite -> structuring -> C.
// x86-64 (SysV and Win64) and AArch64 (AAPCS64). Other architectures use the light lifter.
import type { AnalyzedFunction } from '../types.js';
import type { Program } from '../analysis/program.js';
import { hx } from '../util.js';
import { liftBlocks, liftEnv, type LBlock } from './lift.js';
import { Ssa } from './ssa.js';
import { structure, type SAst, type SCond, type SNode, type StructureStats } from './structure.js';
import { negate, simplify, type Expr, type Stmt } from './ir.js';
import { inferTypes, typeName, type VType } from './types.js';
import { Printer } from './emit.js';

export interface DecompileOptions {
  maxLines?: number;
  /** functions larger than this are not decompiled (default 8000 instructions) */
  maxInsns?: number;
}

export interface DecompiledLine { text: string; addr?: string }

export interface DecompileResult {
  name: string;
  addr: string;
  arch: string;
  abi: string;
  signature: string;
  returnType: string;
  params: { name: string; reg: string; type: string }[];
  locals: { name: string; type: string; storage: string }[];
  code: string;
  /** every line of code with the address of the first instruction it came from */
  lines: DecompiledLine[];
  stats: StructureStats & { blocks: number; instructions: number; folded: number; truncated: boolean };
  /** honest notes on what this output does not model */
  notes: string[];
}

export const DECOMPILER_LIMITS = [
  'Integer code only: floating point and SIMD instructions are kept as __asm__ statements.',
  '8 and 16 bit register writes are modelled as full writes of the narrow value.',
  'Flags after add/inc/dec/shift use the sign of the result for signed and carry conditions (exact for cmp, test, sub and logic ops).',
  'Stack slots are named by their offset from the stack pointer at entry; no struct or array layouts are invented.',
  'Compiler idioms such as division by multiplication with a magic constant are not reversed.',
  'Types are basic: integer widths, pointers from dereferences, char * from strings and known library prototypes.',
];

export function canDecompile(p: Program): boolean { return p.arch === 'x86_64' || p.arch === 'arm64'; }

export function decompileFunction(p: Program, af: AnalyzedFunction, opts: DecompileOptions = {}): DecompileResult {
  const maxLines = opts.maxLines ?? 400;
  const arch = p.arch;
  if (!canDecompile(p)) throw new Error(`structured decompiler supports x86-64 and AArch64, not ${arch}`);
  if (af.insnCount > (opts.maxInsns ?? 8000)) throw new Error(`function too large to decompile (${af.insnCount} instructions)`);
  const env = liftEnv(p, af);
  const abi = p.abi();
  const fl = p.flow(af.addr);
  const params = fl ? fl.params : [];
  const blocks = liftBlocks(env);
  const notes: string[] = [];
  if (af.truncated) notes.push('analysis of this function was truncated; the output is partial');
  const isMain = af.name === 'main' || af.name === '_main' || af.name === 'wmain';
  const ssa = new Ssa(blocks, params, { retReg: abi.retReg, argRegs: abi.argRegs, entryLocs: [...abi.argRegs], ...(isMain ? { returnsValue: true } : {}) });
  const sres = ssa.run();
  const lb = ssa.blocks;
  const byId = new Map(lb.map((b) => [b.id, b] as const));

  // ----- build the abstract graph -----
  const term = (b: LBlock): Stmt | undefined => b.stmts[b.stmts.length - 1];
  const bodyLen = (b: LBlock): number => { const t = term(b); return t && (t.k === 'br' || t.k === 'switch') ? b.stmts.length - 1 : b.stmts.length; };
  const nodes: SNode[] = [];
  const switchExpr = new Map<number, { e: Expr; bias: number }>();
  const fusedAway = new Set<number>();
  for (const b of lb) {
    const t = term(b);
    const tgt = (k: string) => b.succ.find((e) => e.kind === k)?.to;
    if (t?.k === 'br') {
      const last = b.insns[b.insns.length - 1]!;
      const taken = tgt('true') ?? last.target;
      const not = tgt('false') ?? b.succ.find((e) => e.to !== taken)?.to;
      // a condition that folded to a constant is a plain jump (the other edge is dead)
      if (t.c.k === 'const' && taken !== undefined && not !== undefined) { b.stmts = b.stmts.slice(0, -1); nodes.push({ id: b.id, kind: 'jump', succ: [t.c.v !== 0 ? taken : not] }); continue; }
      if (taken !== undefined && not !== undefined) { nodes.push({ id: b.id, kind: 'cond', succ: [taken, not] }); continue; }
    }
    if (t?.k === 'switch') {
      const sw = af.switches?.find((x) => x.at === t.at);
      if (sw) {
        const groups = new Map<number, number[]>();
        sw.targets.forEach((to, i) => { const l = groups.get(to); if (l) l.push(i); else groups.set(to, [i]); });
        nodes.push({ id: b.id, kind: 'switch', succ: [...groups.keys()], cases: [...groups.entries()].map(([to, ix]) => ({ vals: ix, to })) });
        switchExpr.set(b.id, { e: t.e, bias: sw.bias ?? 0 });
        continue;
      }
    }
    if (t && (t.k === 'ret' || t.k === 'tail')) { nodes.push({ id: b.id, kind: 'ret', succ: [] }); continue; }
    if (t && (t.k === 'trap' || t.k === 'ijmp') || b.exit === 'noreturn' || b.exit === 'trap' || b.exit === 'invalid' || b.exit === 'indirect') { nodes.push({ id: b.id, kind: 'stop', succ: [] }); continue; }
    const succ = [...new Set(b.succ.map((e) => e.to))].filter((x) => byId.has(x));
    nodes.push(succ.length === 1 ? { id: b.id, kind: 'jump', succ } : succ.length === 0 ? { id: b.id, kind: 'stop', succ: [] } : { id: b.id, kind: 'cond', succ: succ.slice(0, 2) });
  }
  const nodeById = new Map(nodes.map((n) => [n.id, n] as const));
  // fuse "if (index > N) goto default" with the jump table that follows it
  for (const n of nodes) {
    if (n.kind !== 'switch') continue;
    const sb = byId.get(n.id)!;
    const preds = nodes.filter((x) => x.succ.includes(n.id));
    if (preds.length !== 1 || preds[0]!.kind !== 'cond') continue;
    const P = preds[0]!;
    const sw = af.switches?.find((x) => x.at === (term(sb) as Stmt).at);
    const pb = byId.get(P.id)!;
    if (!sw || sw.boundAt === undefined || !pb.insns.some((i) => i.address === sw.boundAt)) continue;
    const br = term(pb);
    if (br?.k !== 'br' || br.c.k !== 'cmp') continue;
    const D = P.succ.find((x) => x !== n.id)!;
    const fuse = bodyLen(sb) === 0;
    // the switched value: the compared operand, with a constant bias folded back in
    let e = br.c.a, bias = 0;
    // a temporary that only held "value - bias" for the compare and the table index: use its definition
    if (fuse && e.k === 'var') {
      const name = e.name;
      const di = pb.stmts.map((x, i) => ({ x, i })).reverse().find(({ x }) => x.k === 'set' && x.loc === name);
      if (di && di.x.k === 'set' && readCount(lb, name, br) === 0 && defCount(lb, name) === 1) { e = di.x.e; pb.stmts.splice(di.i, 1); }
    }
    // a variable defined once as "value - bias" (still read by the range check): switch on the value itself
    if (e.k === 'var' && sw.bias && defCount(lb, e.name) === 1) {
      const name = e.name;
      let def: Expr | undefined;
      for (const b2 of lb) for (const x of b2.stmts) if (x.k === 'set' && x.loc === name) def = x.e;
      const stable = (d: Expr) => { let ok = true; walkE(d, (x) => { if (x.k === 'var' && defCount(lb, x.name) > 1) ok = false; if (x.k === 'call' || x.k === 'load') ok = false; }); return ok; };
      if (def && def.k === 'bin' && def.b.k === 'const' && ((def.op === '-' && def.b.v === sw.bias) || (def.op === '+' && def.b.v === -sw.bias)) && stable(def.a)) e = def;
    }
    if (e.k === 'bin' && e.op === '-' && e.b.k === 'const') { bias = e.b.v; e = e.a; }
    else if (e.k === 'bin' && e.op === '+' && e.b.k === 'const') { bias = -e.b.v; e = e.a; }
    else if (sw.bias) { e = simplify({ k: 'bin', op: '+', a: e, b: { k: 'const', v: sw.bias, w: 8 }, w: 8 }); bias = sw.bias; }
    if (!fuse) {
      // keep the range check as an if; switch on the compared value when the switch block does not change it
      const vars = new Set<string>();
      walkE(e, (x) => { if (x.k === 'var') vars.add(x.name); });
      if (sb.stmts.some((x) => x.k === 'set' && vars.has(x.loc))) continue;
      // table holes that go where the range check goes are the switch's default, as in the source
      n.cases = (n.cases ?? []).map((c) => ({ vals: c.to === D && !c.vals.includes('default') ? ['default' as const] : c.vals.map((v) => (typeof v === 'number' ? v + bias : v)), to: c.to }));
      switchExpr.set(n.id, { e, bias: 0 });
      continue;
    }
    const cases = (n.cases ?? []).map((c) => ({ vals: c.vals.map((v) => (typeof v === 'number' ? v + bias : v)), to: c.to })).filter((c) => c.to !== D);
    cases.push({ vals: ['default'], to: D });
    P.kind = 'switch';
    P.succ = [...new Set(cases.map((c) => c.to))];
    P.cases = cases;
    switchExpr.set(P.id, { e, bias: 0 });
    pb.stmts = pb.stmts.slice(0, -1);
    fusedAway.add(n.id);
  }
  const finalNodes = nodes.filter((n) => !fusedAway.has(n.id));
  for (const n of finalNodes) if (n.kind === 'switch' && switchExpr.get(n.id)?.bias) {
    const se = switchExpr.get(n.id)!;
    switchExpr.set(n.id, { e: simplify({ k: 'bin', op: '+', a: se.e, b: { k: 'const', v: se.bias, w: 8 }, w: 8 }), bias: 0 });
    n.cases = n.cases!.map((c) => ({ ...c, vals: c.vals.map((v) => (typeof v === 'number' ? v + se.bias : v)) }));
  }
  void nodeById;

  // ----- types and names -----
  const slotW = new Map<number, number>();
  const noteSlot = (off: number, w: number) => slotW.set(off, Math.max(slotW.get(off) ?? 0, w));
  const visitSlots = (e: Expr) => {
    const walk = (x: Expr): void => {
      if (x.k === 'slot') noteSlot(x.off, x.w);
      if (x.k === 'saddr' && !slotW.has(x.off)) noteSlot(x.off, 0);
      for (const c of kids(x)) walk(c);
    };
    walk(e);
  };
  const allStmts: Stmt[] = [];
  for (const b of lb) for (const s of b.stmts) {
    allStmts.push(s);
    if (s.k === 'setv') noteSlot(s.off, s.w);
    for (const e of exprsOf(s)) visitSlots(e);
  }
  for (const se of switchExpr.values()) visitSlots(se.e);
  const isX86 = arch === 'x86_64';
  const slotName = (off: number): string => (off < 0 ? 'local_' + (-off).toString(16) : off === 0 ? 'stack_0' : (isX86 ? 'stack_arg_' : 'stack_') + off.toString(16));
  const varsForTypes = new Map<string, { w: number; kind: string }>(sres.vars);
  const types: Map<string, VType> = inferTypes(allStmts, varsForTypes, slotW, slotName);
  const printer = new Printer({
    types, slotName,
    slotWidth: (off) => { const w = slotW.get(off); return w ? w : undefined; },
    symSize: (a) => p.symAt.get(a)?.size,
  });

  // ----- structure -----
  const smallTerminal = (id: number) => {
    const b = byId.get(id);
    if (!b) return false;
    const t = term(b);
    if (!t || !(t.k === 'ret' || t.k === 'tail' || t.k === 'trap')) {
      // a short block that falls into a return (the structurer checks the whole chain)
      const n = nodes.find((x) => x.id === id);
      if (!(b.exit === 'noreturn' && b.stmts.length <= 2) && !(n?.kind === 'jump' && b.stmts.length <= 2)) return false;
    }
    return b.stmts.length <= 3 && b.stmts.every((s) => exprsOf(s).every((e) => printer.expr(e).length < 80));
  };
  const empty = (id: number) => { const b = byId.get(id); return !!b && bodyLen(b) === 0; };
  const entryId = lb[0]?.id ?? af.addr;
  const st = structure(finalNodes, entryId, { empty, smallTerminal });

  // ----- emit -----
  const lines: DecompiledLine[] = [];
  let truncated = false;
  const push = (indent: number, text: string, at?: number) => {
    if (lines.length >= maxLines) { truncated = true; return; }
    lines.push({ text: '  '.repeat(indent) + text, ...(at !== undefined ? { addr: hx(at) } : {}) });
  };
  const condExpr = (c: SCond): Expr => {
    if (c.k === 'leaf') {
      const b = byId.get(c.id);
      const t = b ? term(b) : undefined;
      return t?.k === 'br' ? t.c : { k: 'raw', text: '/* unknown condition */ __cond', w: 1 };
    }
    if (c.k === 'not') return negate(condExpr(c.c));
    return { k: c.k === 'and' ? 'land' : 'lor', a: condExpr(c.a), b: condExpr(c.b) };
  };
  const condAt = (c: SCond): number | undefined => { if (c.k === 'leaf') { const b = byId.get(c.id); const t = b ? term(b) : undefined; return t?.at; } return c.k === 'not' ? condAt(c.c) : condAt(c.a); };
  const label = (id: number) => 'L_' + id.toString(16);
  const emitList = (list: SAst[], ind: number): void => {
    for (const a of list) {
      switch (a.k) {
        case 'label': push(Math.max(0, ind - 1), `${label(a.id)}:`, a.id); break;
        case 'block': {
          const b = byId.get(a.id);
          if (!b) break;
          for (const s of b.stmts) {
            if (s.k === 'br' || s.k === 'switch') continue;
            for (const l of printer.stmt(s, sres.returnsValue)) push(ind, l, s.at);
          }
          if (b.exit === 'noreturn') push(ind, '// does not return', b.insns[b.insns.length - 1]?.address);
          break;
        }
        case 'if': {
          push(ind, `if (${printer.expr(simplify(condExpr(a.c)))}) {`, condAt(a.c));
          emitList(a.then, ind + 1);
          if (a.else) {
            if (a.else.length === 1 && a.else[0]!.k === 'if') { push(ind, '} else'); emitList(a.else, ind); continue; }
            push(ind, '} else {');
            emitList(a.else, ind + 1);
          }
          push(ind, '}');
          break;
        }
        case 'loop': {
          const c = a.c ? printer.expr(simplify(condExpr(a.c))) : 'true';
          if (a.form === 'dowhile') { push(ind, 'do {', a.head); emitList(a.body, ind + 1); push(ind, `} while (${c});`, a.c ? condAt(a.c) : undefined); }
          else { push(ind, `while (${c}) {`, a.c ? condAt(a.c) : a.head); emitList(a.body, ind + 1); push(ind, '}'); }
          break;
        }
        case 'switch': {
          const se = switchExpr.get(a.id);
          const b = byId.get(a.id);
          const t = b ? b.stmts.find((s) => s.k === 'switch') : undefined;
          push(ind, `switch (${se ? printer.expr(se.e) : 'index'}) {`, t?.at ?? a.id);
          const asChar = !!se && isCharExpr(se.e, lb);
          const key = (c: { vals: (number | 'default')[] }) => { const n = c.vals.filter((v): v is number => v !== 'default'); return n.length ? Math.min(...n) : Infinity; };
          // case bodies never fall through (each ends in break, return, continue or goto), so order by value
          const cases = [...a.cases].sort((x, y) => key(x) - key(y));
          for (const c of cases) {
            const vals = [...c.vals].sort((x, y) => (x === 'default' ? 1 : y === 'default' ? -1 : (x as number) - (y as number)));
            const shown = vals.slice(0, 16).map((v) => (v === 'default' ? 'default:' : `case ${caseLabel(v, asChar)}:`));
            push(ind, shown.join(' ') + (vals.length > 16 ? ` /* +${vals.length - 16} more values */` : ''));
            emitList(c.body, ind + 1);
          }
          push(ind, '}');
          break;
        }
        case 'break': push(ind, 'break;'); break;
        case 'continue': push(ind, 'continue;'); break;
        case 'goto': push(ind, `goto ${label(a.to)};`); break;
      }
    }
  };
  emitList(st.ast, 1);
  forLoops(lines);
  if (!sres.returnsValue && !isMain && lines.length && lines[lines.length - 1]!.text === '  return;') lines.pop();

  // ----- signature and declarations -----
  const retW = sres.retW;
  const retType = isMain ? 'int' : sres.returnsValue ? (retTypeOf(lb, types) ?? typeName({ w: retW || 8 })) : 'void';
  const paramList = sres.params.map((r, i) => ({ name: 'a' + (i + 1), reg: r, type: typeName(types.get('a' + (i + 1)) ?? { w: 8 }) }));
  const sig = `${retType} ${safeName(af.name)}(${paramList.length ? paramList.map((x) => `${x.type}${x.type.endsWith('*') ? '' : ' '}${x.name}`).join(', ') : 'void'})`;
  const locals: { name: string; type: string; storage: string }[] = [];
  const used = new Set<string>();
  for (const l of lines) for (const m of l.text.matchAll(/\b(v\d+|local_[0-9a-f]+|stack_(?:arg_)?[0-9a-f]+|__undef_\w+|[re]?[a-z]x|r1[0-5]|x\d+)\b/g)) used.add(m[1]!);
  for (const [n, v] of sres.vars) {
    if (v.kind === 'param' || !used.has(n)) continue;
    const t = typeName(types.get(n) ?? { w: v.w });
    locals.push({ name: n, type: t, storage: v.kind === 'reg' ? 'register value at entry' : v.kind === 'undef' ? 'register clobbered by a call' : '' });
  }
  for (const [off] of [...slotW.entries()].sort((a, b) => a[0] - b[0])) {
    const n = slotName(off);
    if (!used.has(n)) continue;
    locals.push({ name: n, type: typeName(types.get(n) ?? { w: slotW.get(off) || 8 }), storage: `[sp${off < 0 ? '-' : '+'}${hx(Math.abs(off))}] at entry` });
  }
  const header: DecompiledLine[] = [
    { text: `// ${af.name} @ ${hx(af.addr)}: ${af.insnCount} instructions, ${af.blocks.length} blocks; structured decompile (${arch}, ${abi.name})` },
    { text: `${sig}`, addr: hx(af.addr) },
    { text: '{' },
    ...locals.map((l) => ({ text: `  ${l.type}${l.type.endsWith('*') ? '' : ' '}${l.name};${l.storage ? ' // ' + l.storage : ''}` })),
    ...(locals.length ? [{ text: '' }] : []),
  ];
  const all = [...header, ...lines, ...(truncated ? [{ text: `  // ... truncated after ${maxLines} lines` }] : []), { text: '}' }];
  if (st.stats.gotos) notes.push(`${st.stats.gotos} goto(s) remain where the control flow is not structured (irreducible or shared code)`);
  return {
    name: af.name, addr: hx(af.addr), arch, abi: abi.name, signature: sig, returnType: retType,
    params: paramList, locals,
    code: all.map((l) => l.text).join('\n'),
    lines: all,
    stats: { ...st.stats, blocks: af.blocks.length, instructions: af.insnCount, folded: sres.folded, truncated },
    notes,
  };
}

/** X = INIT; while (C) { ...; X++; }  ->  for (X = INIT; C; X++) { ... } (text level, conservative) */
function forLoops(lines: DecompiledLine[]): void {
  const ind = (l: string) => l.length - l.trimStart().length;
  for (let i = 1; i < lines.length; i++) {
    const w = /^while \((.+)\) \{$/.exec(lines[i]!.text.trim());
    if (!w || w[1] === 'true') continue;
    const init = /^([A-Za-z_]\w*) = (.+);$/.exec(lines[i - 1]!.text.trim());
    if (!init || ind(lines[i - 1]!.text) !== ind(lines[i]!.text)) continue;
    const X = init[1]!;
    if (!new RegExp(`\\b${X}\\b`).test(w[1]!)) continue;
    const base = ind(lines[i]!.text);
    let end = -1;
    for (let k = i + 1; k < lines.length; k++) { const t = lines[k]!.text; if (ind(t) === base && t.trim() === '}') { end = k; break; } if (ind(t) <= base && t.trim()) break; }
    if (end < 0) continue;
    const stepL = lines[end - 1]!;
    const step = new RegExp(`^${X}(\\+\\+|--| [+-]= .+);$`).exec(stepL.text.trim());
    if (!step || ind(stepL.text) !== base + 2) continue;
    const body = lines.slice(i + 1, end - 1);
    if (body.some((l) => /\bcontinue;/.test(l.text) || /^\s*L_[0-9a-f]+:/.test(l.text))) continue;
    const head = lines[i]!;
    lines.splice(end - 1, 1);
    lines.splice(i - 1, 2, { text: ' '.repeat(base) + `for (${X} = ${init[2]}; ${w[1]}; ${stepL.text.trim().slice(0, -1)}) {`, ...(head.addr ? { addr: head.addr } : lines[i - 1]!.addr ? { addr: lines[i - 1]!.addr! } : {}) });
    i--;
  }
}

function readCount(lb: LBlock[], name: string, skip: Stmt): number {
  let n = 0;
  for (const b of lb) for (const s of b.stmts) {
    if (s === skip || s.k === 'switch') continue;
    for (const e of exprsOf(s)) walkE(e, (x) => { if (x.k === 'var' && x.name === name) n++; });
  }
  return n;
}

function defCount(lb: LBlock[], name: string): number {
  let n = 0;
  for (const b of lb) for (const s of b.stmts) if (s.k === 'set' && s.loc === name) n++;
  return n;
}

function walkE(e: Expr, f: (x: Expr) => void): void { f(e); for (const c of kids(e)) walkE(c, f); }

/** the switched value is a character: a byte loaded from memory (directly or through one variable) */
function isCharExpr(e: Expr, lb: LBlock[]): boolean {
  const byteLoad = (x: Expr): boolean => (x.k === 'load' && x.w === 1) || (x.k === 'cast' && byteLoad(x.a));
  if (byteLoad(e)) return true;
  if (e.k !== 'var') return false;
  const defs: Expr[] = [];
  for (const b of lb) for (const s of b.stmts) if (s.k === 'set' && s.loc === e.name) defs.push(s.e);
  return defs.length > 0 && defs.every(byteLoad);
}

function caseLabel(v: number, asChar: boolean): string {
  if (asChar && v >= 0x20 && v < 0x7f) { const c = String.fromCharCode(v); return c === "'" || c === '\\' ? `'\\${c}'` : `'${c}'`; }
  return Math.abs(v) > 0xffff ? (v < 0 ? '-0x' + (-v).toString(16) : '0x' + v.toString(16)) : String(v);
}

function retTypeOf(lb: LBlock[], types: Map<string, VType>): string | undefined {
  for (const b of lb) for (const s of b.stmts) if (s.k === 'ret' && s.e?.k === 'var') { const t = types.get(s.e.name); if (t?.ptr) return typeName(t); }
  return undefined;
}

function safeName(n: string): string { return /^[A-Za-z_][A-Za-z0-9_]*$/.test(n) ? n : n.replace(/[^A-Za-z0-9_]/g, '_').replace(/^(?=\d)/, '_'); }

function exprsOf(s: Stmt): Expr[] {
  switch (s.k) {
    case 'set': case 'setv': case 'expr': case 'tail': case 'ijmp': case 'switch': return [s.e];
    case 'store': return [s.addr, s.e];
    case 'ret': return s.e ? [s.e] : [];
    case 'br': return [s.c];
    default: return [];
  }
}

function kids(x: Expr): Expr[] {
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
