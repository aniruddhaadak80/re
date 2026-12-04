// Capability matching: evaluates capa format rules over instruction, basic block, function and file
// scopes of a Program, bottom up, so higher scopes see the features and rule matches of the scopes
// they contain. Every match carries the addresses (and file offsets) of the features that made it.
import type { AnalyzedFunction, BasicBlock, Insn } from '../types.js';
import { Program } from '../analysis/program.js';
import { Budget, hx } from '../util.js';
import type { CapRule, Feature, RuleNode, Scope } from './rules.js';
import { SCOPES } from './rules.js';
import {
  FeatureSet, blockCharacteristics, embeddedPEs, fileLoc, fileStrings, functionCharacteristics, insnFeatures, makeContext, MAX_LOCS, type FileContext,
} from './features.js';

export interface EvidenceItem { feature: string; locs: number[] }
interface Result { ok: boolean; ev: EvidenceItem[] }
const NO: Result = { ok: false, ev: [] };

/** One place a rule matched: the scope instance and the evidence inside it. */
export interface RawMatch { scope: Scope; at: number; func?: number; ev: EvidenceItem[] }

export interface EngineOptions {
  /** time budget for the function pass, ms (default 15000) */
  budgetMs?: number;
  /** stop after this many functions (default 20000) */
  maxFunctions?: number;
}

export interface EngineResult {
  matches: Map<string, RawMatch[]>;
  functionsAnalyzed: number;
  functionsTotal: number;
  complete: boolean;
  notes: string[];
}

/** Instances below a scope, for subscope nodes inside a rule. */
interface Children { blocks?: { b: BasicBlock; fs: FeatureSet; insns: { ins: Insn; fs: FeatureSet }[] }[]; insns?: { ins: Insn; fs: FeatureSet }[] }

interface EvalCtx {
  fs: FeatureSet;
  globals: Set<string>;
  children: Children;
  scope: Scope;
}

function locsOf(fs: FeatureSet, key: string): number[] | undefined { return fs.m.get(key); }

function evalFeature(f: Feature, c: EvalCtx): Result {
  const fs = c.fs;
  const hit = (key: string): Result => { const l = locsOf(fs, key); return l ? { ok: true, ev: [{ feature: f.text, locs: l }] } : NO; };
  switch (f.kind) {
    case 'os': case 'arch': case 'format': {
      const v = String(f.value);
      return c.globals.has(`${f.kind}:${v}`) || (f.kind === 'os' && v === 'any') ? { ok: true, ev: [] } : NO;
    }
    case 'api': {
      const r = hit(f.lib ? `api:${f.lib}.${f.value}` : `api:${f.value}`);
      // a file scope rule sees imports where a function rule sees calls
      return r.ok || c.scope !== 'file' ? r : hit(f.lib ? `import:${f.lib}.${f.value}` : `import:${f.value}`);
    }
    case 'import': return hit(f.lib ? `import:${f.lib}.${f.value}` : `import:${f.value}`);
    case 'export': return hit(`export:${f.value}`);
    case 'section': return hit(`section:${f.value}`);
    case 'mnemonic': return hit(`mnemonic:${f.value}`);
    case 'characteristic': return hit(`characteristic:${f.value}`);
    case 'number': return hit(`number:${f.value}`);
    case 'offset': return hit(`offset:${f.value}`);
    case 'match': return hit(`match:${f.value}`);
    case 'string': {
      if (f.re) {
        for (const [s, l] of fs.strings) { f.re.lastIndex = 0; if (f.re.test(s)) return { ok: true, ev: [{ feature: `${f.text} ("${s.slice(0, 80)}")`, locs: l }] }; }
        return NO;
      }
      const l = fs.strings.get(String(f.value));
      return l ? { ok: true, ev: [{ feature: f.text, locs: l }] } : NO;
    }
    case 'substring': {
      const v = String(f.value);
      for (const [s, l] of fs.strings) if (s.includes(v)) return { ok: true, ev: [{ feature: `${f.text} ("${s.slice(0, 80)}")`, locs: l }] };
      return NO;
    }
    case 'bytes': {
      const want = f.bytes!;
      const locs: number[] = [];
      for (const b of fs.bytes) {
        if (b.data.length < want.length) continue;
        let ok = true;
        for (let i = 0; i < want.length; i++) if (b.data[i] !== want[i]) { ok = false; break; }
        if (ok && locs.length < MAX_LOCS) locs.push(b.at);
      }
      return locs.length ? { ok: true, ev: [{ feature: f.text, locs }] } : NO;
    }
    case 'basic blocks': case 'unsupported': return NO;
  }
}

function countFeature(f: Feature, c: EvalCtx): number {
  if (f.kind === 'basic blocks') return c.children.blocks?.length ?? 0;
  if (f.kind === 'string' || f.kind === 'substring') {
    let n = 0;
    for (const [s, l] of c.fs.strings) if (f.kind === 'substring' ? s.includes(String(f.value)) : f.re ? (f.re.lastIndex = 0, f.re.test(s)) : s === f.value) n += l.length;
    return n;
  }
  const r = evalFeature(f, c);
  return r.ok ? r.ev.reduce((n, e) => n + e.locs.length, 0) : 0;
}

function evalNode(n: RuleNode, c: EvalCtx): Result {
  switch (n.op) {
    case 'feature': return evalFeature(n.f, c);
    case 'and': {
      const ev: EvidenceItem[] = [];
      for (const ch of n.children) { const r = evalNode(ch, c); if (!r.ok) return NO; ev.push(...r.ev); }
      return { ok: true, ev };
    }
    case 'or': {
      for (const ch of n.children) { const r = evalNode(ch, c); if (r.ok) return r; }
      return NO;
    }
    case 'not': return evalNode(n.child, c).ok ? NO : { ok: true, ev: [] };
    case 'some': {
      const ev: EvidenceItem[] = [];
      let k = 0;
      for (const ch of n.children) { const r = evalNode(ch, c); if (r.ok) { k++; ev.push(...r.ev); } }
      return k >= n.min ? { ok: true, ev } : NO;
    }
    case 'count': {
      const k = countFeature(n.f, c);
      if (k < n.min || k > n.max) return NO;
      if (k === 0 || n.f.kind === 'basic blocks') return { ok: true, ev: n.f.kind === 'basic blocks' ? [{ feature: `count(basic blocks) = ${k}`, locs: [] }] : [] };
      const r = evalFeature(n.f, c);
      return { ok: true, ev: r.ev.map((e) => ({ ...e, feature: `count(${n.f.text}) = ${k}` })) };
    }
    case 'scope': {
      // evaluate the child on each instance of the inner scope; first one that matches wins
      if (n.scope === 'basic block') {
        for (const b of c.children.blocks ?? []) {
          const r = evalNode(n.child, { ...c, fs: b.fs, scope: 'basic block', children: { insns: b.insns } });
          if (r.ok) return r;
        }
        return NO;
      }
      if (n.scope === 'instruction') {
        const insns = c.children.insns ?? (c.children.blocks ?? []).flatMap((b) => b.insns);
        for (const i of insns) {
          const r = evalNode(n.child, { ...c, fs: i.fs, scope: 'instruction', children: {} });
          if (r.ok) return r;
        }
        return NO;
      }
      // function or file subscopes inside a smaller scope cannot be evaluated
      return n.scope === c.scope ? evalNode(n.child, c) : NO;
    }
  }
}

/**
 * AArch64 and ARM build 32 and 64 bit constants with mov/movz followed by movk (and movw/movt on ARM).
 * The combined value is added as a number at the instruction that completes it, so rules can match
 * constants such as 0xEDB88320 on ARM the way they do on x86.
 */
function armWideConstant(ins: Insn, regs: Map<string, number>, fs: FeatureSet): void {
  const m = /^([wxr]\d+|ip|fp|lr), #(0x[0-9a-f]+|\d+)(?:, lsl #(\d+))?$/.exec(ins.operands);
  const mn = ins.mnemonic;
  if (!m || !/^(mov|movz|movk|movw|movt)$/.test(mn)) { const dst = /^([wxr]\d+)/.exec(ins.operands)?.[1]; if (dst) regs.delete(dst); return; }
  const reg = m[1]!.replace(/^x/, 'w');
  const imm = m[2]!.startsWith('0x') ? parseInt(m[2]!, 16) : parseInt(m[2]!, 10);
  const shift = m[3] ? parseInt(m[3], 10) : mn === 'movt' ? 16 : 0;
  if (mn === 'movk' || mn === 'movt') {
    const cur = regs.get(reg);
    if (cur === undefined) return;
    const v = Number((BigInt(cur) & ~(0xffffn << BigInt(shift))) | (BigInt(imm) << BigInt(shift)));
    regs.set(reg, v);
    fs.add(`number:${v}`, ins.address);
  } else regs.set(reg, imm * 2 ** shift);
}

/** Rules grouped by scope, each group in dependency order (rules a rule matches come first). */
export function planRules(rules: CapRule[]): { byScope: Map<Scope, CapRule[]>; problems: { rule: string; message: string }[] } {
  const problems: { rule: string; message: string }[] = [];
  const byName = new Map(rules.map((r) => [r.name, r]));
  const providers = (dep: string, self: CapRule): CapRule[] => {
    const exact = byName.get(dep);
    if (exact) return exact === self ? [] : [exact];
    return rules.filter((r) => r !== self && r.namespace && (r.namespace === dep || r.namespace.startsWith(dep + '/')));
  };
  const rank = (s: Scope) => SCOPES.indexOf(s);
  const order: CapRule[] = [];
  const state = new Map<string, 1 | 2>();
  const bad = new Set<string>();
  const visit = (r: CapRule, path: string[]): boolean => {
    const s = state.get(r.name);
    if (s === 2) return !bad.has(r.name);
    if (s === 1) { problems.push({ rule: r.name, message: `circular match: ${[...path, r.name].join(' -> ')}` }); bad.add(r.name); return false; }
    state.set(r.name, 1);
    let ok = true;
    for (const d of r.deps) {
      const ps = providers(d, r);
      if (!ps.length) { problems.push({ rule: r.name, message: `match "${d}" names no rule or namespace` }); continue; }
      for (const pr of ps) {
        if (rank(pr.scope) > rank(r.scope)) problems.push({ rule: r.name, message: `match "${d}" is a ${pr.scope} rule, which a ${r.scope} rule cannot see` });
        if (!visit(pr, [...path, r.name])) ok = false;
      }
    }
    state.set(r.name, 2);
    if (!ok) bad.add(r.name);
    order.push(r);
    return ok;
  };
  for (const r of rules) visit(r, []);
  const byScope = new Map<Scope, CapRule[]>(SCOPES.map((s) => [s, []]));
  for (const r of order) if (!bad.has(r.name)) byScope.get(r.scope)!.push(r);
  return { byScope, problems };
}

function addMatch(fs: FeatureSet, r: CapRule, loc: number): void {
  fs.add(`match:${r.name}`, loc);
  if (r.namespace) {
    const parts = r.namespace.split('/');
    for (let i = 1; i <= parts.length; i++) fs.add(`match:${parts.slice(0, i).join('/')}`, loc);
  }
}

function osOf(p: Program | undefined, bytes: Uint8Array): string {
  if (!p) return 'any';
  if (p.img.format === 'pe') return 'windows';
  if (p.img.format === 'macho') return 'macos';
  if (p.img.format === 'elf') {
    const abi = bytes[7];
    return abi === 9 ? 'freebsd' : abi === 12 ? 'openbsd' : abi === 2 ? 'netbsd' : abi === 6 ? 'solaris' : 'linux';
  }
  return 'any';
}

const ARCH: Record<string, string> = { x86: 'i386', x86_64: 'amd64', arm64: 'aarch64', arm: 'arm' };

/** Runs the rules over a program (or, for files RevLens cannot disassemble, over the raw bytes at file scope). */
export function runEngine(p: Program | undefined, bytes: Uint8Array, rules: CapRule[], opts: EngineOptions = {}): EngineResult & { problems: { rule: string; message: string }[] } {
  const { byScope, problems } = planRules(rules);
  const matches = new Map<string, RawMatch[]>();
  const notes: string[] = [];
  const record = (r: CapRule, m: RawMatch) => {
    let l = matches.get(r.name);
    if (!l) { l = []; matches.set(r.name, l); }
    if (l.length < 64) l.push(m);
  };
  const globals = new Set<string>([`os:${osOf(p, bytes)}`, `format:${p ? p.img.format : 'raw'}`]);
  if (p) globals.add(`arch:${ARCH[p.img.arch] ?? p.img.arch}`);
  if (p?.img.format === 'pe' && p.img.imports.some((i) => /^mscoree\.dll$/i.test(i.library ?? ''))) globals.add('format:dotnet');

  const fileFs = new FeatureSet();
  const instRules = byScope.get('instruction')!;
  const bbRules = byScope.get('basic block')!;
  const fnRules = byScope.get('function')!;
  let analyzed = 0;
  let total = 0;
  let complete = true;

  if (p && p.decoder && (instRules.length || bbRules.length || fnRules.length)) {
    const ctx: FileContext = makeContext(p);
    p.discover();
    if (!p.discoveryComplete) notes.push('function discovery hit its time budget; some functions may be missing');
    const isStubSection = (a: number) => /^(\.plt|\.iplt|__stubs|__stub_helper|\.MIPS\.stubs)/.test(p.mem.sectionName(a) ?? '');
    // stubs the loader could not name (stripped PIE builds): a few instructions that load one import slot and jump
    for (const f of p.functions.values()) {
      if (f.isImportStub || !isStubSection(f.addr)) continue;
      const af = p.analyzeTransient(f.addr);
      const slot = af && af.insnCount <= 8 ? af.dataRefs.find((d) => d.kind === 'import-slot') : undefined;
      if (slot?.value) ctx.stubAlias.set(f.addr, slot.value);
    }
    const funcs = [...p.functions.values()].filter((f) => !f.isImportStub && !isStubSection(f.addr)).sort((a, b) => a.addr - b.addr);
    total = funcs.length;
    const budget = new Budget(opts.budgetMs ?? 15_000);
    const maxF = opts.maxFunctions ?? 20_000;
    for (const f of funcs) {
      if (budget.expired || analyzed >= maxF) { complete = false; notes.push(`stopped after ${analyzed} of ${total} functions (${budget.expired ? 'time budget' : 'function limit'}); raise budgetMs for a full pass`); break; }
      const af: AnalyzedFunction | undefined = p.analyzeTransient(f.addr);
      analyzed++;
      if (!af || !af.blocks.length) continue;
      const dataAt = new Map<number, AnalyzedFunction['dataRefs']>();
      for (const d of af.dataRefs) { const l = dataAt.get(d.at); if (l) l.push(d); else dataAt.set(d.at, [d]); }
      const callAt = new Map(af.calls.map((c) => [c.at, c]));
      const fnFs = new FeatureSet();
      const blocks: NonNullable<Children['blocks']> = [];
      for (const b of af.blocks) {
        const bbFs = new FeatureSet();
        const insns: { ins: Insn; fs: FeatureSet }[] = [];
        const wide = new Map<string, number>();
        for (const ins of b.insns) {
          const ifs = insnFeatures(ctx, af, ins, dataAt, callAt);
          armWideConstant(ins, wide, ifs);
          for (const r of instRules) {
            const res = evalNode(r.node, { fs: ifs, globals, children: {}, scope: 'instruction' });
            if (res.ok) { record(r, { scope: 'instruction', at: ins.address, func: af.addr, ev: res.ev }); addMatch(ifs, r, ins.address); }
          }
          insns.push({ ins, fs: ifs });
          bbFs.merge(ifs);
        }
        blockCharacteristics(b, bbFs);
        for (const r of bbRules) {
          const res = evalNode(r.node, { fs: bbFs, globals, children: { insns }, scope: 'basic block' });
          if (res.ok) { record(r, { scope: 'basic block', at: b.start, func: af.addr, ev: res.ev }); addMatch(bbFs, r, b.start); }
        }
        blocks.push({ b, fs: bbFs, insns });
        fnFs.merge(bbFs);
      }
      functionCharacteristics(af, fnFs);
      for (const r of fnRules) {
        const res = evalNode(r.node, { fs: fnFs, globals, children: { blocks }, scope: 'function' });
        if (res.ok) { record(r, { scope: 'function', at: af.addr, func: af.addr, ev: res.ev }); addMatch(fnFs, r, af.addr); }
      }
      // the file scope sees which rules matched in functions, not raw instruction features
      for (const [k, v] of fnFs.m) if (k.startsWith('match:')) for (const x of v) fileFs.add(k, x);
    }
  } else if (p && !p.decoder) notes.push(`no disassembler for ${p.img.arch}; only file scope rules ran`);
  else if (!p) notes.push('not an ELF, PE or Mach-O file RevLens can disassemble; only file scope rules ran');

  // file scope features
  if (p) {
    for (const imp of p.img.imports) {
      const loc = imp.slot ?? imp.stub ?? 0;
      const lib = imp.library?.toLowerCase().replace(/\.(dll|so(\.\d+)*|dylib)$/, '').replace(/^.*\//, '');
      const n = imp.name;
      const lower = n.replace(/@.*$/, '').replace(/^(__imp_)?_*/, '').toLowerCase();
      for (const a of /[a-z0-9][AW]$/.test(n.replace(/@.*$/, '')) ? [lower, lower.slice(0, -1)] : [lower]) {
        fileFs.add(`import:${a}`, loc);
        if (lib) fileFs.add(`import:${lib}.${a}`, loc);
      }
    }
    for (const s of p.img.symbols) {
      if (s.source === 'export' || (s.source === 'dynsym' && !s.local && s.kind === 'func' && s.addr)) fileFs.add(`export:${s.name}`, s.addr);
    }
    for (const s of p.img.sections) if (s.name) fileFs.add(`section:${s.name}`, s.vaddr || fileLoc(s.offset));
  }
  for (const s of fileStrings(bytes)) fileFs.addString(s.value, fileLoc(s.off));
  for (const off of embeddedPEs(bytes)) fileFs.add('characteristic:embedded pe', fileLoc(off));
  for (const r of byScope.get('file')!) {
    const res = evalNode(r.node, { fs: fileFs, globals, children: {}, scope: 'file' });
    if (res.ok) { record(r, { scope: 'file', at: 0, ev: res.ev }); addMatch(fileFs, r, 0); }
  }
  return { matches, functionsAnalyzed: analyzed, functionsTotal: total, complete, notes, problems };
}

/** File offset of a location (VA or encoded file offset), when it maps to file bytes. */
export function locToOffset(p: Program | undefined, loc: number): number | undefined {
  if (loc < 0) return -loc - 1;
  if (!p) return undefined;
  const o = p.mem.toOffset(loc);
  return o >= 0 ? o + p.img.fileOffset : undefined;
}

export function locLabel(loc: number): string { return loc < 0 ? `file+${hx(-loc - 1)}` : hx(loc); }
