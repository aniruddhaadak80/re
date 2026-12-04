// Evidence packs: the only facts a model may cite. Each fact has a short id (E1, E2, ...), a
// human line, the address and file offset it rests on, and a byte-level @revlens/core Claim that
// the verifier re-runs against the file. Nothing in a pack is invented: every fact comes from a
// RevLens parser or the disassembler, and the file bytes never leave the machine (only these
// short facts are put in a prompt).

import { sha256, verifyClaim, type Claim, type Report } from '@revlens/core';
import { openProgram, resolveFunction, summarizeFunction, liftFunction, type Program, type BinaryInput } from '@revlens/disasm';

export const PACK_SCHEMA = 'revlens/evidence-pack@1';

export type FactKind = 'file' | 'function' | 'call' | 'import' | 'string' | 'insn' | 'section' | 'finding' | 'export';

export interface Fact {
  id: string;
  kind: FactKind;
  /** one line a person or a model reads */
  text: string;
  /** virtual address as 0x hex, when the fact is about code or data in memory */
  addr?: string;
  /** file offset of the bytes behind the fact */
  offset?: number;
  /** length of the byte range behind the fact */
  length?: number;
  /** the name, string or symbol the fact is about */
  value?: string;
  /** for calls: the callee address */
  target?: string;
  /** byte-level check re-run by the verifier */
  check?: Claim;
}

export interface EvidencePack {
  schema: typeof PACK_SCHEMA;
  scope: 'function' | 'binary';
  file: { name?: string; sha256: string; size: number; format?: string; arch?: string };
  /** for function packs */
  function?: { name: string; addr: string; start: number; end: number; size: number; fileOffset?: number; autoNamed: boolean; /** every immediate the function uses, as 0x hex (mentionable without a citation problem) */ constants?: string[] };
  facts: Fact[];
  /** pseudo code shown to the model as context; it is not citable */
  context?: string;
  /** names a statement may mention without a citation problem (functions, callees, imports) */
  knownNames: string[];
  limits: { factsTruncated: boolean; contextTruncated: boolean };
}

const MAX_FACTS = 96;
const MAX_STRING = 200;
const MAX_CONTEXT_LINES = 160;

const hx = (n: number) => '0x' + n.toString(16);
const enc = new TextEncoder();
function toHex(b: Uint8Array): string { let s = ''; for (const c of b) s += c.toString(16).padStart(2, '0'); return s; }

/** Names a disassembler or decompiler makes up for functions it found without a symbol. */
export function isAutoName(name: string): boolean {
  return /^(sub|fcn|FUN|func|fn|loc|j_sub|nullsub|unknown)[_.]?[0-9a-fA-F]+$/i.test(name) || /^entry\d*$/.test(name) || name === '' || /^0x[0-9a-f]+$/i.test(name);
}

class FactList {
  readonly facts: Fact[] = [];
  truncated = false;
  private keys = new Set<string>();
  add(f: Omit<Fact, 'id'>, key: string): Fact | undefined {
    if (this.keys.has(key)) return this.facts.find((x) => (x as Fact & { _k?: string })._k === key);
    if (this.facts.length >= MAX_FACTS) { this.truncated = true; return undefined; }
    const fact = { id: `E${this.facts.length + 1}`, ...f } as Fact;
    Object.defineProperty(fact, '_k', { value: key, enumerable: false });
    this.keys.add(key);
    this.facts.push(fact);
    return fact;
  }
}

/** File offset of a virtual address, or undefined when no file bytes back it. */
export function fileOffsetOf(p: Program, addr: number): number | undefined {
  const o = p.mem.toOffset(addr);
  return o >= 0 ? o + p.img.fileOffset : undefined;
}

function stringBytesAt(bytes: Uint8Array, offset: number, value: string): { hex: string; length: number } | undefined {
  const a = enc.encode(value);
  if (offset + a.length <= bytes.length && toHex(bytes.subarray(offset, offset + a.length)) === toHex(a)) return { hex: toHex(a), length: a.length };
  const w = new Uint8Array(value.length * 2);
  for (let i = 0; i < value.length; i++) { const c = value.charCodeAt(i); w[i * 2] = c & 0xff; w[i * 2 + 1] = c >> 8; }
  if (offset + w.length <= bytes.length && toHex(bytes.subarray(offset, offset + w.length)) === toHex(w)) return { hex: toHex(w), length: w.length };
  return undefined;
}

export interface FunctionPackOptions extends Omit<BinaryInput, 'path' | 'bytes'> {
  name?: string;
  /** the core report, when the caller has one: lets import facts be checked against the parsed import table */
  report?: Report;
  maxContextLines?: number;
}

/**
 * Build the evidence pack for one native function: its entry bytes, every call site with the
 * callee (import names resolved), string references with their file offsets, and constants
 * at the instructions that load them.
 */
export async function buildFunctionPack(bytes: Uint8Array, fn: string | number, opts: FunctionPackOptions = {}): Promise<EvidencePack> {
  const p = await openProgram({ ...opts, bytes });
  const f = resolveFunction(p, fn);
  if (!f) throw new Error(`function not found: ${fn}`);
  const af = p.resolveIndirect(f.addr) ?? p.analyze(f.addr);
  if (!af) throw new Error(`cannot analyze ${f.name} (no decoder for ${p.img.arch} or not code)`);
  const summary = summarizeFunction(p, af);
  const insns = af.blocks.flatMap((b) => b.insns).sort((a, b) => a.address - b.address);
  const start = af.addr;
  const end = insns.length ? Math.max(...insns.map((i) => i.address + i.size)) : start + (af.size ?? 0);
  const L = new FactList();
  const fileOff = fileOffsetOf(p, start);
  const head = insns.slice(0, 4);
  const headHex = head.map((i) => i.bytes).join('').slice(0, 64);
  const autoNamed = isAutoName(af.name);
  L.add({
    kind: 'function', value: af.name, addr: hx(start), offset: fileOff, length: headHex.length / 2,
    text: `function ${af.name} at ${hx(start)}${fileOff !== undefined ? ` (file offset ${hx(fileOff)})` : ''}: ${summary.instructions} instructions, ${summary.blocks} basic blocks, ${summary.loops} loop back edges, cyclomatic complexity ${summary.cyclomaticComplexity}${summary.leaf ? ', calls nothing' : ''}`,
    ...(fileOff !== undefined && headHex ? { check: { kind: 'bytes-at', offset: fileOff, hex: headHex } as Claim } : {}),
  }, 'fn');

  const insnAt = new Map(insns.map((i) => [i.address, i]));
  const importNames = new Set<string>();
  for (const c of af.calls.slice(0, 64)) {
    const ins = insnAt.get(c.at);
    const off = fileOffsetOf(p, c.at);
    const imp = c.target !== undefined ? p.importByStub.get(c.target) : undefined;
    const name = c.name ?? (c.target !== undefined ? p.nameOf(c.target) ?? 'sub_' + c.target.toString(16) : undefined);
    const lib = imp?.library;
    if (imp) importNames.add(imp.name);
    const what = c.indirect ? `indirect call${name ? ` resolved to ${name}` : ''}` : `${c.tail ? 'tail jump' : 'call'} to ${name ?? '(unknown)'}${lib ? ` imported from ${lib}` : imp ? ' (import)' : ''}`;
    L.add({
      kind: 'call', addr: hx(c.at), offset: off, length: ins?.size, value: name, target: c.target !== undefined ? hx(c.target) : undefined,
      text: `${hx(c.at)}: ${what}${ins ? ` [${(ins.mnemonic + ' ' + ins.operands).trim()}]` : ''}`,
      ...(off !== undefined && ins ? { check: { kind: 'bytes-at', offset: off, hex: ins.bytes } as Claim } : {}),
    }, `call:${c.at}`);
  }
  // imports referenced through a slot (call [rip+x], ldr from the GOT) that are not direct calls
  for (const d of af.dataRefs) {
    if (d.kind !== 'import-slot' || !d.value) continue;
    importNames.add(d.value.replace(/ \(.*\)$/, ''));
  }
  for (const name of [...importNames].slice(0, 32)) {
    const lib = p.img.imports.find((i) => i.name === name)?.library;
    const check: Claim = opts.report ? { kind: 'imports-symbol', symbol: name, ...(lib ? { library: lib } : {}) } : { kind: 'contains-string', value: name };
    L.add({ kind: 'import', value: name, text: `imports ${name}${lib ? ` from ${lib}` : ''}`, check }, `imp:${name}`);
  }
  const seenStr = new Set<string>();
  for (const d of af.dataRefs) {
    if (d.kind !== 'string' || !d.value || seenStr.has(d.value)) continue;
    seenStr.add(d.value);
    const off = fileOffsetOf(p, d.addr);
    const value = d.value.length > MAX_STRING ? d.value.slice(0, MAX_STRING) : d.value;
    const sb = off !== undefined ? stringBytesAt(bytes, off, value) : undefined;
    L.add({
      kind: 'string', addr: hx(d.addr), offset: off, length: sb?.length, value,
      text: `${hx(d.at)}: references string ${JSON.stringify(value)} at ${hx(d.addr)}${off !== undefined ? ` (file offset ${hx(off)})` : ''}`,
      check: sb && off !== undefined ? { kind: 'bytes-at', offset: off, hex: sb.hex } : { kind: 'contains-string', value },
    }, `str:${d.value}`);
  }
  // instructions that load notable constants (larger than 9, not addresses already covered)
  const consts = new Set(af.constants.filter((c) => Math.abs(c) > 9).slice(0, 12));
  for (const ins of insns) {
    if (!consts.size) break;
    const hit = [...consts].find((c) => new RegExp(`(^|[^0-9a-fx])(${hx(c)}|${c})($|[^0-9a-f])`, 'i').test(ins.operands));
    if (hit === undefined) continue;
    consts.delete(hit);
    const off = fileOffsetOf(p, ins.address);
    L.add({
      kind: 'insn', addr: hx(ins.address), offset: off, length: ins.size, value: hx(hit),
      text: `${hx(ins.address)}: constant ${hx(hit)} (${hit}) in [${(ins.mnemonic + ' ' + ins.operands).trim()}]`,
      ...(off !== undefined ? { check: { kind: 'bytes-at', offset: off, hex: ins.bytes } as Claim } : {}),
    }, `insn:${ins.address}`);
  }
  // the return instructions bound the function, so a model can cite where it ends
  for (const ins of insns.filter((i) => i.flow === 'ret').slice(0, 2)) {
    const off = fileOffsetOf(p, ins.address);
    L.add({ kind: 'insn', addr: hx(ins.address), offset: off, length: ins.size, text: `${hx(ins.address)}: return [${(ins.mnemonic + ' ' + ins.operands).trim()}]`, ...(off !== undefined ? { check: { kind: 'bytes-at', offset: off, hex: ins.bytes } as Claim } : {}) }, `insn:${ins.address}`);
  }

  let context: string | undefined;
  let contextTruncated = false;
  try {
    const maxLines = Math.max(10, Math.min(opts.maxContextLines ?? MAX_CONTEXT_LINES, 600));
    const lift = liftFunction(p, af, maxLines, p.flow(f.addr));
    const lines = lift.text.split('\n');
    contextTruncated = lines.length >= maxLines;
    context = lines.slice(0, maxLines).join('\n');
  } catch { /* pseudo code is optional context */ }

  const knownNames = new Set<string>([af.name]);
  for (const fct of L.facts) if (fct.value && (fct.kind === 'call' || fct.kind === 'import' || fct.kind === 'function')) knownNames.add(fct.value);
  return {
    schema: PACK_SCHEMA, scope: 'function',
    file: { name: opts.name, sha256: sha256(bytes), size: bytes.length, format: p.img.format, arch: p.img.arch },
    function: { name: af.name, addr: hx(start), start, end, size: end - start, fileOffset: fileOff, autoNamed, constants: [...new Set(af.constants.slice(0, 256).map((c) => hx(c < 0 ? c >>> 0 : c)))] },
    facts: L.facts, context, knownNames: [...knownNames],
    limits: { factsTruncated: L.truncated, contextTruncated },
  };
}

/**
 * Build the evidence pack for a whole file from a RevLens report: format and hash, sections,
 * imports, tagged strings with offsets, and findings with their byte evidence.
 */
export function buildBinaryPack(bytes: Uint8Array, report: Report): EvidencePack {
  const L = new FactList();
  const sha = sha256(bytes);
  L.add({ kind: 'file', value: report.file.format, text: `file is ${report.file.format}${report.file.arch ? ` (${report.file.arch}${report.file.bits ? `, ${report.file.bits}-bit` : ''})` : ''}, ${bytes.length} bytes, sha256 ${sha}`, check: { kind: 'format-is', format: report.file.format } }, 'format');
  L.add({ kind: 'file', value: sha, text: `sha256 ${sha}`, check: { kind: 'sha256-is', value: sha } }, 'sha');
  for (const s of report.sections.slice(0, 16)) {
    L.add({ kind: 'section', value: s.name, offset: s.offset, length: Math.min(s.size, 16 << 20), text: `section ${s.name} at file offset ${hx(s.offset)}, ${s.size} bytes${Number.isFinite(s.entropy) ? `, entropy ${s.entropy.toFixed(2)}` : ''}`, check: { kind: 'has-section', name: s.name } }, `sec:${s.name}`);
  }
  for (const f of [...report.findings].sort((a, b) => sevRank(b.severity) - sevRank(a.severity)).slice(0, 16)) {
    const ev = f.evidence.find((e) => typeof e.offset === 'number' && typeof e.length === 'number' && e.length! > 0 && e.offset! + e.length! <= bytes.length);
    const check: Claim | undefined = ev ? { kind: 'bytes-at', offset: ev.offset!, hex: toHex(bytes.subarray(ev.offset!, ev.offset! + Math.min(ev.length!, 64))) } : ev === undefined && f.evidence[0]?.snippet && f.evidence[0].snippet.length >= 4 ? { kind: 'contains-string', value: f.evidence[0].snippet.slice(0, 200) } : undefined;
    L.add({ kind: 'finding', value: f.title, offset: ev?.offset, length: ev?.length, text: `finding [${f.severity}] ${f.title}: ${f.detail.slice(0, 200)}${ev ? ` (file offset ${hx(ev.offset!)})` : ''}`, ...(check ? { check } : {}) }, `find:${f.id}`);
  }
  let nImp = 0;
  for (const imp of report.imports) {
    for (const s of imp.symbols) {
      if (nImp++ >= 40) break;
      const sym = s.split(' ')[0] ?? s;
      L.add({ kind: 'import', value: sym, text: `imports ${sym} from ${imp.library}`, check: { kind: 'imports-symbol', library: imp.library, symbol: sym } }, `imp:${imp.library}:${sym}`);
    }
  }
  for (const e of report.exports.slice(0, 12)) L.add({ kind: 'export', value: e, text: `exports ${e}`, check: { kind: 'contains-string', value: e } }, `exp:${e}`);
  const tagged = report.strings.filter((s) => s.tag).concat(report.strings.filter((s) => !s.tag && s.value.length >= 8)).slice(0, 40);
  for (const s of tagged) {
    const value = s.value.length > MAX_STRING ? s.value.slice(0, MAX_STRING) : s.value;
    const sb = stringBytesAt(bytes, s.offset, value);
    L.add({ kind: 'string', value, offset: s.offset, length: sb?.length, text: `string ${JSON.stringify(value)} at file offset ${hx(s.offset)}${s.tag ? ` (${s.tag})` : ''}`, check: sb ? { kind: 'bytes-at', offset: s.offset, hex: sb.hex } : { kind: 'contains-string', value } }, `str:${s.value}`);
  }
  const knownNames = new Set<string>();
  for (const f of L.facts) if (f.value && (f.kind === 'import' || f.kind === 'export' || f.kind === 'section')) knownNames.add(f.value);
  return {
    schema: PACK_SCHEMA, scope: 'binary',
    file: { name: report.file.name, sha256: sha, size: bytes.length, format: report.file.format, arch: report.file.arch },
    facts: L.facts, knownNames: [...knownNames], limits: { factsTruncated: L.truncated, contextTruncated: false },
  };
}

function sevRank(s: string): number { return ({ critical: 4, high: 3, medium: 2, low: 1, info: 0 } as Record<string, number>)[s] ?? 0; }

/** Re-run one fact's byte check. A fact without a check counts as unverifiable. */
export function checkFact(bytes: Uint8Array, fact: Fact, report?: Report): { ok: boolean | null; reason: string } {
  if (!fact.check) return { ok: null, reason: 'the fact has no byte check' };
  const r = verifyClaim(bytes, fact.check, report);
  return { ok: r.verdict === 'VERIFIED' ? true : r.verdict === 'REFUTED' ? false : null, reason: r.reason };
}

/** Facts as numbered lines for a prompt. */
export function factLines(pack: EvidencePack): string {
  return pack.facts.map((f) => `${f.id} [${f.kind}] ${f.text}`).join('\n');
}
