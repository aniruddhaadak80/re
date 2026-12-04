// The verifier: checks every statement of an answer against the evidence pack and the bytes.
// A statement is supported only when it cites facts, every cited fact's byte check passes, and
// every address, quoted string and function or API name it mentions is backed by evidence.
// Anything else is flagged, so a hallucinated claim never reads like a verified one.

import { verifyClaim, type Report } from '@revlens/core';
import { Ledger, evidenceFor, type EvidenceRef } from '@revlens/extras';
import { checkFact, isAutoName, type EvidencePack, type Fact } from './pack.js';
import { categoryOf } from './heuristic.js';
import type { Answer, RenameSuggestion, Statement } from './answer.js';

export const VERIFICATION_SCHEMA = 'revlens/explain-verification@1';

export type IssueKind =
  | 'no-citation' | 'unknown-citation' | 'evidence-failed' | 'evidence-unverifiable'
  | 'address-not-in-evidence' | 'string-not-in-file' | 'string-not-cited' | 'name-not-in-evidence' | 'name-not-cited' | 'citation-mismatch'
  | 'capability-not-in-evidence' | 'bad-name' | 'bad-address' | 'not-renamable' | 'duplicate-name' | 'bad-signature';

export interface Issue { kind: IssueKind; severity: 'error' | 'warning'; detail: string }
export interface CitedEvidence { id: string; ok: boolean | null; reason: string; kind?: string; addr?: string; offset?: number; length?: number; text?: string }
export type Verdict = 'supported' | 'partial' | 'unsupported';

export interface VerifiedStatement extends Statement { verdict: Verdict; issues: Issue[]; evidence: CitedEvidence[] }
export interface VerifiedRename extends RenameSuggestion { accepted: boolean; currentName?: string; issues: Issue[]; evidence: CitedEvidence[] }

export interface Verification {
  schema: typeof VERIFICATION_SCHEMA;
  model?: string;
  file: EvidencePack['file'];
  function?: { name: string; addr: string };
  summary?: { text: string; issues: Issue[] };
  statements: VerifiedStatement[];
  renames: VerifiedRename[];
  unknowns: string[];
  score: { statements: number; supported: number; partial: number; unsupported: number; supportedShare: number; renamesAccepted: number; renamesRejected: number; factsChecked: number; factsFailed: number };
}

const ADDR_RE = /\b0x[0-9a-fA-F]{1,16}\b/g;
const QUOTE_RE = /"([^"\n]{3,200})"|\u201c([^\u201d\n]{3,200})\u201d/g;
const TICK_RE = /`([^`\n]{2,200})`/g;
const CALL_RE = /\b([A-Za-z_][\w:$@.]{1,127})\(/g;
const IDENT_RE = /^[A-Za-z_][\w:$@.]{0,127}$/;
const RENAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const KEYWORDS = new Set(['if', 'else', 'while', 'for', 'do', 'switch', 'case', 'return', 'sizeof', 'void', 'int', 'char', 'long', 'unsigned', 'signed', 'short', 'bool', 'struct', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int32_t', 'int64_t', 'size_t', 'goto', 'break', 'continue', 'NULL', 'true', 'false', 'e.g', 'i.e', 'etc']);

const parseHex = (s: string): number | undefined => { const n = parseInt(s, 16); return Number.isSafeInteger(n) ? n : undefined; };
function normAddr(s: string): string | undefined { const m = /^(?:0x)?([0-9a-fA-F]{1,16})$/.exec(s.trim()); if (!m) return undefined; const n = parseHex(m[1]!); return n === undefined ? undefined : '0x' + n.toString(16); }

interface Ctx {
  bytes: Uint8Array;
  pack: EvidencePack;
  report?: Report;
  byId: Map<string, Fact>;
  factOk: Map<string, { ok: boolean | null; reason: string }>;
  addrFacts: Map<string, Fact[]>;
  names: Set<string>;
  inFile: Map<string, boolean>;
}

function containsInFile(ctx: Ctx, s: string): boolean {
  let v = ctx.inFile.get(s);
  if (v === undefined) { v = verifyClaim(ctx.bytes, { kind: 'contains-string', value: s }).verdict === 'VERIFIED'; ctx.inFile.set(s, v); }
  return v;
}

function citedEvidence(ctx: Ctx, ids: string[], issues: Issue[]): CitedEvidence[] {
  const out: CitedEvidence[] = [];
  for (const id of ids.slice(0, 32)) {
    const f = ctx.byId.get(id);
    if (!f) { issues.push({ kind: 'unknown-citation', severity: 'error', detail: `${id} is not in the evidence pack` }); continue; }
    const r = ctx.factOk.get(id)!;
    out.push({ id, ok: r.ok, reason: r.reason, kind: f.kind, addr: f.addr, offset: f.offset, length: f.length, text: f.text });
    if (r.ok === false) issues.push({ kind: 'evidence-failed', severity: 'error', detail: `${id} no longer matches the bytes: ${r.reason}` });
    else if (r.ok === null) issues.push({ kind: 'evidence-unverifiable', severity: 'warning', detail: `${id} could not be checked: ${r.reason}` });
  }
  return out;
}

/** Facts that back an anchor (an address, a string or a name), for the mismatch check. */
function factsFor(ctx: Ctx, anchor: { addr?: string; str?: string; name?: string }): Fact[] {
  if (anchor.addr) return ctx.addrFacts.get(anchor.addr) ?? [];
  const v = anchor.str ?? anchor.name ?? '';
  return ctx.pack.facts.filter((f) => f.value === v || (anchor.str !== undefined && f.kind === 'string' && f.value !== undefined && f.value.includes(v)));
}

function checkAnchors(ctx: Ctx, text: string, cited: Set<string>, issues: Issue[], allowNames: Set<string>): void {
  const fn = ctx.pack.function;
  const mismatch = (label: string, backing: Fact[]) => {
    if (!backing.length || backing.some((f) => cited.has(f.id))) return;
    issues.push({ kind: 'citation-mismatch', severity: 'warning', detail: `mentions ${label}, which is evidence ${backing.map((f) => f.id).slice(0, 3).join('/')}, but does not cite it` });
  };
  const seen = new Set<string>();
  for (const m of text.matchAll(ADDR_RE)) {
    const a = normAddr(m[0]);
    if (!a || seen.has(a)) continue;
    seen.add(a);
    const backing = factsFor(ctx, { addr: a });
    if (backing.length) { mismatch(a, backing); continue; }
    const n = parseHex(a)!;
    if (fn && n >= fn.start && n < fn.end) continue;
    if (fn?.constants?.includes(a)) continue;
    issues.push({ kind: 'address-not-in-evidence', severity: n < 0x1000 ? 'warning' : 'error', detail: `${m[0]} is not an address or offset in the evidence${fn ? ` and is outside ${fn.name} (${fn.addr}..0x${fn.end.toString(16)})` : ''}` });
  }
  const strs = new Set<string>();
  for (const m of text.matchAll(QUOTE_RE)) {
    const raw = (m[1] ?? m[2])!;
    let s = raw;
    if (raw.includes('\\')) { try { s = JSON.parse(`"${raw}"`) as string; } catch { s = raw; } }
    strs.add(s);
  }
  const ticks: string[] = [];
  for (const m of text.matchAll(TICK_RE)) { const t = m[1]!.trim(); if (IDENT_RE.test(t.replace(/\(\)$/, ''))) ticks.push(t.replace(/\(\)$/, '')); else strs.add(t); }
  for (const s of strs) {
    if (/^0x[0-9a-f]+$/i.test(s) || /^E\d+$/.test(s)) continue;
    const backing = factsFor(ctx, { str: s });
    if (backing.length) { mismatch(JSON.stringify(s), backing); continue; }
    if (allowNames.has(s)) continue;
    if (containsInFile(ctx, s)) issues.push({ kind: 'string-not-cited', severity: 'warning', detail: `${JSON.stringify(s)} is in the file but not in the evidence pack` });
    else issues.push({ kind: 'string-not-in-file', severity: 'error', detail: `${JSON.stringify(s)} does not appear in the file as ASCII or UTF-16` });
  }
  const names = new Set<string>(ticks);
  for (const m of text.matchAll(CALL_RE)) names.add(m[1]!);
  for (const n of names) {
    if (KEYWORDS.has(n) || /^E\d+$/.test(n)) continue;
    const base = n.replace(/@.*$/, '');
    if (allowNames.has(n) || allowNames.has(base)) { mismatch(n, factsFor(ctx, { name: ctx.names.has(n) ? n : base })); continue; }
    if (strs.has(n)) continue;
    if (containsInFile(ctx, base)) issues.push({ kind: 'name-not-cited', severity: 'warning', detail: `${n} appears in the file but not in the evidence pack` });
    else issues.push({ kind: 'name-not-in-evidence', severity: 'error', detail: `${n} is not a function, call or import in the evidence and does not appear in the file` });
  }
}

/**
 * Behaviour words a model likes to add without evidence. A statement that says the code opens a
 * socket, writes a file, touches the registry, encrypts, spawns a program or injects into another
 * process needs a cited fact of that kind (an API in that group, or a fact that says so).
 */
const CAPABILITY_CLAIMS: { cat: string; label: string; re: RegExp }[] = [
  { cat: 'net', label: 'network activity', re: /\b(sockets?|network(ing)?|connects? to|download(s|ing)?|upload(s|ing)?|https?\b|internet|c2\b|command[- ]and[- ]control|beacon(s|ing)?|sends? (it|data|them|the \w+) (to|over))/i },
  { cat: 'file', label: 'file access', re: /\b(writes? (it |data )?(to )?(a |the )?(file|disk)|reads? (from )?(a |the )?file|opens? (a |the )?file|deletes? (a |the )?file|file ?system)\b/i },
  { cat: 'reg', label: 'registry access', re: /\bregistry\b/i },
  { cat: 'crypto', label: 'cryptography', re: /\b(encrypt\w*|decrypt\w*|cipher\w*|cryptograph\w*|aes|rsa|rc4)\b/i },
  { cat: 'proc', label: 'process creation', re: /\b(spawns?|executes? (a |the )?(command|program|shell|binary)|shell commands?|child process(es)?|fork(s|ing)?)\b/i },
  { cat: 'inject', label: 'process injection', re: /\b(inject\w*|remote thread|another process'?s? memory)\b/i },
];

function checkCapabilities(ctx: Ctx, text: string, cited: Set<string>, issues: Issue[]): void {
  const plain = text.replace(/"[^"\n]*"|\u201c[^\u201d\n]*\u201d|`[^`\n]*`/g, ' ');
  for (const c of CAPABILITY_CLAIMS) {
    if (!c.re.test(plain)) continue;
    const backs = (f: Fact) => (f.value !== undefined && categoryOf(f.value)?.id === c.cat) || c.re.test(f.text);
    if ([...cited].some((id) => { const f = ctx.byId.get(id); return f ? backs(f) : false; })) continue;
    const any = ctx.pack.facts.filter(backs);
    if (any.length) issues.push({ kind: 'citation-mismatch', severity: 'warning', detail: `claims ${c.label}; evidence ${any.slice(0, 3).map((f) => f.id).join('/')} shows it but is not cited` });
    else issues.push({ kind: 'capability-not-in-evidence', severity: 'error', detail: `claims ${c.label}, but no call, import, string or finding in the evidence shows it` });
  }
}

function verdictOf(issues: Issue[], ev: CitedEvidence[]): Verdict {
  const okCites = ev.filter((e) => e.ok === true).length;
  if (!okCites) return 'unsupported';
  return issues.some((i) => i.severity === 'error') ? 'partial' : 'supported';
}

export interface VerifyOptions {
  report?: Report;
  /** accept renames of functions that already have a real symbol name (default false) */
  allowRenameNamed?: boolean;
}

/** Verify an answer against its evidence pack and the file bytes. */
export function verifyAnswer(bytes: Uint8Array, pack: EvidencePack, answer: Answer, opts: VerifyOptions = {}): Verification {
  const byId = new Map(pack.facts.map((f) => [f.id, f]));
  const factOk = new Map<string, { ok: boolean | null; reason: string }>();
  for (const f of pack.facts) factOk.set(f.id, checkFact(bytes, f, opts.report));
  const addrFacts = new Map<string, Fact[]>();
  const pushAddr = (a: string | undefined, f: Fact) => { const n = a && normAddr(a); if (!n) return; const l = addrFacts.get(n); if (l) l.push(f); else addrFacts.set(n, [f]); };
  for (const f of pack.facts) { pushAddr(f.addr, f); pushAddr(f.target, f); if (f.offset !== undefined) pushAddr('0x' + f.offset.toString(16), f); }
  const ctx: Ctx = { bytes, pack, report: opts.report, byId, factOk, addrFacts, names: new Set(pack.knownNames), inFile: new Map() };
  const allowNames = new Set<string>([...pack.knownNames, ...answer.renames.map((r) => r.name), ...(pack.function ? [pack.function.name] : [])]);

  const statements: VerifiedStatement[] = answer.statements.map((s) => {
    const issues: Issue[] = [];
    if (!s.cites.length) issues.push({ kind: 'no-citation', severity: 'error', detail: 'the statement cites no evidence' });
    const evidence = citedEvidence(ctx, s.cites, issues);
    checkAnchors(ctx, s.text, new Set(s.cites), issues, allowNames);
    checkCapabilities(ctx, s.text, new Set(s.cites), issues);
    return { ...s, verdict: verdictOf(issues, evidence), issues, evidence };
  });

  let summary: Verification['summary'];
  if (answer.summary) { const issues: Issue[] = []; checkAnchors(ctx, answer.summary, new Set(), issues, allowNames); checkCapabilities(ctx, answer.summary, new Set(), issues); summary = { text: answer.summary, issues: issues.filter((i) => i.kind !== 'citation-mismatch') }; }

  // rename targets: the function itself and every called function, with the current name
  const renamable = new Map<string, string>();
  if (pack.function) renamable.set(pack.function.addr, pack.function.name);
  for (const f of pack.facts) if (f.kind === 'call' && f.target && f.value && !renamable.has(f.target)) renamable.set(normAddr(f.target)!, f.value);
  const usedNames = new Set<string>();
  const renames: VerifiedRename[] = answer.renames.map((r) => {
    const issues: Issue[] = [];
    const addr = normAddr(r.address);
    const current = addr ? renamable.get(addr) : undefined;
    if (!addr) issues.push({ kind: 'bad-address', severity: 'error', detail: `${r.address} is not a hex address` });
    else if (current === undefined) issues.push({ kind: 'not-renamable', severity: 'error', detail: `${addr} is not this function or one of its callees` });
    else if (!isAutoName(current) && !opts.allowRenameNamed) issues.push({ kind: 'not-renamable', severity: 'error', detail: `${addr} already has the symbol name ${current}` });
    if (!RENAME_RE.test(r.name) || KEYWORDS.has(r.name) || isAutoName(r.name)) issues.push({ kind: 'bad-name', severity: 'error', detail: `${JSON.stringify(r.name)} is not a usable identifier (letters, digits, _; up to 64; not an auto name)` });
    else if (usedNames.has(r.name)) issues.push({ kind: 'duplicate-name', severity: 'error', detail: `${r.name} is suggested twice` });
    if (r.signature !== undefined && (r.signature.length > 512 || /[\r\n;{}]/.test(r.signature))) issues.push({ kind: 'bad-signature', severity: 'error', detail: 'signature must be one C declaration line without ; { }' });
    if (!r.cites.length) issues.push({ kind: 'no-citation', severity: 'error', detail: 'the rename cites no evidence' });
    const evidence = citedEvidence(ctx, r.cites, issues);
    if (r.reason) checkAnchors(ctx, r.reason, new Set(r.cites), issues, allowNames);
    const accepted = !issues.some((i) => i.severity === 'error') && evidence.some((e) => e.ok === true);
    if (accepted) usedNames.add(r.name);
    return { ...r, ...(addr ? { address: addr } : {}), accepted, ...(current !== undefined ? { currentName: current } : {}), issues, evidence };
  });

  const n = statements.length;
  const supported = statements.filter((s) => s.verdict === 'supported').length;
  const partial = statements.filter((s) => s.verdict === 'partial').length;
  const failed = [...factOk.values()].filter((v) => v.ok === false).length;
  return {
    schema: VERIFICATION_SCHEMA, ...(answer.model ? { model: answer.model } : {}), file: pack.file,
    ...(pack.function ? { function: { name: pack.function.name, addr: pack.function.addr } } : {}),
    ...(summary ? { summary } : {}), statements, renames, unknowns: answer.unknowns,
    score: { statements: n, supported, partial, unsupported: n - supported - partial, supportedShare: n ? Math.round((supported / n) * 1000) / 1000 : 0, renamesAccepted: renames.filter((r) => r.accepted).length, renamesRejected: renames.filter((r) => !r.accepted).length, factsChecked: factOk.size, factsFailed: failed },
  };
}

export interface NamesDoc {
  schema: 'revlens/names@1';
  addressing: 'va';
  binary: { sha256: string; name?: string };
  source: string;
  functions: { address: string; name: string; signature?: string; comment?: string }[];
  comments: { address: string; text: string; kind?: 'plate' }[];
  labels: never[];
  types: never[];
}

/**
 * Accepted renames as a revlens/names@1 file, ready for bridge_ghidra_apply_names,
 * bridge_ida_apply_names or bridge_r2_apply_names. Supported statements become a plate
 * comment on the function, each with its evidence ids.
 */
export function toNamesDoc(v: Verification, opts: { includeComments?: boolean } = {}): NamesDoc {
  const who = v.model ? `RevLens explain (${v.model})` : 'RevLens explain';
  const functions = v.renames.filter((r) => r.accepted).map((r) => ({
    address: r.address, name: r.name, ...(r.signature ? { signature: r.signature } : {}),
    comment: `${who}: ${r.reason ? r.reason.slice(0, 600) + ' ' : ''}[${r.cites.join(', ')}] (was ${r.currentName ?? 'unnamed'})`.slice(0, 4000),
  }));
  const comments: NamesDoc['comments'] = [];
  if (opts.includeComments !== false && v.function) {
    const lines = v.statements.filter((s) => s.verdict === 'supported').map((s) => `- ${s.text.replace(/\s*\[(E\d+(?:,\s*E\d+)*)\]\s*/g, ' ').trim()} [${s.cites.join(', ')}]`);
    if (lines.length) comments.push({ address: v.function.addr, kind: 'plate', text: [`${who}, verified against sha256 ${v.file.sha256.slice(0, 16)}:`, ...lines].join('\n').slice(0, 4000) });
  }
  return { schema: 'revlens/names@1', addressing: 'va', binary: { sha256: v.file.sha256, ...(v.file.name ? { name: v.file.name } : {}) }, source: 'revlens-explain', functions, comments, labels: [], types: [] };
}

/**
 * Record a verification in an evidence ledger: supported statements become claims bound to the
 * byte ranges of their cited facts, everything else becomes an open unknown with the reasons.
 */
export function recordInLedger(ledger: Ledger, bytes: Uint8Array, pack: EvidencePack, v: Verification, opts: { path?: string; author?: string } = {}): { claims: string[]; unknowns: string[] } {
  const claims: string[] = [];
  const unknowns: string[] = [];
  const byId = new Map(pack.facts.map((f) => [f.id, f]));
  const author = opts.author ?? v.model ?? 'revlens-explain';
  for (const s of v.statements) {
    if (s.verdict === 'supported') {
      const facts = s.cites.map((id) => byId.get(id)).filter((f): f is Fact => !!f);
      const evidence: EvidenceRef[] = [];
      for (const f of facts) if (f.offset !== undefined && f.length !== undefined && f.length > 0 && f.offset + f.length <= bytes.length && evidence.length < 64) evidence.push(evidenceFor(bytes, f.offset, f.length, opts.path, `${f.id}: ${f.text}`.slice(0, 300), pack.file.sha256));
      const check = facts.find((f) => f.check)?.check;
      if (!evidence.length && !check) continue;
      claims.push(ledger.claim({ statement: s.text.slice(0, 4000), evidence, ...(check ? { check } : {}), author, tool: 'explain' }).id);
    } else {
      const why = s.issues.filter((i) => i.severity === 'error').map((i) => i.detail).slice(0, 4).join('; ');
      unknowns.push(ledger.unknown({ statement: `Unverified model statement (${s.verdict}): ${s.text}${why ? ` -- ${why}` : ''}`.slice(0, 4000), author }).id);
    }
  }
  return { claims, unknowns };
}
