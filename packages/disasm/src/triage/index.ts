// Capability triage: capa style rules over a binary, mapped to MITRE ATT&CK and MBC, with evidence
// addresses and file offsets for every match. Pure TypeScript; works in the browser and in Node.
import { sha256 } from '@revlens/core';
import { Program } from '../analysis/program.js';
import { hx } from '../util.js';
import { parseCapRules, type AttackRef, type CapRule, type MbcRef, type Scope } from './rules.js';
import { runEngine, locToOffset, locLabel, type RawMatch } from './engine.js';
import { STARTER_CAPA_RULES } from './pack.js';
import { SUSPICIOUS_NS } from './sarif.js';

export { parseCapRules, parseAttack, parseMbc, normApi, type CapRule, type RuleNode, type Feature, type Scope, type AttackRef, type MbcRef } from './rules.js';
export { runEngine, planRules } from './engine.js';
export { STARTER_CAPA_RULES } from './pack.js';

/** Enterprise ATT&CK tactics in matrix order. */
export const ATTACK_TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion',
  'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];

export interface TriageEvidence { feature: string; addr: string; offset?: number }
export interface TriageMatch { scope: Scope; addr?: string; function?: string; functionAddr?: string; offset?: number; evidence: TriageEvidence[] }
export interface TriageCapability {
  name: string;
  namespace?: string;
  scope: Scope;
  description?: string;
  attack: AttackRef[];
  mbc: MbcRef[];
  references: string[];
  source: string;
  /** places the rule matched (capped at 64) */
  count: number;
  matches: TriageMatch[];
}

export interface TriageResult {
  schema: 'revlens/triage@1';
  file: { name?: string; size: number; sha256: string; format: string; arch?: string; os?: string };
  summary: {
    capabilities: number;
    techniques: number;
    tactics: string[];
    mbcBehaviors: number;
    /** counts per top level namespace (anti-analysis, host-interaction, communication ...) */
    namespaces: Record<string, number>;
    /** how much of the capability profile is typical of malware, not a verdict */
    profile: 'quiet' | 'common' | 'notable' | 'suspicious';
    profileReason: string;
  };
  capabilities: TriageCapability[];
  attack: { tactic: string; techniques: { id: string; name: string; capabilities: string[] }[] }[];
  mbc: { objective: string; behaviors: { id: string; name: string; capabilities: string[] }[] }[];
  stats: { rules: number; builtinRules: number; userRules: number; functionsAnalyzed: number; functionsTotal: number; complete: boolean; ms: number };
  notes: string[];
  ruleErrors: { rule: string; source: string; message: string }[];
  ruleWarnings: { rule: string; message: string }[];
}

export interface TriageOptions {
  /** extra rules in capa YAML (one document per rule, separated by ---) */
  rules?: string;
  /** label for the extra rules in results (default "user") */
  rulesSource?: string;
  /** include the built in starter pack (default true) */
  builtin?: boolean;
  /** time budget for the function pass, ms (default 15000) */
  budgetMs?: number;
  /** only keep capabilities whose name, namespace, ATT&CK or MBC id contains this text (case insensitive) */
  filter?: string;
  /** file name for the result */
  name?: string;
  /** evidence items kept per match (default 6) */
  maxEvidence?: number;
  /** matches kept per capability (default 8) */
  maxMatches?: number;
  /** an already opened program for these bytes (the analyzer passes its own) */
  program?: Program;
}

let builtinCache: ReturnType<typeof parseCapRules> | undefined;
/** The parsed starter pack (cached). */
export function builtinRules(): ReturnType<typeof parseCapRules> {
  builtinCache ??= parseCapRules(STARTER_CAPA_RULES, 'revlens');
  return builtinCache;
}


function profileOf(caps: TriageCapability[]): { profile: TriageResult['summary']['profile']; reason: string } {
  if (!caps.length) return { profile: 'quiet', reason: 'No rule matched.' };
  const flagged = caps.filter((c) => SUSPICIOUS_NS.some((n) => c.namespace?.startsWith(n)));
  const groups = new Set(flagged.map((c) => SUSPICIOUS_NS.find((n) => c.namespace?.startsWith(n))));
  if (groups.size >= 3) return { profile: 'suspicious', reason: `${groups.size} kinds of capability that malware relies on (${[...groups].join(', ')}). This is a capability profile, not a verdict.` };
  if (groups.size >= 1) return { profile: 'notable', reason: `Shows ${[...groups].join(', ')}. Benign software does this too; check the evidence.` };
  return { profile: 'common', reason: 'Only capabilities that ordinary programs have (files, processes, networking, crypto, system information).' };
}

/** Runs capability triage on a binary. */
export async function triage(bytes: Uint8Array, opts: TriageOptions = {}): Promise<TriageResult> {
  const t0 = Date.now();
  const builtin = opts.builtin === false ? { rules: [], errors: [], warnings: [] } : builtinRules();
  const user = opts.rules ? parseCapRules(opts.rules, opts.rulesSource ?? 'user') : { rules: [], errors: [], warnings: [] };
  // a user rule with the same name replaces the built in one
  const userNames = new Set(user.rules.map((r) => r.name));
  const rules: CapRule[] = [...builtin.rules.filter((r) => !userNames.has(r.name)), ...user.rules];
  let p: Program | undefined = opts.program;
  const notes: string[] = [];
  if (!p) {
    try { p = await Program.open(bytes, { discoveryMs: Math.min(4000, Math.max(500, Math.floor((opts.budgetMs ?? 15_000) / 3))) }); }
    catch (e) { notes.push(`not loaded as native code: ${(e as Error).message}`); }
  }
  const res = runEngine(p, bytes, rules, { budgetMs: opts.budgetMs });
  notes.push(...res.notes);
  const maxEv = opts.maxEvidence ?? 6;
  const maxM = opts.maxMatches ?? 8;
  const fnName = (a?: number) => (a === undefined || !p ? undefined : p.functions.get(a)?.name ?? p.nameOf(a));
  const toMatch = (m: RawMatch): TriageMatch => {
    const ev: TriageEvidence[] = [];
    for (const e of m.ev) for (const loc of e.locs.slice(0, 3)) { if (ev.length >= maxEv) break; ev.push({ feature: e.feature, addr: locLabel(loc), offset: locToOffset(p, loc) }); }
    return {
      scope: m.scope,
      addr: m.scope === 'file' ? undefined : hx(m.at),
      function: m.func !== undefined ? fnName(m.func) : undefined,
      functionAddr: m.func !== undefined ? hx(m.func) : undefined,
      offset: m.scope === 'file' ? undefined : locToOffset(p, m.at),
      evidence: ev,
    };
  };
  const filter = opts.filter?.toLowerCase();
  const caps: TriageCapability[] = [];
  for (const r of rules) {
    const ms = res.matches.get(r.name);
    if (!ms || r.lib) continue;
    const c: TriageCapability = {
      name: r.name, namespace: r.namespace, scope: r.scope, description: r.description, attack: r.attack, mbc: r.mbc, references: r.references,
      source: r.source, count: ms.length, matches: ms.slice(0, maxM).map(toMatch),
    };
    if (filter && ![c.name, c.namespace ?? '', ...c.attack.map((a) => a.id + ' ' + a.text), ...c.mbc.map((m) => m.id + ' ' + m.text)].some((s) => s.toLowerCase().includes(filter))) continue;
    caps.push(c);
  }
  caps.sort((a, b) => (a.namespace ?? '').localeCompare(b.namespace ?? '') || a.name.localeCompare(b.name));
  // ATT&CK matrix: tactic -> technique -> capabilities
  const tact = new Map<string, Map<string, { id: string; name: string; capabilities: string[] }>>();
  const mbcMap = new Map<string, Map<string, { id: string; name: string; capabilities: string[] }>>();
  for (const c of caps) {
    for (const a of c.attack) {
      const t = tact.get(a.tactic) ?? new Map();
      tact.set(a.tactic, t);
      const e = t.get(a.id) ?? { id: a.id, name: a.technique, capabilities: [] };
      if (!e.capabilities.includes(c.name)) e.capabilities.push(c.name);
      t.set(a.id, e);
    }
    for (const m of c.mbc) {
      const t = mbcMap.get(m.objective) ?? new Map();
      mbcMap.set(m.objective, t);
      const e = t.get(m.id) ?? { id: m.id, name: m.behavior, capabilities: [] };
      if (!e.capabilities.includes(c.name)) e.capabilities.push(c.name);
      t.set(m.id, e);
    }
  }
  const order = (t: string) => { const i = ATTACK_TACTICS.indexOf(t); return i < 0 ? 99 : i; };
  const attack = [...tact].sort((a, b) => order(a[0]) - order(b[0])).map(([tactic, m]) => ({ tactic, techniques: [...m.values()].sort((x, y) => x.id.localeCompare(y.id)) }));
  const mbc = [...mbcMap].sort((a, b) => a[0].localeCompare(b[0])).map(([objective, m]) => ({ objective, behaviors: [...m.values()].sort((x, y) => x.id.localeCompare(y.id)) }));
  const namespaces: Record<string, number> = {};
  for (const c of caps) { const top = (c.namespace ?? 'other').split('/')[0]!; namespaces[top] = (namespaces[top] ?? 0) + 1; }
  const prof = profileOf(caps);
  const os = p ? (p.img.format === 'pe' ? 'windows' : p.img.format === 'macho' ? 'macos' : p.img.format === 'elf' ? 'linux' : undefined) : undefined;
  return {
    schema: 'revlens/triage@1',
    file: { name: opts.name, size: bytes.length, sha256: sha256(bytes), format: p ? p.img.format : 'raw', arch: p?.img.arch, os },
    summary: {
      capabilities: caps.length, techniques: new Set(caps.flatMap((c) => c.attack.map((a) => a.id))).size, tactics: attack.map((a) => a.tactic),
      mbcBehaviors: new Set(caps.flatMap((c) => c.mbc.map((m) => m.id))).size, namespaces, profile: prof.profile, profileReason: prof.reason,
    },
    capabilities: caps,
    attack,
    mbc,
    stats: { rules: rules.length, builtinRules: builtin.rules.length, userRules: user.rules.length, functionsAnalyzed: res.functionsAnalyzed, functionsTotal: res.functionsTotal, complete: res.complete, ms: Date.now() - t0 },
    notes,
    ruleErrors: [...builtin.errors, ...user.errors],
    ruleWarnings: [...builtin.warnings, ...user.warnings, ...res.problems],
  };
}

/** Readable text for a triage result (CLI and MCP text answers). */
export function triageText(r: TriageResult, maxCaps = 200): string {
  const L: string[] = [];
  L.push(`${r.file.name ?? 'input'}  ${r.file.format}${r.file.arch ? ' ' + r.file.arch : ''}  sha256 ${r.file.sha256}`);
  L.push(`${r.summary.capabilities} capabilities, ${r.summary.techniques} ATT&CK techniques, ${r.summary.mbcBehaviors} MBC behaviors. Profile: ${r.summary.profile}. ${r.summary.profileReason}`);
  L.push(`${r.stats.rules} rules, ${r.stats.functionsAnalyzed}/${r.stats.functionsTotal} functions${r.stats.complete ? '' : ' (partial)'}, ${r.stats.ms} ms`);
  for (const n of r.notes) L.push(`note: ${n}`);
  if (r.attack.length) {
    L.push('', 'ATT&CK');
    for (const t of r.attack) L.push(`  ${t.tactic}: ${t.techniques.map((x) => `${x.id} ${x.name}`).join('; ')}`);
  }
  if (r.mbc.length) {
    L.push('', 'MBC');
    for (const o of r.mbc) L.push(`  ${o.objective}: ${o.behaviors.map((x) => `${x.id} ${x.name}`).join('; ')}`);
  }
  L.push('', 'Capabilities');
  for (const c of r.capabilities.slice(0, maxCaps)) {
    const tags = [...c.attack.map((a) => a.id), ...c.mbc.map((m) => m.id)].join(' ');
    L.push(`  ${c.name}  [${c.namespace ?? '-'}]${tags ? '  ' + tags : ''}${c.count > 1 ? `  (${c.count} matches)` : ''}`);
    for (const m of c.matches.slice(0, 3)) {
      const where = m.scope === 'file' ? 'file' : `${m.scope} ${m.addr}${m.function && m.scope !== 'function' ? ` in ${m.function}` : m.function ? ` ${m.function}` : ''}`;
      L.push(`      ${where}: ${m.evidence.slice(0, 4).map((e) => `${e.feature} @${e.addr}${e.offset !== undefined ? ` (file 0x${e.offset.toString(16)})` : ''}`).join(', ')}`);
    }
  }
  if (r.capabilities.length > maxCaps) L.push(`  and ${r.capabilities.length - maxCaps} more`);
  if (r.ruleErrors.length) { L.push('', 'Rule errors'); for (const e of r.ruleErrors.slice(0, 20)) L.push(`  ${e.source}: ${e.rule}: ${e.message}`); }
  return L.join('\n');
}

export { triageToSarif } from './sarif.js';
