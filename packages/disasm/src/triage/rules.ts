// Capability rules in the capa rule format (YAML), parsed into a small AST.
//
// The format follows Mandiant capa's documented rule syntax (https://github.com/mandiant/capa-rules,
// Apache-2.0) so existing capa rules load here; this parser is written from that documentation and
// shares no code with capa. Supported:
//   meta: name, namespace, description, scopes {static} or scope, att&ck, mbc, references, lib
//   operators: and, or, not, optional, "N or more", count(feature): N | N or more | N or fewer | (N, M)
//   subscopes: instruction, basic block, function
//   features: api, import, export, string (text or /regex/flags), substring, bytes, number, offset,
//             mnemonic, characteristic, section, match, os, arch, format, plus operand[i].number and
//             operand[i].offset (read as number and offset)
// Anything else (property, class, namespace, com) loads as a feature that never matches, and the
// rule is listed under warnings, so a large capa rule set still loads.
import { parse as parseYaml } from 'yaml';
import { assertSafeRegex } from '@revlens/core';

export type Scope = 'file' | 'function' | 'basic block' | 'instruction';
export const SCOPES: Scope[] = ['instruction', 'basic block', 'function', 'file'];

export type FeatureKind =
  | 'api' | 'import' | 'export' | 'string' | 'substring' | 'bytes' | 'number' | 'offset' | 'mnemonic'
  | 'characteristic' | 'section' | 'os' | 'arch' | 'format' | 'match' | 'basic blocks' | 'unsupported';

export interface Feature {
  kind: FeatureKind;
  /** normalized value: lowercase names, numbers as numbers, bytes as hex */
  value: string | number;
  re?: RegExp;
  bytes?: Uint8Array;
  /** api/import with a DLL prefix (kernel32.CreateFile) */
  lib?: string;
  description?: string;
  /** source text for display (api: CreateFile) */
  text: string;
}

export type RuleNode =
  | { op: 'and' | 'or'; children: RuleNode[] }
  | { op: 'not'; child: RuleNode }
  | { op: 'some'; min: number; children: RuleNode[] }
  | { op: 'feature'; f: Feature }
  | { op: 'count'; f: Feature; min: number; max: number }
  | { op: 'scope'; scope: Scope; child: RuleNode };

export interface AttackRef { tactic: string; technique: string; id: string; text: string }
export interface MbcRef { objective: string; behavior: string; id: string; text: string }

export interface CapRule {
  name: string;
  namespace?: string;
  scope: Scope;
  description?: string;
  attack: AttackRef[];
  mbc: MbcRef[];
  references: string[];
  /** library rule: usable through match, not reported */
  lib: boolean;
  node: RuleNode;
  /** names and namespaces this rule depends on through match */
  deps: string[];
  /** where the rule came from (built-in, or a user file name) */
  source: string;
}

export const RULE_LIMITS = { maxText: 4 * 1024 * 1024, maxRules: 3000, maxDepth: 64, maxNodes: 5000 };

const ATTACK_RE = /^(.*?)\s*\[(T\d{4}(?:\.\d{3})?)\]\s*$/;
const MBC_RE = /^(.*?)\s*\[([A-Z]\d{4}(?:\.[a-z]?\d{3})?(?:\.m\d{2})?)\]\s*$/;

/** "Defense Evasion::Process Injection::Process Hollowing [T1055.012]" */
export function parseAttack(s: string): AttackRef | undefined {
  const m = ATTACK_RE.exec(String(s));
  if (!m) return undefined;
  const parts = m[1]!.split('::').map((x) => x.trim()).filter(Boolean);
  return { tactic: parts[0] ?? '', technique: parts.slice(1).join(' :: ') || (parts[0] ?? ''), id: m[2]!, text: String(s) };
}

/** "Anti-Behavioral Analysis::Debugger Detection [B0001]" */
export function parseMbc(s: string): MbcRef | undefined {
  const m = MBC_RE.exec(String(s));
  if (!m) return undefined;
  const parts = m[1]!.split('::').map((x) => x.trim()).filter(Boolean);
  return { objective: parts[0] ?? '', behavior: parts.slice(1).join(' :: ') || (parts[0] ?? ''), id: m[2]!, text: String(s) };
}

/** Lowercase API name without A/W, Ex, leading underscores, __imp_ prefixes or @version suffixes. */
export function normApi(name: string): string {
  let s = name.trim();
  if (s.startsWith('__imp_')) s = s.slice(6);
  const at = s.indexOf('@');
  if (at > 0) s = s.slice(0, at);
  s = s.replace(/^_+/, '');
  return s.toLowerCase();
}

/** The names an API call is known by: exact (lowercased) and without a trailing A or W. */
export function apiAliases(name: string): string[] {
  const n = normApi(name);
  const out = [n];
  const raw = name.replace(/@.*$/, '').replace(/^(__imp_)?_*/, '');
  if (/[a-z0-9][AW]$/.test(raw)) out.push(n.slice(0, -1));
  return out;
}

function splitDescription(v: string): [string, string | undefined] {
  const i = v.lastIndexOf(' = ');
  return i > 0 ? [v.slice(0, i).trim(), v.slice(i + 3).trim()] : [v.trim(), undefined];
}

function parseNumber(v: unknown, what: string): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  const s = String(v).trim();
  const neg = s.startsWith('-');
  const body = neg ? s.slice(1) : s;
  const n = /^0x[0-9a-f]+$/i.test(body) ? parseInt(body, 16) : /^\d+$/.test(body) ? parseInt(body, 10) : NaN;
  if (!Number.isFinite(n)) throw new Error(`${what} "${s}" is not a number`);
  return neg ? -n : n;
}

function parseBytes(v: string): Uint8Array {
  const hex = v.replace(/\s+/g, '');
  if (!/^([0-9a-fA-F]{2})+$/.test(hex) || hex.length > 0x200) throw new Error(`bytes "${v}" must be hex pairs (up to 256 bytes)`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const KNOWN_CHARACTERISTICS = new Set([
  'loop', 'recursive call', 'calls from', 'calls to', 'tight loop', 'stack string', 'nzxor', 'peb access', 'fs access', 'gs access',
  'cross section flow', 'indirect call', 'call $+5', 'embedded pe', 'mixed mode', 'forwarded export', 'unmanaged call',
]);

/** Parses one feature from a YAML key and value. */
function parseFeature(key: string, raw: unknown, warn: (m: string) => void): Feature {
  // YAML turns 0xEDB88320 into a number; show numbers in hex as rule authors write them
  const text = typeof raw === 'number' && Number.isInteger(raw) ? `${key}: ${raw < 0 ? '-' : ''}0x${Math.abs(raw).toString(16).toUpperCase()}` : `${key}: ${String(raw)}`;
  const k = key.trim();
  const opm = /^operand\[\d+\]\.(number|offset)$/.exec(k);
  const kind = (opm ? opm[1] : k) as FeatureKind;
  switch (kind) {
    case 'string': {
      const s = String(raw);
      const rm = /^\/(.*)\/([ism]*)$/s.exec(s);
      if (rm) {
        assertSafeRegex(rm[1]!);
        return { kind: 'string', value: s, re: new RegExp(rm[1]!, rm[2]!.replace('m', '')), text };
      }
      return { kind: 'string', value: s, text };
    }
    case 'substring': return { kind: 'substring', value: String(raw), text };
    case 'api': case 'import': {
      const [v, d] = splitDescription(String(raw));
      // kernel32.CreateFileA, ws2_32.#1 (ordinal) or CreateFile
      const dot = v.lastIndexOf('.');
      const lib = dot > 0 && !v.includes('::') ? v.slice(0, dot).toLowerCase().replace(/\.(dll|so.*)$/, '') : undefined;
      const name = lib ? v.slice(dot + 1) : v;
      return { kind, value: normApi(name), lib, description: d, text };
    }
    case 'export': case 'section': case 'mnemonic': case 'os': case 'arch': case 'format': {
      const [v, d] = splitDescription(String(raw));
      return { kind, value: kind === 'export' || kind === 'section' ? v : v.toLowerCase(), description: d, text };
    }
    case 'characteristic': {
      const [v, d] = splitDescription(String(raw));
      const c = v.toLowerCase();
      if (!KNOWN_CHARACTERISTICS.has(c)) warn(`unknown characteristic "${v}"`);
      return { kind, value: c, description: d, text };
    }
    case 'number': case 'offset': {
      const [v, d] = typeof raw === 'number' ? [raw, undefined] : splitDescription(String(raw));
      return { kind, value: parseNumber(v, kind), description: d, text };
    }
    case 'bytes': {
      const [v, d] = splitDescription(String(raw));
      const b = parseBytes(v);
      return { kind, value: [...b].map((x) => x.toString(16).padStart(2, '0')).join(''), bytes: b, description: d, text };
    }
    case 'match': return { kind, value: String(raw).trim(), text };
    default:
      warn(`feature "${key}" is not supported and never matches`);
      return { kind: 'unsupported', value: k, text };
  }
}

function parseCount(key: string, raw: unknown, warn: (m: string) => void): RuleNode {
  const bb = /^count\(\s*basic blocks\s*\)$/.exec(key.trim());
  const m = bb ? null : /^count\(\s*([\w.[\]/]+)\s*(?:\(\s*(.*)\s*\))?\s*\)$/s.exec(key.trim());
  if (!bb && !m) throw new Error(`bad count "${key}"`);
  const f: Feature = bb ? { kind: 'basic blocks', value: 'basic blocks', text: 'basic blocks' } : m![2] !== undefined ? parseFeature(m![1]!, m![2], warn) : parseFeature('characteristic', m![1]!, warn);
  const v = String(raw).trim();
  let min: number, max: number;
  let mm: RegExpExecArray | null;
  if ((mm = /^(\w+)\s+or\s+more$/.exec(v))) { min = parseNumber(mm[1], 'count'); max = Infinity; }
  else if ((mm = /^(\w+)\s+or\s+fewer$/.exec(v))) { min = 0; max = parseNumber(mm[1], 'count'); }
  else if ((mm = /^\(\s*(\w+)\s*,\s*(\w+)\s*\)$/.exec(v))) { min = parseNumber(mm[1], 'count'); max = parseNumber(mm[2], 'count'); }
  else { min = max = parseNumber(v, 'count'); }
  return { op: 'count', f, min, max };
}

const SCOPE_NAMES: Record<string, Scope> = { file: 'file', function: 'function', 'basic block': 'basic block', instruction: 'instruction' };

function parseNode(item: unknown, depth: number, budget: { n: number }, warn: (m: string) => void): RuleNode | undefined {
  if (depth > RULE_LIMITS.maxDepth) throw new Error('rule is nested too deeply');
  if (--budget.n < 0) throw new Error('rule has too many nodes');
  if (item === null || typeof item !== 'object' || Array.isArray(item)) throw new Error(`expected a mapping in features, got ${JSON.stringify(item)?.slice(0, 60)}`);
  const entries = Object.entries(item as Record<string, unknown>).filter(([k]) => k !== 'description');
  if (entries.length !== 1) {
    if (!entries.length) return undefined;
    throw new Error(`each features item takes one key, got ${entries.map(([k]) => k).join(', ')}`);
  }
  const [key, val] = entries[0]!;
  const list = (v: unknown): RuleNode[] => {
    if (!Array.isArray(v)) throw new Error(`"${key}" needs a list`);
    return v.map((x) => parseNode(x, depth + 1, budget, warn)).filter((x): x is RuleNode => !!x);
  };
  if (key === 'and' || key === 'or') return { op: key, children: list(val) };
  if (key === 'not') { const c = list(val); if (c.length !== 1) throw new Error('"not" takes exactly one child'); return { op: 'not', child: c[0]! }; }
  if (key === 'optional') return { op: 'some', min: 0, children: list(val) };
  const some = /^(\d+)\s+or\s+more$/.exec(key);
  if (some) return { op: 'some', min: parseInt(some[1]!, 10), children: list(val) };
  if (SCOPE_NAMES[key]) {
    const c = list(val);
    return { op: 'scope', scope: SCOPE_NAMES[key]!, child: c.length === 1 ? c[0]! : { op: 'and', children: c } };
  }
  if (key.startsWith('count(')) return parseCount(key, val, warn);
  return { op: 'feature', f: parseFeature(key, val, warn) };
}

function collectDeps(n: RuleNode, out: Set<string>): void {
  switch (n.op) {
    case 'and': case 'or': case 'some': for (const c of n.children) collectDeps(c, out); break;
    case 'not': case 'scope': collectDeps(n.child, out); break;
    case 'feature': if (n.f.kind === 'match') out.add(String(n.f.value)); break;
    case 'count': if (n.f.kind === 'match') out.add(String(n.f.value)); break;
  }
}

export interface ParseResult { rules: CapRule[]; errors: { rule: string; source: string; message: string }[]; warnings: { rule: string; message: string }[] }

/** Parses one capa style rule document (already decoded from YAML). */
export function ruleFromDoc(doc: unknown, source: string, warn: (m: string) => void): CapRule {
  const d = doc as { rule?: { meta?: Record<string, unknown>; features?: unknown } };
  const meta = d?.rule?.meta;
  if (!meta || typeof meta !== 'object') throw new Error('missing rule.meta');
  const name = typeof meta.name === 'string' ? meta.name.trim() : '';
  if (!name) throw new Error('missing rule.meta.name');
  const scopes = meta.scopes as Record<string, unknown> | undefined;
  const scopeText = String((scopes && typeof scopes === 'object' ? scopes.static : undefined) ?? meta.scope ?? 'function').trim();
  if (scopeText === 'unsupported') throw new Error('rule has no static scope');
  const scope = SCOPE_NAMES[scopeText];
  if (!scope) throw new Error(`unknown scope "${scopeText}"`);
  const features = d.rule!.features;
  if (!Array.isArray(features) || features.length === 0) throw new Error('missing rule.features');
  const budget = { n: RULE_LIMITS.maxNodes };
  const nodes = features.map((x) => parseNode(x, 0, budget, warn)).filter((x): x is RuleNode => !!x);
  if (!nodes.length) throw new Error('rule.features is empty');
  const node: RuleNode = nodes.length === 1 ? nodes[0]! : { op: 'and', children: nodes };
  const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined || v === null ? [] : [String(v)]);
  const attack = arr(meta['att&ck']).map(parseAttack).filter((x): x is AttackRef => !!x);
  const mbc = arr(meta.mbc).map(parseMbc).filter((x): x is MbcRef => !!x);
  for (const a of arr(meta['att&ck'])) if (!parseAttack(a)) warn(`att&ck entry "${a}" has no [Txxxx] id`);
  const deps = new Set<string>();
  collectDeps(node, deps);
  return {
    name, namespace: typeof meta.namespace === 'string' ? meta.namespace : undefined, scope,
    description: typeof meta.description === 'string' ? meta.description : undefined,
    attack, mbc, references: arr(meta.references).slice(0, 20), lib: meta.lib === true, node, deps: [...deps], source,
  };
}

/**
 * Parses rule text: one YAML document per rule, several documents separated by "---", or a YAML list
 * of rule documents. Bad rules are reported in errors and skipped; good ones still load.
 */
export function parseCapRules(text: string, source = 'user'): ParseResult {
  if (text.length > RULE_LIMITS.maxText) throw new Error(`rule text is ${text.length} characters, the limit is ${RULE_LIMITS.maxText}`);
  const out: ParseResult = { rules: [], errors: [], warnings: [] };
  const chunks = text.split(/^---[ \t]*$/m).filter((c) => c.trim());
  for (const chunk of chunks) {
    let doc: unknown;
    try { doc = parseYaml(chunk, { maxAliasCount: 16, prettyErrors: false, uniqueKeys: false }); }
    catch (e) { out.errors.push({ rule: '?', source, message: `YAML: ${(e as Error).message.split('\n')[0]}` }); continue; }
    const docs = Array.isArray(doc) ? doc : [doc];
    for (const one of docs) {
      if (out.rules.length >= RULE_LIMITS.maxRules) throw new Error(`more than ${RULE_LIMITS.maxRules} rules`);
      const nm = (one as { rule?: { meta?: { name?: unknown } } })?.rule?.meta?.name;
      const label = typeof nm === 'string' ? nm : '?';
      try {
        out.rules.push(ruleFromDoc(one, source, (m) => out.warnings.push({ rule: label, message: m })));
      } catch (e) { out.errors.push({ rule: label, source, message: (e as Error).message }); }
    }
  }
  return out;
}
