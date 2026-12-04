// yara-lite: a pure TypeScript implementation of the common YARA / YARA-X rule language.
//
// Strings: text (nocase, wide, ascii, fullword, private, xor, xor(n), xor(a-b), base64, base64wide,
// base64("alphabet")), hex (?? and nibble wildcards, ~ negation, [n-m] / [n-] / [-] jumps,
// ( AA | BB CC ) alternatives), regex (/re/is with nocase, wide, ascii, fullword, private).
// Conditions: and, or, not, defined, full YARA arithmetic and bitwise precedence, comparisons,
// string operators (contains, icontains, startswith, istartswith, endswith, iendswith, iequals,
// matches), "any|all|none|N|N% of <set> [at X | in (A..B)]", "for <quant> of <set> : (...)" with
// $, #, @, !, "for <quant> <var> in (A..B) | (x, y) | <array> : (...)", $a, #a, #a in (A..B),
// @a[i], !a[i], "$a at X", "$a in (A..B)", filesize, entrypoint, int8..uint32be at offset, KB/MB,
// references to earlier rules, private and global rules, and import "pe" / "elf" / "math" / "hash" /
// "console" / "time" with the module fields listed in docs/rules.md.
import type { RuleMatch } from '../types.js';
import { buildModules, SUPPORTED_MODULES, type ModObject, type ModValue } from './modules.js';

/** One byte position in a hex string: matches when (byte & mask) === value, inverted when not is set. */
interface HexByte { v: number; m: number; not?: boolean }

type StrDef =
  | { id: string; kind: 'text'; value: string; nocase: boolean; wide: boolean; ascii: boolean; fullword: boolean; xor?: [number, number]; base64?: { alphabet?: string; wide: boolean; plain: boolean }; private: boolean }
  | { id: string; kind: 'hex'; variants: { parts: HexByte[][]; jumps: [number, number][] }[]; private: boolean }
  | { id: string; kind: 'regex'; re: RegExp; wide: boolean; ascii: boolean; fullword: boolean; private: boolean };

export interface Rule {
  name: string;
  tags: string[];
  meta: Record<string, string>;
  strings: StrDef[];
  condition: string;
  /** private rules are evaluated but not reported */
  private?: boolean;
  /** a false global rule makes every other rule in the text false */
  global?: boolean;
}

/**
 * Limits that keep a scan bounded when the data, or a rule, is hostile. Files are attacker
 * input and rule text can come from an agent, so every loop below has a ceiling.
 */
export const YARA_LIMITS = {
  /** Largest rule text accepted, in characters. */
  maxRuleText: 512 * 1024,
  /** Most rules in one rule text. */
  maxRules: 2000,
  /** Longest text, hex or regex string definition, in characters. */
  maxStringDef: 1024,
  /** Longest condition, in characters. */
  maxCondition: 8192,
  /** Most jumps in one hex string. */
  maxHexJumps: 16,
  /** Most concrete patterns one hex string with alternatives expands to. */
  maxHexVariants: 256,
  /** Byte comparisons allowed per string before the search stops early. */
  workPerString: 50_000_000,
  /** Condition evaluation steps allowed per rule. */
  conditionSteps: 200_000,
  /** Deepest nesting of a condition expression. */
  maxConditionDepth: 200,
  /** Largest data prefix regex strings run on, in bytes. */
  maxRegexData: 16_000_000,
  /** Matches kept per string. */
  maxMatchesPerString: 1000,
};

/** Removes block and line comments in one linear pass. Unterminated block comments are kept as text. */
function stripComments(src: string): string {
  let out = '';
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      if (end < 0) { out += src.slice(i); break; }
      i = end + 2;
      continue;
    }
    if (c === '/' && src[i + 1] === '/') {
      const prev = out[out.length - 1];
      if (prev !== ':' && prev !== '"' && prev !== '\\') {
        const nl = src.indexOf('\n', i);
        i = nl < 0 ? src.length : nl;
        continue;
      }
    }
    out += c;
    i++;
  }
  return out;
}

/**
 * Rejects regex strings that can backtrack catastrophically: nested quantifiers such as
 * (a+)+ or (a|aa)*, quantified groups that contain alternation over a quantified atom, and
 * backreferences. The check is conservative; rewrite a refused pattern without nesting.
 */
export function assertSafeRegex(src: string): void {
  if (src.length > YARA_LIMITS.maxStringDef) throw new Error(`regex is longer than ${YARA_LIMITS.maxStringDef} characters`);
  if (/\\[1-9]|\\k</.test(src)) throw new Error('regex backreferences are not supported');
  const stack: { quant: boolean; alt: boolean }[] = [];
  let quantInGroup = false;
  let altInGroup = false;
  let inClass = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') { i++; continue; }
    if (inClass) { if (c === ']') inClass = false; continue; }
    if (c === '[') { inClass = true; continue; }
    if (c === '(') { stack.push({ quant: quantInGroup, alt: altInGroup }); quantInGroup = false; altInGroup = false; continue; }
    if (c === '|') { altInGroup = true; continue; }
    const isQuant = c === '*' || c === '+' || c === '?' || (c === '{' && /^\{\d+(,\d*)?\}/.test(src.slice(i)));
    if (c === ')') {
      const inner: { quant: boolean; alt: boolean } = { quant: quantInGroup, alt: altInGroup };
      const outer = stack.pop() ?? { quant: false, alt: false };
      const next = src[i + 1];
      const groupQuantified = next === '*' || next === '+' || (next === '{' && /^\{\d+,\d*\}/.test(src.slice(i + 1)) && !/^\{(\d+),\1\}/.test(src.slice(i + 1)));
      if (groupQuantified && (inner.quant || inner.alt)) throw new Error(`regex /${src}/ has a repeated group that contains a quantifier or alternation, which can take exponential time`);
      quantInGroup = outer.quant || inner.quant || groupQuantified;
      altInGroup = outer.alt;
      continue;
    }
    if (isQuant && c !== '?') quantInGroup = true;
  }
}

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype', 'hasOwnProperty', 'toString', 'valueOf', 'toJSON']);

function unescapeText(s: string): string {
  return s.replace(/\\(x[0-9a-fA-F]{2}|.)/g, (_, e: string) => {
    if (e[0] === 'x' && e.length === 3) return String.fromCharCode(parseInt(e.slice(1), 16));
    return e === 'n' ? '\n' : e === 't' ? '\t' : e === 'r' ? '\r' : e;
  });
}

/** Parses the modifier text after a string definition. */
function parseMods(id: string, ruleName: string, kind: StrDef['kind'], src: string) {
  const m = src.trim();
  const mods = { nocase: false, wide: false, ascii: false, fullword: false, private: false, xor: undefined as [number, number] | undefined, base64: undefined as { alphabet?: string; wide: boolean; plain: boolean } | undefined };
  const re = /\s*(nocase|wide|ascii|fullword|private|xor|base64wide|base64)(\s*\(([^)]{0,200})\))?/gy;
  let pos = 0;
  let mm: RegExpExecArray | null;
  while (pos < m.length && (re.lastIndex = pos, mm = re.exec(m))) {
    pos = re.lastIndex;
    const name = mm[1]!;
    const arg = mm[3]?.trim();
    if (kind !== 'text' && !['private', 'nocase', 'wide', 'ascii', 'fullword'].includes(name)) throw new Error(`rule ${ruleName}: string ${id}: the ${name} modifier only applies to text strings`);
    if (kind === 'hex' && name !== 'private') throw new Error(`rule ${ruleName}: string ${id}: hex strings only take the private modifier`);
    switch (name) {
      case 'nocase': mods.nocase = true; break;
      case 'wide': mods.wide = true; break;
      case 'ascii': mods.ascii = true; break;
      case 'fullword': mods.fullword = true; break;
      case 'private': mods.private = true; break;
      case 'xor': {
        if (!arg) { mods.xor = [0, 255]; break; }
        const r2 = /^(0x[0-9a-fA-F]+|\d+)(?:\s*-\s*(0x[0-9a-fA-F]+|\d+))?$/.exec(arg);
        if (!r2) throw new Error(`rule ${ruleName}: string ${id}: bad xor range "${arg}"`);
        const lo = Number(r2[1]), hi = r2[2] !== undefined ? Number(r2[2]) : lo;
        if (!(lo >= 0 && hi <= 255 && lo <= hi)) throw new Error(`rule ${ruleName}: string ${id}: xor range must be within 0-255`);
        mods.xor = [lo, hi];
        break;
      }
      case 'base64': case 'base64wide': {
        let alphabet: string | undefined;
        if (arg) {
          const q = /^"((?:[^"\\]|\\.)*)"$/.exec(arg);
          alphabet = q ? unescapeText(q[1]!) : undefined;
          if (!alphabet || alphabet.length !== 64) throw new Error(`rule ${ruleName}: string ${id}: a base64 alphabet must have 64 characters`);
        }
        const cur = mods.base64 ?? { alphabet, wide: false, plain: false };
        if (name === 'base64wide') cur.wide = true; else cur.plain = true;
        cur.alphabet ??= alphabet;
        mods.base64 = cur;
        break;
      }
    }
  }
  if (pos < m.length) throw new Error(`rule ${ruleName}: string ${id}: unknown modifier "${m.slice(pos).trim().slice(0, 40)}"`);
  if (mods.base64 && (mods.nocase || mods.xor || mods.fullword)) throw new Error(`rule ${ruleName}: string ${id}: base64 cannot be combined with nocase, xor or fullword`);
  if (mods.xor && mods.nocase) throw new Error(`rule ${ruleName}: string ${id}: xor cannot be combined with nocase`);
  return mods;
}

export function parseRules(src: string): Rule[] {
  if (src.length > YARA_LIMITS.maxRuleText) throw new Error(`rule text is ${src.length} characters, the limit is ${YARA_LIMITS.maxRuleText}`);
  const text = stripComments(src);
  // import statements: supported modules are accepted, others are refused with a clear message
  for (const im of text.matchAll(/^\s*import\s+"([^"\n]{1,64})"/gm)) {
    if (!SUPPORTED_MODULES.has(im[1]!)) throw new Error(`module "${im[1]}" is not supported by yara-lite (supported: ${[...SUPPORTED_MODULES].join(', ')})`);
  }
  if (/^\s*include\s+"/m.test(text)) throw new Error('include statements are not supported; paste the included rules instead');
  const rules: Rule[] = [];
  const ruleRe = /\b((?:private\s+|global\s+)*)rule\s+(\w+)\s*(?::\s*(\w+(?:[ \t]+\w+)*))?\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = ruleRe.exec(text))) {
    const ruleName = m[2] as string;
    // find the matching closing brace, skipping strings and regexes roughly
    let depth = 1, i = ruleRe.lastIndex, inStr = false;
    for (; i < text.length && depth > 0; i++) {
      const c = text[i];
      if (c === '"' && text[i - 1] !== '\\') inStr = !inStr;
      if (inStr) continue;
      if (c === '{') depth++; else if (c === '}') depth--;
    }
    const body = text.slice(ruleRe.lastIndex, i - 1);
    ruleRe.lastIndex = i;
    const sec = (name: string) => {
      const r = new RegExp(`\\b${name}\\s*:([\\s\\S]*?)(?=\\b(?:meta|strings|condition)\\s*:|$)`);
      return r.exec(body)?.[1]?.trim() ?? '';
    };
    // Built with fromEntries so a meta key such as __proto__ becomes a plain own property
    // instead of reaching the prototype. Keys that shadow Object methods are dropped.
    const metaEntries: [string, string][] = [];
    for (const line of sec('meta').split('\n')) {
      const mm = /^\s*(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|(\S+))/.exec(line);
      if (mm && !UNSAFE_KEYS.has(mm[1] as string)) metaEntries.push([mm[1] as string, (mm[2] ?? mm[3]) as string]);
    }
    const meta: Record<string, string> = Object.fromEntries(metaEntries);
    const strings: StrDef[] = [];
    const strSrc = sec('strings');
    // Each alternative is bounded and cannot cross a line (hex strings may span lines up to the
    // length cap), so an unterminated quote or brace costs at most maxStringDef per position.
    const sre = /\$(\w*)\s*=\s*(?:"((?:[^"\\\n]|\\.){0,1024})"|\{([^}]{0,4096})\}|\/((?:[^\/\\\n]|\\.){1,1024})\/([is]*))([^\n$]*)/g;
    let sm: RegExpExecArray | null;
    let anon = 0;
    const seen = new Set<string>();
    while ((sm = sre.exec(strSrc))) {
      const id = '$' + (sm[1] || `anon${anon++}`);
      if (sm[1] && seen.has(id)) throw new Error(`rule ${ruleName}: string ${id} is defined twice`);
      seen.add(id);
      const modSrc = sm[6] ?? '';
      if (sm[2] !== undefined) {
        const mods = parseMods(id, ruleName, 'text', modSrc);
        const value = unescapeText(sm[2]);
        if (!value.length) throw new Error(`rule ${ruleName}: string ${id} is empty`);
        const wide = mods.wide;
        strings.push({ id, kind: 'text', value, nocase: mods.nocase, wide, ascii: !wide || mods.ascii, fullword: mods.fullword, xor: mods.xor, base64: mods.base64, private: mods.private });
      } else if (sm[3] !== undefined) {
        const mods = parseMods(id, ruleName, 'hex', modSrc);
        strings.push({ ...parseHex(id, ruleName, sm[3]), private: mods.private });
      } else if (sm[4] !== undefined) {
        const mods = parseMods(id, ruleName, 'regex', modSrc);
        try { assertSafeRegex(sm[4]); } catch (e) { throw new Error(`rule ${ruleName}: string ${id}: ${(e as Error).message}`); }
        let flags = (sm[5] ?? '').replace(/[^is]/g, '');
        if (mods.nocase && !flags.includes('i')) flags += 'i';
        let re: RegExp;
        try { re = new RegExp(sm[4], flags + 'g'); } catch (e) { throw new Error(`rule ${ruleName}: string ${id}: ${(e as Error).message}`); }
        strings.push({ id, kind: 'regex', re, wide: mods.wide, ascii: !mods.wide || mods.ascii, fullword: mods.fullword, private: mods.private });
      }
    }
    if (rules.length >= YARA_LIMITS.maxRules) throw new Error(`more than ${YARA_LIMITS.maxRules} rules`);
    const condition = sec('condition') || 'any of them';
    if (condition.length > YARA_LIMITS.maxCondition) throw new Error(`rule ${ruleName}: condition is longer than ${YARA_LIMITS.maxCondition} characters`);
    const mods = m[1] ?? '';
    rules.push({ name: ruleName, tags: (m[3] ?? '').trim().split(/\s+/).filter(Boolean), meta, strings, condition, private: /private/.test(mods) || undefined, global: /global/.test(mods) || undefined });
  }
  // Conditions are parsed up front so a syntax error names its rule before any scan starts.
  const known = new Set<string>();
  for (const r of rules) {
    try { parseCondition(r.condition, new Set(r.strings.map((s) => s.id)), known); }
    catch (e) { throw new Error(`rule ${r.name}: ${(e as Error).message}`); }
    known.add(r.name);
  }
  return rules;
}

// ---------- hex strings ----------

function parseHexByte(t: string): HexByte {
  const not = t.startsWith('~');
  const s = not ? t.slice(1) : t;
  const hi = s[0]!, lo = s[1]!;
  const v = (hi === '?' ? 0 : parseInt(hi, 16) << 4) | (lo === '?' ? 0 : parseInt(lo, 16));
  const m = (hi === '?' ? 0 : 0xf0) | (lo === '?' ? 0 : 0x0f);
  if (not && m === 0) throw new Error('~?? never matches');
  return not ? { v, m, not: true } : { v, m };
}

function parseHex(id: string, ruleName: string, src: string): Extract<StrDef, { kind: 'hex' }> {
  const fail = (msg: string): never => { throw new Error(`rule ${ruleName}: hex string ${id}: ${msg}`); };
  const toks = src.replace(/\s+/g, ' ').match(/\[[^\]]*\]|~?[0-9a-fA-F?]{2}|\(|\)|\||\S/g) ?? [];
  // Each element is a byte or a list of alternatives (each alternative a fixed byte sequence).
  type El = { kind: 'byte'; b: HexByte } | { kind: 'alt'; opts: HexByte[][] } | { kind: 'jump'; lo: number; hi: number };
  const els: El[] = [];
  let i = 0;
  const readAlt = (): HexByte[][] => {
    // done: finished branches; cur: the variants of the branch being read (nested groups multiply it)
    const done: HexByte[][] = [];
    let cur: HexByte[][] = [[]];
    while (i < toks.length) {
      const t = toks[i++]!;
      if (t === ')') { done.push(...cur); return done; }
      if (t === '|') { done.push(...cur); cur = [[]]; continue; }
      if (t === '(') {
        const inner = readAlt();
        const next: HexByte[][] = [];
        for (const o of cur) for (const x of inner) next.push([...o, ...x]);
        if (next.length + done.length > YARA_LIMITS.maxHexVariants) fail('too many alternatives');
        cur = next;
        continue;
      }
      if (t.startsWith('[')) fail('jumps inside alternatives are not supported');
      if (!/^~?[0-9a-fA-F?]{2}$/.test(t)) fail(`unexpected "${t}"`);
      const b = parseHexByte(t);
      for (const o of cur) o.push(b);
    }
    return fail('unclosed (');
  };
  while (i < toks.length) {
      const t = toks[i++]!;
      if (t === ')') return opts;
      if (t === '|') { opts.push([]); continue; }
      if (t === '(') {
        // nested alternatives: expand into the current options
        const inner = readAlt();
        const next: HexByte[][] = [];
        for (const o of opts.splice(opts.length - 1, 1)) for (const x of inner) next.push([...o, ...x]);
        opts.push(...next);
        if (opts.length > YARA_LIMITS.maxHexVariants) fail('too many alternatives');
        continue;
      }
      if (t.startsWith('[')) fail('jumps inside alternatives are not supported');
      if (!/^~?[0-9a-fA-F?]{2}$/.test(t)) fail(`unexpected "${t}"`);
      opts[opts.length - 1]!.push(parseHexByte(t));
    }
    return fail('unclosed (');
  };
  while (i < toks.length) {
    const t = toks[i++]!;
    if (t === '(') { els.push({ kind: 'alt', opts: readAlt() }); continue; }
    if (t.startsWith('[')) {
      const body = t.slice(1, -1).trim();
      const mm = /^(\d*)\s*(-?)\s*(\d*)$/.exec(body);
      if (!mm) fail(`bad jump ${t}`);
      const lo = mm![1] ? parseInt(mm![1], 10) : 0;
      const hi = mm![2] ? (mm![3] ? parseInt(mm![3], 10) : 4096) : lo;
      if (!(lo >= 0 && hi >= lo)) fail(`bad jump ${t}`);
      els.push({ kind: 'jump', lo, hi: Math.min(hi, lo + 65536) });
      continue;
    }
    if (/^~?[0-9a-fA-F?]{2}$/.test(t)) { els.push({ kind: 'byte', b: parseHexByte(t) }); continue; }
    fail(`unexpected "${t}"`);
  }
  if (!els.length) fail('is empty');
  if (els[0]!.kind === 'jump' || els[els.length - 1]!.kind === 'jump') fail('cannot start or end with a jump');
  if (els.filter((e) => e.kind === 'jump').length > YARA_LIMITS.maxHexJumps) fail(`has more than ${YARA_LIMITS.maxHexJumps} jumps`);
  // Expand alternatives into concrete variants.
  let variants: { parts: HexByte[][]; jumps: [number, number][] }[] = [{ parts: [[]], jumps: [] }];
  for (const e of els) {
    if (e.kind === 'jump') { for (const v of variants) { v.jumps.push([e.lo, e.hi]); v.parts.push([]); } continue; }
    if (e.kind === 'byte') { for (const v of variants) v.parts[v.parts.length - 1]!.push(e.b); continue; }
    const next: typeof variants = [];
    for (const v of variants) for (const o of e.opts) {
      const parts = v.parts.map((p) => p.slice());
      parts[parts.length - 1]!.push(...o);
      next.push({ parts, jumps: v.jumps.slice() });
    }
    if (next.length > YARA_LIMITS.maxHexVariants) fail(`expands to more than ${YARA_LIMITS.maxHexVariants} patterns`);
    variants = next;
  }
  for (const v of variants) if (v.parts.some((p) => p.length === 0)) fail('has two jumps in a row or an empty alternative next to a jump');
  return { id, kind: 'hex', variants, private: false };
}

// ---------- searching ----------

function encodeWide(s: string): Uint8Array { const o = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) o[i * 2] = s.charCodeAt(i) & 0xff; return o; }
function encode(s: string): Uint8Array { const o = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 0xff; return o; }
const lower = (b: number) => (b >= 65 && b <= 90 ? b + 32 : b);
const isWordByte = (b: number | undefined) => b !== undefined && ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b === 95);

type Hit = { off: number; len: number; xorKey?: number };

function findAll(data: Uint8Array, needle: Uint8Array, nocase: boolean, fullword: boolean, cap: number): number[] {
  const hits: number[] = [];
  const n = needle.length; if (!n) return hits;
  const f = needle[0] as number;
  const firsts = nocase && ((f >= 65 && f <= 90) || (f >= 97 && f <= 122)) ? [lower(f), lower(f) - 32] : [f];
  let budget = YARA_LIMITS.workPerString;
  const check = (i: number): boolean => {
    for (let j = 1; j < n; j++) {
      budget--;
      const a = data[i + j] as number, b = needle[j] as number;
      if (a !== b && !(nocase && lower(a) === lower(b))) return false;
    }
    if (fullword && (isWordByte(data[i - 1]) || isWordByte(data[i + n]))) return false;
    return true;
  };
  for (const first of firsts) {
    let i = data.indexOf(first);
    while (i >= 0 && i + n <= data.length && hits.length < cap && budget > 0) {
      if (check(i)) hits.push(i);
      i = data.indexOf(first, i + 1);
    }
  }
  return hits.sort((a, b) => a - b);
}

/** Single byte XOR search in one pass: the key is fixed by the first byte at each position. */
function findXor(data: Uint8Array, needle: Uint8Array, lo: number, hi: number, fullword: boolean, cap: number): Hit[] {
  const hits: Hit[] = [];
  const n = needle.length;
  let budget = YARA_LIMITS.workPerString;
  const n0 = needle[0]!;
  for (let i = 0; i + n <= data.length && hits.length < cap && budget > 0; i++) {
    const k = data[i]! ^ n0;
    if (k < lo || k > hi) continue;
    let ok = true;
    for (let j = 1; j < n; j++) { budget--; if ((data[i + j]! ^ k) !== needle[j]) { ok = false; break; } }
    if (!ok) continue;
    // fullword is checked on the decoded neighbours, as YARA does
    if (fullword && (isWordByte(i > 0 ? data[i - 1]! ^ k : undefined) || isWordByte(i + n < data.length ? data[i + n]! ^ k : undefined))) continue;
    hits.push({ off: i, len: n, xorKey: k });
  }
  return hits;
}

const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** The three base64 forms of s (one per alignment), trimmed to the characters that only depend on s. */
export function base64Variants(s: string, alphabet = STD_B64): string[] {
  const out: string[] = [];
  for (let shift = 0; shift < 3; shift++) {
    const bytes = [...new Array(shift).fill(0), ...Array.from(s, (c) => c.charCodeAt(0) & 0xff)];
    let enc = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const a = bytes[i]!, b = bytes[i + 1], c = bytes[i + 2];
      enc += alphabet[a >> 2]! + alphabet[((a & 3) << 4) | ((b ?? 0) >> 4)]!;
      if (b !== undefined) enc += alphabet[((b & 15) << 2) | ((c ?? 0) >> 6)]!;
      if (c !== undefined) enc += alphabet[c & 63]!;
    }
    const start = Math.ceil((shift * 8) / 6);
    const end = Math.floor((bytes.length * 8) / 6);
    if (end > start) out.push(enc.slice(start, end));
  }
  return out;
}

function matchByte(b: number, p: HexByte): boolean { const eq = (b & p.m) === p.v; return p.not ? !eq : eq; }

function matchPart(data: Uint8Array, at: number, part: HexByte[]): boolean {
  if (at + part.length > data.length) return false;
  for (let j = 0; j < part.length; j++) if (!matchByte(data[at + j]!, part[j]!)) return false;
  return true;
}

function findHex(data: Uint8Array, v: { parts: HexByte[][]; jumps: [number, number][] }, cap: number, budgetRef: { n: number }): Hit[] {
  const hits: Hit[] = [];
  const parts = v.parts;
  const first = parts[0]!;
  const anchor = first.findIndex((x) => x.m === 0xff && !x.not);
  const anchorByte = anchor >= 0 ? first[anchor]!.v : -1;
  const nextStart = (from: number): number => {
    if (anchor < 0) return from;
    const k = data.indexOf(anchorByte, from + anchor);
    return k < 0 ? -1 : k - anchor;
  };
  for (let i = nextStart(0); i >= 0 && i + first.length <= data.length && hits.length < cap; i = nextStart(i + 1)) {
    if (budgetRef.n <= 0) break;
    budgetRef.n -= first.length;
    if (!matchPart(data, i, first)) continue;
    // Resolve jumps left to right with backtracking. The shared budget stops pathological
    // patterns such as many open jumps over repetitive data.
    const walk = (pi: number, pos: number): number => {
      if (pi >= parts.length) return pos;
      const [lo, hi] = v.jumps[pi - 1]!;
      const part = parts[pi]!;
      for (let k = lo; k <= hi && pos + k + part.length <= data.length; k++) {
        budgetRef.n -= part.length || 1;
        if (budgetRef.n <= 0) return -1;
        if (matchPart(data, pos + k, part)) { const end = walk(pi + 1, pos + k + part.length); if (end >= 0) return end; }
      }
      return -1;
    };
    const end = walk(1, i + first.length);
    if (end >= 0) hits.push({ off: i, len: end - i });
  }
  return hits;
}

type Hits = Map<string, Hit[]>;

function dedupe(list: Hit[]): Hit[] {
  list.sort((a, b) => a.off - b.off || b.len - a.len);
  const out: Hit[] = [];
  for (const h of list) if (!out.length || out[out.length - 1]!.off !== h.off) out.push(h);
  return out;
}

function searchStrings(data: Uint8Array, rule: Rule, latin: string, wideLatin: () => string): Hits {
  const hits: Hits = new Map();
  const cap = YARA_LIMITS.maxMatchesPerString;
  for (const s of rule.strings) {
    let list: Hit[] = [];
    if (s.kind === 'text') {
      if (s.base64) {
        for (const form of base64Variants(s.value, s.base64.alphabet)) {
          if (s.base64.plain) list.push(...findAll(data, encode(form), false, false, cap).map((o) => ({ off: o, len: form.length })));
          if (s.base64.wide) list.push(...findAll(data, encodeWide(form), false, false, cap).map((o) => ({ off: o, len: form.length * 2 })));
        }
      } else if (s.xor) {
        if (s.ascii) list.push(...findXor(data, encode(s.value), s.xor[0], s.xor[1], s.fullword, cap));
        if (s.wide) list.push(...findXor(data, encodeWide(s.value), s.xor[0], s.xor[1], s.fullword, cap));
      } else {
        if (s.ascii) list.push(...findAll(data, encode(s.value), s.nocase, s.fullword, cap).map((o) => ({ off: o, len: s.value.length })));
        if (s.wide) list.push(...findAll(data, encodeWide(s.value), s.nocase, s.fullword, cap).map((o) => ({ off: o, len: s.value.length * 2 })));
      }
    } else if (s.kind === 'hex') {
      const budget = { n: YARA_LIMITS.workPerString };
      for (const v of s.variants) { list.push(...findHex(data, v, cap, budget)); if (budget.n <= 0) break; }
    } else {
      const run = (hay: string, scale: number) => {
        s.re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = s.re.exec(hay)) && list.length < cap) {
          const off = m.index * scale, len = m[0].length * scale;
          if (!m[0].length) s.re.lastIndex++;
          if (s.fullword && (isWordByte(data[off - scale]) || isWordByte(data[off + len]))) continue;
          list.push({ off, len });
        }
      };
      if (s.ascii) run(latin, 1);
      if (s.wide) run(wideLatin(), 2);
    }
    const prev = hits.get(s.id) ?? [];
    hits.set(s.id, dedupe([...prev, ...list]).slice(0, cap));
  }
  return hits;
}

// ---------- conditions: tokenizer, parser (AST) and evaluator ----------

type Tok = { t: 'num' | 'str' | 'regex' | 'sid' | 'cnt' | 'off' | 'len' | 'op' | 'id'; v: string; flags?: string };

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (/\s/.test(c)) { i++; continue; }
    const rest = src.slice(i, i + 64);
    let m: RegExpExecArray | null;
    if ((m = /^(0x[0-9a-fA-F]+|0o[0-7]+|\d+(?:\.\d+)?(?:KB|MB)?)/.exec(rest))) { out.push({ t: 'num', v: m[1]! }); i += m[1]!.length; continue; }
    if (c === '"') {
      let j = i + 1, s = '';
      while (j < src.length && src[j] !== '"') { if (src[j] === '\\' && j + 1 < src.length) { s += src[j]! + src[j + 1]!; j += 2; } else s += src[j++]!; }
      if (j >= src.length) throw new Error('unterminated string in condition');
      out.push({ t: 'str', v: unescapeText(s) }); i = j + 1; continue;
    }
    if (c === '/') {
      let j = i + 1, s = '';
      while (j < src.length && src[j] !== '/' && src[j] !== '\n') { if (src[j] === '\\' && j + 1 < src.length) { s += src[j]! + src[j + 1]!; j += 2; } else s += src[j++]!; }
      if (src[j] !== '/') throw new Error('unterminated regex in condition');
      const fm = /^[is]*/.exec(src.slice(j + 1))![0];
      out.push({ t: 'regex', v: s, flags: fm }); i = j + 1 + fm.length; continue;
    }
    if ((m = /^\$(\w*\*?)/.exec(rest))) { out.push({ t: 'sid', v: '$' + m[1] }); i += m[0].length; continue; }
    if ((m = /^#(\w*)/.exec(rest))) { out.push({ t: 'cnt', v: '$' + m[1] }); i += m[0].length; continue; }
    if ((m = /^@(\w*)/.exec(rest))) { out.push({ t: 'off', v: '$' + m[1] }); i += m[0].length; continue; }
    if (src[i] === '!' && src[i + 1] !== '=') { m = /^!(\w*)/.exec(rest)!; out.push({ t: 'len', v: '$' + m[1] }); i += m[0].length; continue; }
    if ((m = /^(\.\.|==|!=|<=|>=|<<|>>|[<>()[\],+\-*\\%&|^~.:])/.exec(rest))) { out.push({ t: 'op', v: m[1]! }); i += m[1]!.length; continue; }
    if ((m = /^[A-Za-z_]\w*/.exec(rest))) { out.push({ t: 'id', v: m[0] }); i += m[0].length; continue; }
    throw new Error(`unexpected character "${c}" in condition`);
  }
  return out;
}

function num(v: string): number {
  if (v.startsWith('0x')) return parseInt(v, 16);
  if (v.startsWith('0o')) return parseInt(v.slice(2), 8);
  if (v.endsWith('KB')) return parseInt(v, 10) * 1024;
  if (v.endsWith('MB')) return parseInt(v, 10) * 1024 * 1024;
  return Number(v);
}

type Quant = { kind: 'any' } | { kind: 'all' } | { kind: 'none' } | { kind: 'n'; n: Node } | { kind: 'pct'; n: Node };
type Iter = { kind: 'range'; lo: Node; hi: Node } | { kind: 'list'; items: Node[] } | { kind: 'expr'; e: Node };
type Node =
  | { k: 'num'; v: number } | { k: 'str'; v: string } | { k: 'bool'; v: boolean } | { k: 'regex'; re: RegExp }
  | { k: 'filesize' } | { k: 'entrypoint' }
  | { k: 'not'; a: Node } | { k: 'defined'; a: Node } | { k: 'neg'; a: Node } | { k: 'bnot'; a: Node }
  | { k: 'bin'; op: string; a: Node; b: Node }
  | { k: 'strmatch'; id: string; at?: Node; range?: [Node, Node] }
  | { k: 'count'; id: string; range?: [Node, Node] }
  | { k: 'offset'; id: string; idx?: Node }
  | { k: 'length'; id: string; idx?: Node }
  | { k: 'of'; q: Quant; set: string[] | 'them'; at?: Node; range?: [Node, Node] }
  | { k: 'forof'; q: Quant; set: string[] | 'them'; body: Node }
  | { k: 'forin'; q: Quant; vars: string[]; iter: Iter; body: Node }
  | { k: 'intfn'; fn: string; a: Node }
  | { k: 'ident'; name: string }
  | { k: 'member'; a: Node; name: string }
  | { k: 'index'; a: Node; i: Node }
  | { k: 'call'; a: Node; args: Node[] };

const INT_FN = /^u?int(8|16|32)(be)?$/;
const KEYWORDS = new Set(['and', 'or', 'not', 'defined', 'of', 'them', 'for', 'in', 'at', 'any', 'all', 'none', 'true', 'false', 'filesize', 'entrypoint',
  'contains', 'icontains', 'startswith', 'istartswith', 'endswith', 'iendswith', 'iequals', 'matches']);
const STR_OPS = new Set(['contains', 'icontains', 'startswith', 'istartswith', 'endswith', 'iendswith', 'iequals', 'matches']);
const REL_OPS = new Set(['==', '!=', '<', '>', '<=', '>=']);

/**
 * Parses a condition into an AST. `ids` are the rule's string identifiers, `rules` the names of
 * rules defined earlier in the same text (usable as booleans).
 */
function parseCondition(src: string, ids: Set<string>, rules: Set<string>): Node {
  const toks = tokenize(src);
  let p = 0;
  let depth = 0;
  const peek = (o = 0) => toks[p + o];
  const isOp = (v: string, o = 0) => toks[p + o]?.t === 'op' && toks[p + o]?.v === v;
  const isId = (v: string, o = 0) => toks[p + o]?.t === 'id' && toks[p + o]?.v === v;
  const eat = (): Tok => { const t = toks[p++]; if (!t) throw new Error('condition ends too early'); return t; };
  const expectOp = (v: string) => { const t = eat(); if (t.t !== 'op' || t.v !== v) throw new Error(`expected "${v}" but found "${t.v}"`); };
  const expectId = (v: string) => { const t = eat(); if (t.t !== 'id' || t.v !== v) throw new Error(`expected "${v}" but found "${t.v}"`); };
  const enter = () => { if (++depth > YARA_LIMITS.maxConditionDepth) throw new Error('condition is nested too deeply'); };
  const checkId = (id: string, anonymousOk: boolean) => {
    if (id === '$') { if (!anonymousOk) throw new Error('$ without a name is only valid inside "for ... of"'); return; }
    if (!ids.has(id)) throw new Error(`condition uses ${id}, which is not defined in strings`);
  };
  let inForOf = 0;

  const range = (): [Node, Node] => { expectOp('('); const a = expr(); expectOp('..'); const b = expr(); expectOp(')'); return [a, b]; };
  const stringSet = (): string[] | 'them' => {
    if (isId('them')) { p++; return 'them'; }
    expectOp('(');
    const out: string[] = [];
    while (!isOp(')')) {
      const t = eat();
      if (t.t !== 'sid') throw new Error(`expected a string identifier in a set but found "${t.v}"`);
      if (t.v.endsWith('*')) {
        const pre = t.v.slice(0, -1);
        const m = [...ids].filter((i) => i.startsWith(pre));
        if (!m.length) throw new Error(`${t.v} matches no strings`);
        out.push(...m);
      } else { checkId(t.v, false); out.push(t.v); }
      if (isOp(',')) p++;
      else if (!isOp(')')) throw new Error('expected "," or ")" in a string set');
    }
    p++;
    return out;
  };
  const quantAhead = (): boolean => {
    const t = peek();
    if (!t) return false;
    if (t.t === 'id' && (t.v === 'any' || t.v === 'all' || t.v === 'none')) return true;
    if (t.t === 'num') return isId('of', 1) || (isOp('%', 1) && isId('of', 2));
    return false;
  };
  const quant = (): Quant => {
    const t = eat();
    if (t.t === 'id' && (t.v === 'any' || t.v === 'all' || t.v === 'none')) return { kind: t.v } as Quant;
    if (t.t === 'num') { if (isOp('%')) { p++; return { kind: 'pct', n: { k: 'num', v: num(t.v) } }; } return { kind: 'n', n: { k: 'num', v: num(t.v) } }; }
    throw new Error(`expected a quantifier but found "${t.v}"`);
  };

  function primary(): Node {
    enter();
    try {
      const t = peek();
      if (!t) throw new Error('condition ends too early');
      if (t.t === 'num') { p++; return { k: 'num', v: num(t.v) }; }
      if (t.t === 'str') { p++; return { k: 'str', v: t.v }; }
      if (t.t === 'regex') {
        p++;
        try { assertSafeRegex(t.v); return { k: 'regex', re: new RegExp(t.v, t.flags) }; } catch (e) { throw new Error(`regex /${t.v}/: ${(e as Error).message}`); }
      }
      if (t.t === 'op' && t.v === '(') { p++; const e = expr(); expectOp(')'); return e; }
      if (t.t === 'sid') {
        p++;
        if (t.v.endsWith('*')) throw new Error(`${t.v} is only valid inside a string set`);
        checkId(t.v, inForOf > 0);
        if (isId('at')) { p++; return { k: 'strmatch', id: t.v, at: unary() }; }
        if (isId('in')) { p++; return { k: 'strmatch', id: t.v, range: range() }; }
        return { k: 'strmatch', id: t.v };
      }
      if (t.t === 'cnt') {
        p++; checkId(t.v, inForOf > 0);
        if (isId('in')) { p++; return { k: 'count', id: t.v, range: range() }; }
        return { k: 'count', id: t.v };
      }
      if (t.t === 'off' || t.t === 'len') {
        p++; checkId(t.v, inForOf > 0);
        let idx: Node | undefined;
        if (isOp('[')) { p++; idx = expr(); expectOp(']'); }
        return t.t === 'off' ? { k: 'offset', id: t.v, idx } : { k: 'length', id: t.v, idx };
      }
      if (t.t === 'id') {
        if (t.v === 'true' || t.v === 'false') { p++; return { k: 'bool', v: t.v === 'true' }; }
        if (t.v === 'filesize') { p++; return { k: 'filesize' }; }
        if (t.v === 'entrypoint') { p++; return { k: 'entrypoint' }; }
        if (t.v === 'for') {
          p++;
          const q = quant();
          if (isId('of')) {
            p++;
            const set = stringSet();
            expectOp(':');
            expectOp('(');
            inForOf++;
            const body = expr();
            inForOf--;
            expectOp(')');
            return { k: 'forof', q, set, body };
          }
          const vars: string[] = [];
          for (;;) {
            const v = eat();
            if (v.t !== 'id' || KEYWORDS.has(v.v)) throw new Error(`expected a loop variable but found "${v.v}"`);
            vars.push(v.v);
            if (isOp(',')) { p++; continue; }
            break;
          }
          expectId('in');
          let iter: Iter;
          if (isOp('(')) {
            // (A..B) range or (x, y, z) list
            const save = p;
            p++;
            const first = expr();
            if (isOp('..')) { p++; const hi = expr(); expectOp(')'); iter = { kind: 'range', lo: first, hi }; }
            else {
              const items = [first];
              while (isOp(',')) { p++; items.push(expr()); }
              expectOp(')');
              iter = { kind: 'list', items };
              void save;
            }
          } else iter = { kind: 'expr', e: postfix() };
          expectOp(':');
          expectOp('(');
          for (const v of vars) locals.push(v);
          const body = expr();
          locals.splice(locals.length - vars.length, vars.length);
          expectOp(')');
          return { k: 'forin', q, vars, iter, body };
        }
        if (INT_FN.test(t.v) && isOp('(', 1)) { p += 2; const a = expr(); expectOp(')'); return { k: 'intfn', fn: t.v, a }; }
        if (KEYWORDS.has(t.v)) throw new Error(`unexpected "${t.v}"`);
        return postfix();
      }
      throw new Error(`unexpected "${t.v}"`);
    } finally { depth--; }
  }
  const locals: string[] = [];
  function postfix(): Node {
    const t = eat();
    if (t.t !== 'id') throw new Error(`unexpected "${t.v}"`);
    const isLocal = locals.includes(t.v);
    if (!isLocal && !rules.has(t.v) && !SUPPORTED_MODULES.has(t.v)) throw new Error(`unknown identifier "${t.v}"`);
    let n: Node = { k: 'ident', name: t.v };
    for (;;) {
      if (isOp('.') ) { p++; const m = eat(); if (m.t !== 'id') throw new Error(`expected a field name after "." but found "${m.v}"`); n = { k: 'member', a: n, name: m.v }; continue; }
      if (isOp('[')) { p++; const i = expr(); expectOp(']'); n = { k: 'index', a: n, i }; continue; }
      if (isOp('(')) {
        p++;
        const args: Node[] = [];
        while (!isOp(')')) { args.push(expr()); if (isOp(',')) p++; else if (!isOp(')')) throw new Error('expected "," or ")" in a call'); }
        p++;
        n = { k: 'call', a: n, args };
        continue;
      }
      return n;
    }
  }
  function unary(): Node {
    if (isOp('-')) { p++; enter(); try { return { k: 'neg', a: unary() }; } finally { depth--; } }
    if (isOp('~')) { p++; enter(); try { return { k: 'bnot', a: unary() }; } finally { depth--; } }
    if (quantAhead()) {
      const q = quant();
      expectId('of');
      const set = stringSet();
      if (isId('at')) { p++; return { k: 'of', q, set, at: unary() }; }
      if (isId('in')) { p++; return { k: 'of', q, set, range: range() }; }
      return { k: 'of', q, set };
    }
    return primary();
  }
  const binLevel = (ops: string[], next: () => Node) => (): Node => {
    let a = next();
    while (peek()?.t === 'op' && ops.includes(peek()!.v)) { const op = eat().v; a = { k: 'bin', op, a, b: next() }; }
    return a;
  };
  const mul = binLevel(['*', '\\', '%'], unary);
  const add = binLevel(['+', '-'], mul);
  const shift = binLevel(['<<', '>>'], add);
  const band = binLevel(['&'], shift);
  const bxor = binLevel(['^'], band);
  const bor = binLevel(['|'], bxor);
  function cmp(): Node {
    const a = bor();
    const t = peek();
    if (t && ((t.t === 'op' && REL_OPS.has(t.v)) || (t.t === 'id' && STR_OPS.has(t.v)))) { p++; return { k: 'bin', op: t.v, a, b: bor() }; }
    return a;
  }
  function notExpr(): Node {
    if (isId('not')) { p++; enter(); try { return { k: 'not', a: notExpr() }; } finally { depth--; } }
    if (isId('defined')) { p++; enter(); try { return { k: 'defined', a: notExpr() }; } finally { depth--; } }
    return cmp();
  }
  function andExpr(): Node { let a = notExpr(); while (isId('and')) { p++; a = { k: 'bin', op: 'and', a, b: notExpr() }; } return a; }
  function expr(): Node { enter(); try { let a = andExpr(); while (isId('or')) { p++; a = { k: 'bin', op: 'or', a, b: andExpr() }; } return a; } finally { depth--; } }

  if (!toks.length) throw new Error('empty condition');
  const root = expr();
  if (p < toks.length) throw new Error(`unexpected "${toks[p]!.v}" in condition`);
  return root;
}

type Val = number | string | boolean | undefined | ModValue;

interface EvalEnv {
  data: Uint8Array;
  hits: Hits;
  ids: string[];
  rules: Map<string, boolean>;
  modules: () => ModObject;
  entry: () => number | undefined;
  steps: { n: number };
}

const truthy = (v: Val): boolean => (typeof v === 'number' ? v !== 0 && !Number.isNaN(v) : typeof v === 'string' ? v.length > 0 : v === true);
const asNum = (v: Val): number | undefined => (typeof v === 'number' ? (Number.isNaN(v) ? undefined : v) : typeof v === 'boolean' ? (v ? 1 : 0) : undefined);
const own = (o: unknown, k: string): Val => (o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k) ? (o as Record<string, Val>)[k] : undefined);

function evalNode(n: Node, env: EvalEnv, scope: { anon?: string; vars: Map<string, Val> }): Val {
  if (--env.steps.n < 0) throw new Error('condition is too complex to evaluate');
  const ev = (x: Node) => evalNode(x, env, scope);
  const resolveId = (id: string) => (id === '$' ? scope.anon ?? '$' : id);
  const list = (id: string) => env.hits.get(resolveId(id)) ?? [];
  const inRange = (r: [Node, Node]) => { const lo = asNum(ev(r[0])), hi = asNum(ev(r[1])); return (o: number) => lo !== undefined && hi !== undefined && o >= lo && o <= hi; };
  const setIds = (s: string[] | 'them') => (s === 'them' ? env.ids : s);
  const quantOk = (q: Quant, hit: number, total: number): boolean => {
    if (q.kind === 'any') return hit > 0;
    if (q.kind === 'all') return total > 0 && hit === total;
    if (q.kind === 'none') return hit === 0;
    const k = asNum(ev(q.n));
    if (k === undefined) return false;
    return q.kind === 'pct' ? hit * 100 >= k * total && total > 0 : hit >= k;
  };
  switch (n.k) {
    case 'num': return n.v;
    case 'str': return n.v;
    case 'bool': return n.v;
    case 'regex': return undefined;
    case 'filesize': return env.data.length;
    case 'entrypoint': return env.entry();
    case 'not': { const v = ev(n.a); return v === undefined ? undefined : !truthy(v); }
    case 'defined': return ev(n.a) !== undefined;
    case 'neg': { const v = asNum(ev(n.a)); return v === undefined ? undefined : -v; }
    case 'bnot': { const v = asNum(ev(n.a)); return v === undefined ? undefined : ~v; }
    case 'strmatch': {
      const l = list(n.id);
      if (n.at) { const o = asNum(ev(n.at)); return o !== undefined && l.some((h) => h.off === o); }
      if (n.range) { const f = inRange(n.range); return l.some((h) => f(h.off)); }
      return l.length > 0;
    }
    case 'count': { const l = list(n.id); if (n.range) { const f = inRange(n.range); return l.filter((h) => f(h.off)).length; } return l.length; }
    case 'offset': case 'length': {
      const i = n.idx ? asNum(ev(n.idx)) : 1;
      const h = i !== undefined ? list(n.id)[i - 1] : undefined;
      return h ? (n.k === 'offset' ? h.off : h.len) : undefined;
    }
    case 'of': {
      const s = setIds(n.set);
      let hit = 0;
      for (const id of s) {
        const l = env.hits.get(id) ?? [];
        let ok = l.length > 0;
        if (n.at) { const o = asNum(ev(n.at)); ok = o !== undefined && l.some((h) => h.off === o); }
        else if (n.range) { const f = inRange(n.range); ok = l.some((h) => f(h.off)); }
        if (ok) hit++;
      }
      return quantOk(n.q, hit, s.length);
    }
    case 'forof': {
      const s = setIds(n.set);
      let hit = 0;
      for (const id of s) if (truthy(evalNode(n.body, env, { anon: id, vars: scope.vars }))) hit++;
      return quantOk(n.q, hit, s.length);
    }
    case 'forin': {
      let items: Val[] = [];
      if (n.iter.kind === 'range') {
        const lo = asNum(ev(n.iter.lo)), hi = asNum(ev(n.iter.hi));
        if (lo === undefined || hi === undefined) return false;
        if (hi - lo > 1_000_000) throw new Error('for loop range is larger than 1000000');
        for (let i = lo; i <= hi; i++) items.push(i);
      } else if (n.iter.kind === 'list') items = n.iter.items.map(ev);
      else { const v = ev(n.iter.e); items = Array.isArray(v) ? v : []; }
      let hit = 0;
      for (const it of items) {
        const vars = new Map(scope.vars);
        vars.set(n.vars[0]!, it);
        if (truthy(evalNode(n.body, env, { anon: scope.anon, vars }))) hit++;
      }
      return quantOk(n.q, hit, items.length);
    }
    case 'intfn': {
      const o = asNum(ev(n.a));
      const bits = parseInt(/\d+/.exec(n.fn)![0], 10);
      const be = n.fn.endsWith('be');
      const signed = !n.fn.startsWith('u');
      if (o === undefined || o < 0 || o + bits / 8 > env.data.length) return undefined;
      const dv = new DataView(env.data.buffer, env.data.byteOffset, env.data.byteLength);
      if (bits === 8) return signed ? dv.getInt8(o) : dv.getUint8(o);
      if (bits === 16) return signed ? dv.getInt16(o, !be) : dv.getUint16(o, !be);
      return signed ? dv.getInt32(o, !be) : dv.getUint32(o, !be);
    }
    case 'ident': {
      if (scope.vars.has(n.name)) return scope.vars.get(n.name);
      if (env.rules.has(n.name)) return env.rules.get(n.name);
      return own(env.modules(), n.name);
    }
    case 'member': return own(ev(n.a), n.name);
    case 'index': {
      const base = ev(n.a);
      const i = ev(n.i);
      if (Array.isArray(base)) { const k = asNum(i); return k !== undefined && Number.isInteger(k) && k >= 0 && k < base.length ? base[k] : undefined; }
      return typeof i === 'string' ? own(base, i) : undefined;
    }
    case 'call': {
      const f = ev(n.a);
      if (typeof f !== 'function') return undefined;
      return (f as (...a: ModValue[]) => ModValue)(...n.args.map((x) => ev(x) as ModValue));
    }
    case 'bin': {
      if (n.op === 'and') { const a = ev(n.a); if (!truthy(a)) return false; return truthy(ev(n.b)); }
      if (n.op === 'or') { const a = ev(n.a); if (truthy(a)) return true; return truthy(ev(n.b)); }
      const a = ev(n.a);
      if (n.op === 'matches') {
        if (n.b.k !== 'regex') throw new Error('matches needs a regex on its right');
        return typeof a === 'string' ? n.b.re.test(a) : undefined;
      }
      const b = ev(n.b);
      if (STR_OPS.has(n.op)) {
        if (typeof a !== 'string' || typeof b !== 'string') return undefined;
        const [x, y] = n.op.startsWith('i') ? [a.toLowerCase(), b.toLowerCase()] : [a, b];
        switch (n.op) {
          case 'contains': case 'icontains': return x.includes(y);
          case 'startswith': case 'istartswith': return x.startsWith(y);
          case 'endswith': case 'iendswith': return x.endsWith(y);
          case 'iequals': return x === y;
        }
      }
      if (REL_OPS.has(n.op)) {
        if (typeof a === 'string' || typeof b === 'string') {
          if (typeof a !== 'string' || typeof b !== 'string') return undefined;
          switch (n.op) { case '==': return a === b; case '!=': return a !== b; case '<': return a < b; case '>': return a > b; case '<=': return a <= b; default: return a >= b; }
        }
        const x = asNum(a), y = asNum(b);
        if (x === undefined || y === undefined) return undefined;
        switch (n.op) { case '==': return x === y; case '!=': return x !== y; case '<': return x < y; case '>': return x > y; case '<=': return x <= y; default: return x >= y; }
      }
      const x = asNum(a), y = asNum(b);
      if (x === undefined || y === undefined) return undefined;
      switch (n.op) {
        case '+': return x + y;
        case '-': return x - y;
        case '*': return x * y;
        case '\\': return y === 0 ? undefined : Math.trunc(x / y);
        case '%': return y === 0 ? undefined : x % y;
        case '&': return Number(BigInt.asIntN(64, BigInt(Math.trunc(x)) & BigInt(Math.trunc(y))));
        case '|': return Number(BigInt.asIntN(64, BigInt(Math.trunc(x)) | BigInt(Math.trunc(y))));
        case '^': return Number(BigInt.asIntN(64, BigInt(Math.trunc(x)) ^ BigInt(Math.trunc(y))));
        case '<<': return y < 0 || y > 63 ? 0 : Number(BigInt.asIntN(64, BigInt(Math.trunc(x)) << BigInt(y)));
        case '>>': return y < 0 || y > 63 ? 0 : Number(BigInt.asIntN(64, BigInt(Math.trunc(x)) >> BigInt(y)));
      }
      throw new Error(`unknown operator ${n.op}`);
    }
  }
}

function latin1(data: Uint8Array): string {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < data.length; i += CH) s += String.fromCharCode.apply(null, Array.from(data.subarray(i, i + CH)));
  return s;
}

/** Text view of UTF-16LE data (every other byte), so regex strings with `wide` can run on it. */
function wideView(data: Uint8Array): string {
  let s = '';
  const n = Math.floor(data.length / 2);
  const CH = 0x8000;
  for (let i = 0; i < n; i += CH) {
    const part: number[] = [];
    for (let k = i; k < Math.min(n, i + CH); k++) part.push(data[k * 2 + 1] === 0 ? data[k * 2]! : 0xfffd);
    s += String.fromCharCode.apply(null, part);
  }
  return s;
}

/** Scan bytes with rule text. Throws on a rule syntax error with a readable message. */
export function scanRules(data: Uint8Array, ruleText: string): RuleMatch[] {
  const rules = parseRules(ruleText);
  const regexData = data.length > YARA_LIMITS.maxRegexData ? data.subarray(0, YARA_LIMITS.maxRegexData) : data;
  const needsRegex = rules.some((r) => r.strings.some((s) => s.kind === 'regex' && s.ascii));
  const text = needsRegex ? latin1(regexData) : '';
  let wide: string | undefined;
  const wideLatin = () => (wide ??= wideView(regexData));
  let mods: ModObject | undefined;
  const modules = () => (mods ??= buildModules(data));
  const entry = (): number | undefined => {
    const m = modules();
    const pe = own(m, 'pe');
    if (own(pe, 'is_pe') === 1) return asNum(own(pe, 'entry_point'));
    return asNum(own(own(m, 'elf'), 'entry_point'));
  };
  const results = new Map<string, boolean>();
  const out: RuleMatch[] = [];
  const known = new Set<string>();
  const evaluated: { rule: Rule; ok: boolean; hits: Hits }[] = [];
  for (const rule of rules) {
    const hits = searchStrings(data, rule, text, wideLatin);
    const ids = [...new Set(rule.strings.map((s) => s.id))];
    let ok = false;
    try {
      const ast = parseCondition(rule.condition, new Set(ids), known);
      ok = truthy(evalNode(ast, { data, hits, ids, rules: results, modules, entry, steps: { n: YARA_LIMITS.conditionSteps } }, { vars: new Map() }));
    } catch (e) { throw new Error(`rule ${rule.name}: ${(e as Error).message}`); }
    results.set(rule.name, ok);
    known.add(rule.name);
    evaluated.push({ rule, ok, hits });
  }
  // a global rule that did not match turns every other rule off
  const globalsOk = evaluated.every((e) => !e.rule.global || e.ok);
  for (const { rule, ok, hits } of evaluated) {
    if (!ok || rule.private || (!globalsOk && !rule.global)) continue;
    const priv = new Set(rule.strings.filter((s) => s.private).map((s) => s.id));
    const strings: RuleMatch['strings'] = [];
    for (const [id, list] of hits) {
      if (priv.has(id)) continue;
      for (const h of list.slice(0, 5)) {
        let snip = '';
        for (let i = h.off; i < Math.min(data.length, h.off + Math.min(h.len, 48)); i++) { const b = data[i] as number; snip += b >= 32 && b < 127 ? String.fromCharCode(b) : '.'; }
        strings.push({ id, offset: h.off, length: h.len, snippet: h.xorKey !== undefined ? `${snip} (xor 0x${h.xorKey.toString(16).padStart(2, '0')})` : snip });
      }
    }
    out.push({ rule: rule.name, tags: rule.tags, meta: rule.meta, strings });
  }
  return out;
}

export { STARTER_RULES } from './starter.js';
