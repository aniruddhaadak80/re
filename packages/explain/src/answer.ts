// The answer a model (or the evidence-only explainer) gives, the prompt that asks for it, and a
// tolerant parser: small local models wrap JSON in prose or code fences, or skip JSON entirely.

import { factLines, type EvidencePack } from './pack.js';

export interface Statement { text: string; cites: string[] }
export interface RenameSuggestion { address: string; name: string; reason?: string; signature?: string; cites: string[] }
export interface Answer {
  summary?: string;
  statements: Statement[];
  renames: RenameSuggestion[];
  unknowns: string[];
  /** model id or "evidence-only" */
  model?: string;
}

export const ANSWER_LIMITS = { maxChars: 256 * 1024, maxStatements: 64, maxRenames: 32, maxUnknowns: 32, maxText: 2000 } as const;

const ID_RE = /\bE(\d{1,3})\b/g;

/** Fact ids named inside a piece of text: "[E3]", "E3, E7", "(E12)". */
export function citesIn(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(ID_RE)) { const id = `E${Number(m[1])}`; if (!out.includes(id)) out.push(id); }
  return out;
}

function cleanText(v: unknown): string {
  return typeof v === 'string' ? v.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, ' ').trim().slice(0, ANSWER_LIMITS.maxText) : '';
}

function citeList(v: unknown, text: string): string[] {
  const out = new Set<string>();
  const arr = Array.isArray(v) ? v : typeof v === 'string' ? v.split(/[\s,;]+/) : [];
  for (const x of arr.slice(0, 32)) { const s = String(x).trim().replace(/^\[|\]$/g, ''); if (/^E\d{1,3}$/i.test(s)) out.add('E' + Number(s.slice(1))); }
  for (const id of citesIn(text)) out.add(id);
  return [...out];
}

/** Find the first balanced top-level JSON object in text, skipping strings. Bounded by length. */
function firstJsonObject(text: string): string | undefined {
  const start = text.indexOf('{');
  if (start < 0) return undefined;
  let depth = 0; let inStr = false; let esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true;
    else if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return text.slice(start, i + 1); }
  }
  return undefined;
}

/**
 * Parse a model reply into an Answer. Accepts the requested JSON (possibly in a code fence or
 * after some prose) and falls back to one statement per line or sentence, with [E#] citations
 * read from the text.
 */
export function parseAnswer(raw: string, model?: string): Answer {
  const text = String(raw ?? '').slice(0, ANSWER_LIMITS.maxChars);
  const ans: Answer = { statements: [], renames: [], unknowns: [], ...(model ? { model } : {}) };
  const js = firstJsonObject(text);
  let obj: Record<string, unknown> | undefined;
  if (js) { try { const o = JSON.parse(js); if (o && typeof o === 'object' && !Array.isArray(o)) obj = o as Record<string, unknown>; } catch { /* fall back to text */ } }
  if (obj) {
    const summary = cleanText(obj.summary);
    if (summary) ans.summary = summary;
    const sts = Array.isArray(obj.statements) ? obj.statements : Array.isArray(obj.claims) ? obj.claims : [];
    for (const s of sts.slice(0, ANSWER_LIMITS.maxStatements)) {
      if (typeof s === 'string') { const t = cleanText(s); if (t) ans.statements.push({ text: t, cites: citesIn(t) }); continue; }
      if (!s || typeof s !== 'object') continue;
      const o = s as Record<string, unknown>;
      const t = cleanText(o.text ?? o.statement ?? o.claim);
      if (t) ans.statements.push({ text: t, cites: citeList(o.cites ?? o.citations ?? o.evidence, t) });
    }
    const rns = Array.isArray(obj.renames) ? obj.renames : Array.isArray(obj.rename) ? obj.rename : [];
    for (const r of rns.slice(0, ANSWER_LIMITS.maxRenames)) {
      if (!r || typeof r !== 'object') continue;
      const o = r as Record<string, unknown>;
      const name = cleanText(o.name ?? o.newName ?? o.new_name);
      const address = cleanText(o.address ?? o.addr);
      const reason = cleanText(o.reason ?? o.why);
      const signature = cleanText(o.signature);
      if (name && address) ans.renames.push({ address, name, ...(reason ? { reason } : {}), ...(signature ? { signature } : {}), cites: citeList(o.cites ?? o.citations ?? o.evidence, reason) });
    }
    const unk = Array.isArray(obj.unknowns) ? obj.unknowns : [];
    for (const u of unk.slice(0, ANSWER_LIMITS.maxUnknowns)) { const t = cleanText(typeof u === 'string' ? u : (u as Record<string, unknown>)?.text); if (t) ans.unknowns.push(t); }
    if (ans.statements.length || ans.renames.length || ans.summary) return ans;
  }
  // plain text: bullet lines, else sentences
  const body = text.replace(/```[a-z]*\n?|```/gi, '\n');
  let parts = body.split(/\n+/).map((l) => l.replace(/^\s*(?:[-*•]|\d+[.)])\s*/, '').trim()).filter((l) => l.length > 3);
  if (parts.length <= 1) parts = body.split(/(?<=[.!?])\s+(?=[A-Z])/).map((l) => l.trim()).filter((l) => l.length > 3);
  for (const p of parts.slice(0, ANSWER_LIMITS.maxStatements)) { const t = cleanText(p); if (t) ans.statements.push({ text: t, cites: citesIn(t) }); }
  return ans;
}

export interface ChatMessage { role: 'system' | 'user' | 'assistant'; content: string }

const SYSTEM = [
  'You are a careful reverse engineer. You explain machine code using ONLY the numbered evidence facts you are given.',
  'Rules:',
  '1. Every statement must cite at least one fact id, for example ["E3","E7"]. Never cite an id that is not listed.',
  '2. Only mention addresses, strings and function or API names that appear in the facts. Copy them exactly.',
  '3. If the facts do not show something, put it in "unknowns" instead of guessing.',
  '4. Keep statements short and concrete: what is called, what is compared, what is read or written, what is returned.',
  'Reply with one JSON object and nothing else:',
  '{"summary": "one sentence", "statements": [{"text": "...", "cites": ["E1"]}], "renames": [{"address": "0x...", "name": "snake_case_name", "reason": "...", "cites": ["E2"]}], "unknowns": ["..."]}',
].join('\n');

/**
 * Chat messages asking a model to explain a pack. Only facts and pseudo code go in; never file
 * bytes. maxChars trims the prompt for small context windows: pseudo code first, then the last
 * facts (the verifier still knows every fact, so a trimmed prompt cannot make a claim pass).
 */
export function buildMessages(pack: EvidencePack, question?: string, opts: { maxChars?: number } = {}): ChatMessage[] {
  const what = pack.scope === 'function'
    ? `Explain what the function ${pack.function!.name} at ${pack.function!.addr} does.${pack.function!.autoNamed ? ` It has no real name, so suggest one rename for ${pack.function!.addr}; you may also rename auto-named callees.` : ' Suggest renames only for auto-named callees (names like sub_1234).'}`
    : 'Explain what this file is and what it is likely to do.';
  const budget = Math.max(2000, opts.maxChars ?? 48_000) - SYSTEM.length;
  const head = [what, question ? `The user asks: ${question.slice(0, 500)}` : '', '', `File: ${pack.file.name ?? '(unnamed)'} ${pack.file.format ?? ''} ${pack.file.arch ?? ''}, sha256 ${pack.file.sha256}`, '', 'Evidence facts (cite these ids):'].filter((x, i) => x !== '' || i === 2 || i === 4).join('\n');
  const lines = factLines(pack).split('\n');
  let facts = lines;
  let used = head.length + lines.join('\n').length + 2;
  if (used > budget) {
    facts = [];
    used = head.length + 64;
    for (const l of lines) { if (used + l.length + 1 > budget) break; facts.push(l); used += l.length + 1; }
    facts.push(`(${lines.length - facts.length} more facts omitted to fit)`);
  }
  let context = '';
  if (pack.context) {
    const room = budget - used - 80;
    const intro = '\nPseudo code for context (not citable; cite the facts instead):\n';
    if (room > 400) context = intro + (pack.context.length > room ? pack.context.slice(0, pack.context.lastIndexOf('\n', room) > 0 ? pack.context.lastIndexOf('\n', room) : room) + '\n/* ... trimmed */' : pack.context);
  }
  return [{ role: 'system', content: SYSTEM }, { role: 'user', content: head + '\n' + facts.join('\n') + context }];
}
