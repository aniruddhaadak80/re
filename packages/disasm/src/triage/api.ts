// Agent and CLI entry points for capability triage. Inputs are a file path (Node) or bytes.
import { openProgram, readPath, type BinaryInput } from '../api.js';
import { Program } from '../analysis/program.js';
import { triage, triageText, triageToSarif, type TriageOptions, type TriageResult } from './index.js';

export interface TriageInput extends BinaryInput {
  /** capa YAML rule text to add to (or, with builtin false, replace) the starter pack */
  rules?: string;
  /** Node: a .yml/.yaml rule file or a folder of them (capa-rules layout works) */
  rulesPath?: string;
  builtin?: boolean;
  filter?: string;
  budgetMs?: number;
  /** json (default), sarif or text */
  format?: 'json' | 'sarif' | 'text';
  maxMatches?: number;
}

const MAX_RULE_FILES = 3000;
const MAX_RULE_BYTES = 4 * 1024 * 1024;

/** Reads rule text from a file or a folder tree of .yml/.yaml files (Node only), with size and count limits. */
export async function readRulePath(path: string): Promise<{ text: string; files: number }> {
  const g = globalThis as { process?: { versions?: { node?: string } } };
  if (!g.process?.versions?.node) throw new Error('rulesPath needs Node; pass rules as text instead');
  const fsSpec = 'node:fs/promises';
  const pathSpec = 'node:path';
  const fs = (await import(/* @vite-ignore */ fsSpec)) as typeof import('node:fs/promises');
  const pth = (await import(/* @vite-ignore */ pathSpec)) as typeof import('node:path');
  const st = await fs.stat(path);
  if (st.isFile()) {
    if (st.size > MAX_RULE_BYTES) throw new Error(`${path} is larger than ${MAX_RULE_BYTES} bytes`);
    return { text: new TextDecoder().decode(await readPath(path)), files: 1 };
  }
  const parts: string[] = [];
  let total = 0;
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > 8) return;
    const entries = (await fs.readdir(dir, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (e.name.startsWith('.')) continue;
      const full = pth.join(dir, e.name);
      if (e.isDirectory()) { await walk(full, depth + 1); continue; }
      if (!e.isFile() || !/\.ya?ml$/i.test(e.name)) continue;
      if (parts.length >= MAX_RULE_FILES) throw new Error(`more than ${MAX_RULE_FILES} rule files under ${path}`);
      const text = await fs.readFile(full, 'utf8');
      total += text.length;
      if (total > MAX_RULE_BYTES) throw new Error(`rule files under ${path} are larger than ${MAX_RULE_BYTES} bytes in total`);
      parts.push(text);
    }
  };
  await walk(path, 0);
  return { text: parts.join('\n---\n'), files: parts.length };
}

/** Capability triage of a binary: capa format rules, ATT&CK and MBC mapping, evidence addresses. */
export async function disasmTriage(input: TriageInput): Promise<TriageResult | Record<string, unknown> | string> {
  let bytes: Uint8Array;
  let program: Program | undefined;
  if (input.bytes) bytes = input.bytes instanceof Uint8Array ? input.bytes : new Uint8Array(input.bytes);
  else if (input.path) bytes = await readPath(input.path);
  else throw new Error('pass path or bytes');
  try { program = await openProgram({ ...input, bytes }); } catch { program = undefined; }
  let rules = input.rules;
  let source = 'user';
  if (input.rulesPath) {
    const r = await readRulePath(input.rulesPath);
    rules = [rules, r.text].filter(Boolean).join('\n---\n');
    source = input.rulesPath.replace(/^.*[\\/]/, '') || 'user';
  }
  const opts: TriageOptions = {
    rules, rulesSource: source, builtin: input.builtin, filter: input.filter, budgetMs: input.budgetMs,
    name: input.path ? input.path.replace(/^.*[\\/]/, '') : undefined, program, maxMatches: input.maxMatches,
  };
  const r = await triage(bytes, opts);
  if (input.format === 'sarif') return triageToSarif(r);
  if (input.format === 'text') return triageText(r);
  return r;
}
