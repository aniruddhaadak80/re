// Node side of patch diffing: the patch_diff agent tool and the `revlens patchdiff` command.
import { writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { patchDiffToHTML, patchDiffToMarkdown, patchDiffToSARIF, type PatchDiffReport } from '@revlens/core';
import { compactPatchDiff, patchDiff } from './patch.js';

type Param = { type: 'string' | 'number' | 'boolean'; description: string; optional?: boolean };

const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)) ? Number(v) : undefined);

async function run(input: Record<string, unknown>): Promise<PatchDiffReport> {
  const path = String(input.path ?? ''), path2 = String(input.path2 ?? '');
  if (!path || !path2) throw new Error('pass path (old build) and path2 (new build)');
  return patchDiff({
    path, path2, arch: typeof input.arch === 'string' ? input.arch as never : undefined, arch2: typeof input.arch2 === 'string' ? input.arch2 : undefined,
    nameA: basename(path), nameB: basename(path2), useNames: input.useNames === false ? false : undefined,
    limit: num(input.limit), pseudocode: num(input.pseudocode), budgetMs: num(input.budgetMs), maxFunctions: num(input.maxFunctions), context: num(input.context),
  });
}

export const PATCH_TOOLS = [{
  name: 'patch_diff',
  description: 'Security patch diff ("Patch Tuesday" mode) of two builds of an ELF, PE or Mach-O: pairs functions, ranks the changed ones by security relevance (new bounds checks before memcpy-like calls, changed allocation sizes, new error paths, dangerous calls removed, canaries and fortified calls, hardening flag changes) with side by side disassembly and pseudo code. format json (default, compact), markdown, html or sarif.',
  inputSchema: {
    path: { type: 'string', description: 'Old (unpatched) build' },
    path2: { type: 'string', description: 'New (patched) build' },
    arch: { type: 'string', description: 'Fat Mach-O slice of the old build (x86_64, arm64, x86, arm)', optional: true },
    arch2: { type: 'string', description: 'Fat Mach-O slice of the new build', optional: true },
    format: { type: 'string', description: 'json (default, compact for agents), full (complete JSON), markdown, html or sarif', optional: true },
    top: { type: 'number', description: 'json: functions shown with signals and diffs (default 10, max 100)', optional: true },
    rows: { type: 'number', description: 'json: side by side rows per function (default 60)', optional: true },
    pseudocode: { type: 'number', description: 'Top functions that get a pseudo code diff (default 5, max 50)', optional: true },
    useNames: { type: 'boolean', description: 'Match equal symbol names first (default true); false matches by code alone', optional: true },
    budgetMs: { type: 'number', description: 'Time budget in ms (default 60000)', optional: true },
  } as Record<string, Param>,
  run: async (input: Record<string, unknown>) => {
    const r = await run(input);
    const f = String(input.format ?? 'json');
    if (f === 'markdown' || f === 'md') return patchDiffToMarkdown(r);
    if (f === 'html') return patchDiffToHTML(r);
    if (f === 'sarif') return patchDiffToSARIF(r);
    if (f === 'full') return r;
    return compactPatchDiff(r, { top: num(input.top), rows: num(input.rows) });
  },
}];

const RANK: Record<string, number> = { info: 0, low: 1, medium: 2, high: 3 };

export const PATCH_COMMANDS = [{
  name: 'patchdiff',
  usage: 'revlens patchdiff <old> <new> [--md|--html|--sarif|--json] [--out file] [--top n] [--pseudocode n] [--no-names] [--fail-on low|medium|high]',
  summary: 'Security patch diff of two builds: changed functions ranked by security relevance, side by side diffs, SARIF',
  async run(argv: string[]): Promise<number> {
    const pos: string[] = [];
    const flags: Record<string, string | boolean> = {};
    const valued = new Set(['out', 'top', 'pseudocode', 'fail-on', 'budget', 'arch', 'arch2', 'limit']);
    for (let i = 0; i < argv.length; i++) {
      const t = argv[i]!;
      if (t.startsWith('--')) { const [k, v] = t.slice(2).split('=', 2) as [string, string | undefined]; flags[k] = v ?? (valued.has(k) ? argv[++i] ?? '' : true); }
      else pos.push(t);
    }
    if (flags.help || pos.length < 2) { console.log(`usage: ${this.usage}`); return pos.length < 2 && !flags.help ? 1 : 0; }
    const r = await run({ path: pos[0], path2: pos[1], arch: flags.arch, arch2: flags.arch2, pseudocode: flags.pseudocode, budgetMs: flags.budget, limit: flags.limit, useNames: flags['no-names'] ? false : undefined });
    const top = num(flags.top) ?? 10;
    const text = flags.sarif ? JSON.stringify(patchDiffToSARIF(r), null, 2) : flags.md ? patchDiffToMarkdown(r, { details: top }) : flags.html ? patchDiffToHTML(r, { details: top }) : flags.json ? JSON.stringify(r, null, 2) : summary(r, top);
    if (typeof flags.out === 'string' && flags.out) { writeFileSync(flags.out, text); console.error(`wrote ${flags.out}`); }
    else process.stdout.write(text.endsWith('\n') ? text : text + '\n');
    if (typeof flags['fail-on'] === 'string') {
      const lim = RANK[flags['fail-on']];
      if (lim === undefined) throw new Error('--fail-on takes low, medium or high');
      if (r.functions.some((f) => RANK[f.severity]! >= lim && f.score > 0)) return 2;
    }
    return 0;
  },
}];

function summary(r: PatchDiffReport, top: number): string {
  const L = [r.summary, '', `${r.a.name} -> ${r.b.name}  ${r.b.format} ${r.b.arch}  ${r.totals.matched} matched, ${r.totals.identical} identical, ${r.totals.changed} changed${r.ms !== undefined ? `  ${r.ms} ms` : ''}`, ''];
  const ranked = r.functions.filter((f) => f.score > 0);
  for (const f of ranked.slice(0, top)) {
    L.push(`#${f.rank} ${f.severity.toUpperCase().padEnd(6)} ${String(f.score).padStart(3)}  ${f.b.name}  ${f.a.addr} -> ${f.b.addr}  ${f.verdict}`);
    for (const s of f.signals) L.push(`      ${s.direction === 'regression' ? '!' : '+'} ${s.kind}: ${s.detail}${s.evidence[0] ? `  [${s.evidence[0].side === 'a' ? 'old' : 'new'} ${s.evidence[0].addr}]` : ''}`);
  }
  if (ranked.length > top) L.push(`and ${ranked.length - top} more ranked functions, use --md or --json`);
  for (const h of r.hardening) L.push(`hardening ${h.direction.padEnd(9)} ${h.name}: ${h.before} -> ${h.after}`);
  if (r.imports.dangerousRemoved.length) L.push(`dangerous imports removed: ${r.imports.dangerousRemoved.join(', ')}`);
  if (r.imports.dangerousAdded.length) L.push(`dangerous imports added: ${r.imports.dangerousAdded.join(', ')}`);
  for (const n of r.notes) L.push(`note: ${n}`);
  return L.join('\n');
}
