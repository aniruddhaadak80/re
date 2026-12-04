// Patch diffing for the engine: the @revlens/disasm patch differ with binary hardening checks from
// @revlens/extras (checksec), plus a compact view sized for agent context windows. Browser safe.
import type { PatchDiffReport, PatchRow, HardeningCheck } from '@revlens/core';
import { disasmPatchDiff, type PatchDiffOptions } from '@revlens/disasm';
import { checksec } from '@revlens/extras';

/** Hardening checks of one file (RELRO, NX, PIE, canary, FORTIFY, CFG, ...), empty when the format has none. */
export function hardeningChecks(bytes: Uint8Array): HardeningCheck[] {
  try { return checksec(bytes).checks.map((c) => ({ name: c.name, value: c.value, evidence: c.evidence })); } catch { return []; }
}

/**
 * Security patch diff of two builds (ELF, PE or Mach-O): pair functions, rank the changed ones by
 * security relevance, side by side disassembly and pseudo code, import and hardening changes.
 */
export async function patchDiff(opts: PatchDiffOptions): Promise<PatchDiffReport> {
  return disasmPatchDiff({ hardening: hardeningChecks, ...opts });
}

function trimRows(rows: PatchRow[] | undefined, n: number): PatchRow[] | undefined {
  if (!rows) return undefined;
  if (rows.length <= n) return rows;
  return [...rows.slice(0, n), { op: '@@', skipped: rows.length - n, a: { text: `${rows.length - n} more rows, raise rows to see them` } }];
}

/** The report cut down for an agent: top functions with signals and the first diff rows, the rest by name. */
export function compactPatchDiff(r: PatchDiffReport, opts: { top?: number; rows?: number } = {}) {
  const top = Math.max(1, Math.min(100, Math.floor(opts.top ?? 10)));
  const rows = Math.max(10, Math.min(2000, Math.floor(opts.rows ?? 60)));
  const ranked = r.functions.filter((f) => f.score > 0);
  return {
    schema: r.schema, summary: r.summary, a: r.a, b: r.b, totals: r.totals, hardening: r.hardening,
    imports: { dangerousRemoved: r.imports.dangerousRemoved, dangerousAdded: r.imports.dangerousAdded, fortifiedAdded: r.imports.fortifiedAdded, added: r.imports.added.slice(0, 60), removed: r.imports.removed.slice(0, 60) },
    functions: ranked.slice(0, top).map((f) => ({
      rank: f.rank, name: f.b.name, oldName: f.a.name !== f.b.name ? f.a.name : undefined, addrA: f.a.addr, addrB: f.b.addr, fileOffsetB: f.b.fileOffset,
      score: f.score, severity: f.severity, verdict: f.verdict, match: f.match, stats: f.stats, signals: f.signals, asm: trimRows(f.asm, rows), pseudo: trimRows(f.pseudo, rows),
    })),
    moreRanked: ranked.slice(top).map((f) => ({ name: f.b.name, addrB: f.b.addr, score: f.score, signals: f.signals.map((s) => s.kind) })).slice(0, 100),
    changedWithoutSignals: r.functions.filter((f) => f.score === 0).map((f) => f.b.name).slice(0, 100),
    onlyInA: r.onlyInA.slice(0, 50), onlyInB: r.onlyInB.slice(0, 50), complete: r.complete, notes: r.notes, ms: r.ms,
    next: 'Read a function in full with disasm_compare_functions (path, path2, function, function2) or disasm_pseudocode; ask for format "markdown" or "sarif" for a report file.',
  };
}
