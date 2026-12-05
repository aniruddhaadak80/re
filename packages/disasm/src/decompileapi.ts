// Agent and CLI entry for the structured C decompiler. Falls back to the light lifter for
// architectures the decompiler does not cover (x86, ARM32) or when it fails, and says so.
import { openProgram, resolveFunction, type BinaryInput } from './api.js';
import { liftFunction } from './analysis/lift.js';
import { canDecompile, decompileFunction, DECOMPILER_LIMITS, type DecompileResult } from './decompile/index.js';
import { clampInt, hx } from './util.js';

export interface DecompileInput extends BinaryInput {
  function: string | number;
  /** max lines of code (default 400, 20..5000) */
  maxLines?: number;
  /** 'auto' (default): structured when the architecture is supported, else light */
  engine?: 'auto' | 'structured' | 'light';
  /** include the address of each line (evidence) */
  evidence?: boolean;
}

export interface DecompileOutput {
  function: { name: string; addr: string; size?: number };
  engine: 'structured' | 'light';
  arch: string;
  code: string;
  signature?: string;
  params?: DecompileResult['params'];
  locals?: DecompileResult['locals'];
  stats?: DecompileResult['stats'];
  /** line number (1 based) -> address of the first instruction it came from */
  evidence?: { line: number; addr: string }[];
  notes: string[];
  limits: string[];
}

export async function disasmDecompile(input: DecompileInput): Promise<DecompileOutput> {
  const p = await openProgram(input);
  const f = resolveFunction(p, input.function);
  if (!f) throw new Error(`function not found: ${input.function}`);
  const af = p.resolveIndirect(f.addr);
  if (!af) throw new Error(`cannot analyze ${f.name}`);
  const maxLines = clampInt(input.maxLines, 400, 20, 5000);
  const engine = input.engine ?? 'auto';
  const fn = { name: af.name, addr: hx(af.addr), ...(af.size ? { size: af.size } : {}) };
  const notes: string[] = [];
  if (engine !== 'light' && canDecompile(p)) {
    try {
      const r = decompileFunction(p, af, { maxLines });
      return {
        function: fn, engine: 'structured', arch: p.arch, code: r.code, signature: r.signature, params: r.params, locals: r.locals, stats: r.stats,
        ...(input.evidence ? { evidence: r.lines.map((l, i) => ({ line: i + 1, addr: l.addr })).filter((x): x is { line: number; addr: string } => !!x.addr) } : {}),
        notes: r.notes, limits: DECOMPILER_LIMITS,
      };
    } catch (e) {
      if (engine === 'structured') throw e;
      notes.push(`structured decompiler failed (${(e as Error).message}); showing the light lift`);
    }
  } else if (engine === 'structured') throw new Error(`structured decompiler supports x86-64 and AArch64, not ${p.arch}`);
  else if (engine === 'auto') notes.push(`the structured decompiler covers x86-64 and AArch64; ${p.arch} uses the light lift`);
  const lift = liftFunction(p, af, maxLines, p.flow(af.addr));
  return { function: fn, engine: 'light', arch: p.arch, code: lift.text, notes, limits: ['Light lift: registers stand in for variables; meant for reading, not recompiling.'] };
}
