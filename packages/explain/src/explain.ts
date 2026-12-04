// One call that does the whole job: build the evidence pack, ask a model (or the evidence-only
// explainer), parse the reply, verify every statement against the bytes, and turn accepted
// renames into a revlens/names@1 file.

import type { Report } from '@revlens/core';
import { buildBinaryPack, buildFunctionPack, type EvidencePack } from './pack.js';
import { buildMessages, parseAnswer, type Answer } from './answer.js';
import { heuristicExplain } from './heuristic.js';
import { chat, probeLocal, ProviderError, type ProviderConfig } from './provider.js';
import { toNamesDoc, verifyAnswer, type NamesDoc, type Verification } from './verify.js';

export interface ExplainInput {
  bytes: Uint8Array;
  name?: string;
  /** function name or address; omit to explain the whole file (needs report) */
  function?: string | number;
  /** core report for whole-file packs and for checking imports against the parsed table */
  report?: Report;
  /** a provider, 'evidence-only', or 'auto' (first local server that answers, else evidence-only) */
  provider?: ProviderConfig | 'evidence-only' | 'auto';
  question?: string;
  maxTokens?: number;
  arch?: string;
  /** when the model cannot be reached, answer evidence-only instead of failing (default true) */
  fallback?: boolean;
  allowRenameNamed?: boolean;
  fetchImpl?: typeof fetch;
  /** a pack built earlier (skips rebuilding it) */
  pack?: EvidencePack;
}

export interface ExplainResult {
  provider: { kind: string; baseUrl?: string; model?: string };
  /** why the evidence-only explainer answered instead of the model */
  fallback?: string;
  verification: Verification;
  names: NamesDoc;
  pack: { scope: EvidencePack['scope']; facts: number; function?: { name: string; addr: string }; factsTruncated: boolean };
  /** the model reply, capped, for audit */
  raw?: string;
}

export async function packFor(input: { bytes: Uint8Array; name?: string; function?: string | number; report?: Report; arch?: string }): Promise<EvidencePack> {
  if (input.function !== undefined && input.function !== '') return buildFunctionPack(input.bytes, input.function, { name: input.name, report: input.report, ...(input.arch ? { arch: input.arch as never } : {}) });
  if (!input.report) throw new Error('explaining a whole file needs its RevLens report');
  return buildBinaryPack(input.bytes, input.report);
}

export async function explain(input: ExplainInput): Promise<ExplainResult> {
  const pack = input.pack ?? await packFor(input);
  let answer: Answer;
  let raw: string | undefined;
  let fallback: string | undefined;
  let provider: ExplainResult['provider'] = { kind: 'evidence-only' };
  let cfg: ProviderConfig | undefined;
  if (input.provider === 'auto' || input.provider === undefined) {
    const up = (await probeLocal({ fetchImpl: input.fetchImpl })).find((s) => s.up && s.models.some((m) => !/embed/i.test(m)));
    if (up) cfg = { kind: up.provider, baseUrl: up.baseUrl };
    else fallback = 'no local model server answered on the Ollama or LM Studio ports';
  } else if (input.provider !== 'evidence-only') cfg = input.provider;

  if (cfg) {
    try {
      const r = await chat(cfg, buildMessages(pack, input.question), { maxTokens: input.maxTokens, fetchImpl: input.fetchImpl });
      raw = r.content.slice(0, 64 * 1024);
      answer = parseAnswer(r.content, r.model);
      provider = { kind: cfg.kind, baseUrl: cfg.baseUrl, model: r.model };
    } catch (e) {
      if (input.fallback === false || !(e instanceof ProviderError)) throw e;
      fallback = e.message;
      answer = heuristicExplain(pack);
    }
  } else answer = heuristicExplain(pack);

  const verification = verifyAnswer(input.bytes, pack, answer, { report: input.report, allowRenameNamed: input.allowRenameNamed });
  return {
    provider, ...(fallback ? { fallback } : {}), verification, names: toNamesDoc(verification),
    pack: { scope: pack.scope, facts: pack.facts.length, ...(pack.function ? { function: { name: pack.function.name, addr: pack.function.addr } } : {}), factsTruncated: pack.limits.factsTruncated },
    ...(raw !== undefined ? { raw } : {}),
  };
}

/** Plain text rendering of a verification for terminals and Markdown reports. */
export function renderVerification(v: Verification, opts: { markdown?: boolean } = {}): string {
  const mark = (x: string) => (x === 'supported' ? 'OK ' : x === 'partial' ? '?? ' : 'XX ');
  const L: string[] = [];
  const title = v.function ? `${v.function.name} at ${v.function.addr}` : (v.file.name ?? 'file');
  L.push(opts.markdown ? `## Explanation of ${title}` : `Explanation of ${title}  (${v.model ?? 'model'})`);
  if (v.summary) L.push('', v.summary.text);
  L.push('', `${v.score.supported}/${v.score.statements} statements supported by byte evidence, ${v.score.partial} partly, ${v.score.unsupported} unsupported. ${v.score.factsChecked} facts re-checked against the bytes, ${v.score.factsFailed} failed.`, '');
  for (const s of v.statements) {
    L.push(`${opts.markdown ? '- ' : ''}${mark(s.verdict)}${s.text}${s.cites.length ? `  [${s.cites.join(', ')}]` : ''}`);
    for (const i of s.issues.filter((x) => x.severity === 'error').slice(0, 3)) L.push(`${opts.markdown ? '  - ' : '      '}! ${i.detail}`);
  }
  if (v.renames.length) {
    L.push('', opts.markdown ? '### Rename suggestions' : 'Rename suggestions:');
    for (const r of v.renames) L.push(`${opts.markdown ? '- ' : '  '}${r.accepted ? 'accepted' : 'rejected'} ${r.address} ${r.currentName ?? '?'} -> ${r.name}${r.reason ? ` (${r.reason})` : ''}${r.accepted ? '' : `: ${r.issues.filter((i) => i.severity === 'error').map((i) => i.detail).join('; ')}`}`);
  }
  if (v.unknowns.length) { L.push('', opts.markdown ? '### Unknowns' : 'Unknowns:'); for (const u of v.unknowns) L.push(`${opts.markdown ? '- ' : '  '}${u}`); }
  return L.join('\n');
}
