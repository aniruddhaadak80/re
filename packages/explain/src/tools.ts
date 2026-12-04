// Agent tools for @revlens/explain (MCP friendly). Browser safe: path inputs, file writes and
// environment defaults are installed by the Node entry.

import { analyze, type Report } from '@revlens/core';
import { Ledger } from '@revlens/extras';
import { buildMessages, parseAnswer, type Answer } from './answer.js';
import { explain, packFor, renderVerification, type ExplainResult } from './explain.js';
import { heuristicExplain } from './heuristic.js';
import { probeLocal, providerFrom, ProviderError, type ProviderConfig } from './provider.js';
import { recordInLedger, toNamesDoc, verifyAnswer, type Verification } from './verify.js';

export interface ToolParam { type: 'string' | 'number' | 'boolean' | 'array' | 'object'; description: string; optional?: boolean }
export interface Tool { name: string; description: string; inputSchema: Record<string, ToolParam>; run: (input: any) => Promise<unknown> } // eslint-disable-line @typescript-eslint/no-explicit-any

export interface NodeHooks {
  readFile(path: string): Promise<Uint8Array>;
  writeText(path: string, text: string): Promise<void>;
  readText(path: string): Promise<string | undefined>;
  env(): { provider?: string; baseUrl?: string; model?: string; apiKey?: string; allowRemote?: boolean };
}
let hooks: NodeHooks | undefined;
/** The Node entry installs file access and environment defaults. */
export function setNodeHooks(h: NodeHooks): void { hooks = h; }

const MAX_INPUT = 512 * 1024 * 1024;

async function bytesOf(i: { path?: unknown; bytes?: unknown }): Promise<{ bytes: Uint8Array; name?: string }> {
  if (i.bytes instanceof Uint8Array) return { bytes: i.bytes };
  if (typeof i.bytes === 'string') {
    if (i.bytes.length > (MAX_INPUT / 3) * 4) throw new Error('bytes input too large');
    const bin = atob(i.bytes);
    const o = new Uint8Array(bin.length);
    for (let k = 0; k < bin.length; k++) o[k] = bin.charCodeAt(k);
    return { bytes: o };
  }
  if (typeof i.path === 'string' && i.path) {
    if (!hooks) throw new Error('path input needs Node (@revlens/explain/node); pass bytes instead');
    const b = await hooks.readFile(i.path);
    if (b.length > MAX_INPUT) throw new Error('file larger than 512 MiB');
    return { bytes: b, name: i.path.split(/[\\/]/).pop() };
  }
  throw new Error('pass path or bytes');
}

function fnArg(v: unknown): string | number | undefined {
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
  if (typeof v === 'string' && v.trim()) return v.trim().slice(0, 512);
  return undefined;
}

/** Provider from tool input, then REVLENS_LLM_* environment (Node), else auto-detect. */
function providerOf(i: Record<string, unknown>): ProviderConfig | 'evidence-only' | 'auto' {
  if (i.evidenceOnly === true || i.provider === 'evidence-only' || i.provider === 'none') return 'evidence-only';
  const env = hooks?.env() ?? {};
  const provider = typeof i.provider === 'string' && i.provider !== 'auto' ? i.provider : env.provider;
  const baseUrl = typeof i.baseUrl === 'string' ? i.baseUrl : env.baseUrl;
  if (!provider && !baseUrl) return 'auto';
  return providerFrom({
    provider, baseUrl, model: typeof i.model === 'string' ? i.model : env.model,
    // keys come from the environment only, so they never sit in an MCP transcript
    apiKey: env.apiKey, allowRemote: i.allowRemote === true || env.allowRemote === true,
    timeoutMs: typeof i.timeoutMs === 'number' ? i.timeoutMs : undefined,
  });
}

async function finish(i: Record<string, unknown>, bytes: Uint8Array, r: { verification: Verification }, pack: Awaited<ReturnType<typeof packFor>>): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  if (typeof i.namesOut === 'string' && i.namesOut) {
    if (!hooks) throw new Error('namesOut needs Node');
    const names = toNamesDoc(r.verification);
    await hooks.writeText(i.namesOut, JSON.stringify(names, null, 1) + '\n');
    out.namesWritten = { path: i.namesOut, functions: names.functions.length, comments: names.comments.length, applyWith: ['bridge_ghidra_apply_names', 'bridge_ida_apply_names', 'bridge_r2_apply_names'] };
  }
  if (typeof i.ledgerPath === 'string' && i.ledgerPath) {
    if (!hooks) throw new Error('ledgerPath needs Node');
    const text = await hooks.readText(i.ledgerPath);
    const l = text ? Ledger.import(text) : new Ledger();
    const rec = recordInLedger(l, bytes, pack, r.verification, { path: typeof i.path === 'string' ? i.path : undefined });
    await hooks.writeText(i.ledgerPath, JSON.stringify(l.export(), null, 1));
    out.ledger = { path: i.ledgerPath, ...rec, summary: l.summary() };
  }
  return out;
}

const path: ToolParam = { type: 'string', description: 'Path to the file (Node). The file is read locally and never sent to a model; only short evidence facts are.', optional: true };
const bytes: ToolParam = { type: 'string', description: 'File content as base64, instead of path', optional: true };
const fn: ToolParam = { type: 'string', description: 'Function name or address, for example main or 0x401000' };
const providerParams: Record<string, ToolParam> = {
  provider: { type: 'string', description: 'ollama, lmstudio, an OpenAI-compatible base URL, evidence-only, or auto (default: REVLENS_LLM_PROVIDER, else the first local server that answers, else evidence-only)', optional: true },
  baseUrl: { type: 'string', description: 'Override the server base URL ending in /v1 (default http://127.0.0.1:11434/v1 for Ollama, http://127.0.0.1:1234/v1 for LM Studio)', optional: true },
  model: { type: 'string', description: 'Model id (default REVLENS_LLM_MODEL, else the first chat model the server lists)', optional: true },
  allowRemote: { type: 'boolean', description: 'Allow a non-local https endpoint (bring your own key via REVLENS_LLM_API_KEY). Only evidence facts are sent.', optional: true },
  evidenceOnly: { type: 'boolean', description: 'Skip the model: explain from the evidence alone', optional: true },
  question: { type: 'string', description: 'Optional question to focus the explanation', optional: true },
  maxTokens: { type: 'number', description: 'Max tokens for the reply (default 1200)', optional: true },
  timeoutMs: { type: 'number', description: 'Model timeout in ms (default 120000)', optional: true },
};
const outParams: Record<string, ToolParam> = {
  namesOut: { type: 'string', description: 'Write accepted renames (and supported statements as a plate comment) to this revlens/names@1 file, for bridge_*_apply_names (Node)', optional: true },
  ledgerPath: { type: 'string', description: 'Record supported statements as claims and unsupported ones as unknowns in this evidence ledger file (Node)', optional: true },
  format: { type: 'string', description: 'json (default) or text', optional: true },
};

function shape(r: ExplainResult, extra: Record<string, unknown>, format: unknown): unknown {
  if (format === 'text' || format === 'markdown') return { text: renderVerification(r.verification, { markdown: format === 'markdown' }), provider: r.provider, ...(r.fallback ? { fallback: r.fallback } : {}), ...extra };
  return { ...r, ...extra };
}

export const TOOLS: Tool[] = [
  {
    name: 'explain_function',
    description: 'Explain one native function with a local model (Ollama, LM Studio or any OpenAI-compatible localhost server; no key) or with the evidence alone. Every statement cites evidence facts (addresses, file offsets, strings, imports) from RevLens analysis, and a verifier re-checks each cited fact against the bytes and flags claims it cannot support. Returns the verified explanation, accepted rename suggestions as a revlens/names@1 file for write-back, and optionally records the result in an evidence ledger.',
    inputSchema: { path, bytes, function: fn, arch: { type: 'string', description: 'Fat Mach-O slice: x86_64, arm64, x86 or arm', optional: true }, ...providerParams, ...outParams },
    async run(i) {
      const { bytes: b, name } = await bytesOf(i);
      const f = fnArg(i.function);
      if (f === undefined) throw new Error('function is required');
      const prov = providerOf(i);
      const pack = await packFor({ bytes: b, name, function: f, arch: i.arch });
      const r = await explain({ bytes: b, name, function: f, arch: i.arch, pack, provider: prov, question: i.question, maxTokens: i.maxTokens });
      return shape(r, await finish(i, b, r, pack), i.format);
    },
  },
  {
    name: 'explain_binary',
    description: 'Explain what a whole file is and likely does, from the RevLens report (format, sections, imports, tagged strings, findings), with a local model or the evidence alone. Every statement is verified against the bytes; unsupported claims are flagged.',
    inputSchema: { path, bytes, ...providerParams, ...outParams },
    async run(i) {
      const { bytes: b, name } = await bytesOf(i);
      const report: Report = await analyze(b, { name });
      const prov = providerOf(i);
      const pack = await packFor({ bytes: b, name, report });
      const r = await explain({ bytes: b, name, report, pack, provider: prov, question: i.question, maxTokens: i.maxTokens });
      return shape(r, await finish(i, b, r, pack), i.format);
    },
  },
  {
    name: 'explain_evidence',
    description: 'The evidence pack for a function (or the whole file without function): numbered facts with addresses, file offsets and byte checks, plus ready chat messages. Use it to explain with your own model, then check the answer with explain_verify.',
    inputSchema: { path, bytes, function: { ...fn, optional: true }, arch: { type: 'string', description: 'Fat Mach-O slice', optional: true }, question: providerParams.question!, maxPromptChars: { type: 'number', description: 'Trim the prompt to this many characters for small context windows (default 48000)', optional: true } },
    async run(i) {
      const { bytes: b, name } = await bytesOf(i);
      const f = fnArg(i.function);
      const report = f === undefined ? await analyze(b, { name }) : undefined;
      const pack = await packFor({ bytes: b, name, function: f, report, arch: i.arch });
      return { pack, messages: buildMessages(pack, typeof i.question === 'string' ? i.question : undefined, { maxChars: typeof i.maxPromptChars === 'number' ? i.maxPromptChars : undefined }) };
    },
  },
  {
    name: 'explain_verify',
    description: 'Verify an explanation written by any model or person against the bytes. Pass the answer as JSON ({summary, statements:[{text, cites:["E1"]}], renames:[{address, name, reason, cites}], unknowns}) or as plain text with [E#] citations. The evidence pack is rebuilt from the file, so a forged pack cannot pass.',
    inputSchema: { path, bytes, function: { ...fn, optional: true }, arch: { type: 'string', description: 'Fat Mach-O slice', optional: true }, answer: { type: 'string', description: 'The explanation: JSON text, a JSON object, or plain text with [E#] citations' }, model: { type: 'string', description: 'Who wrote the answer, for the record', optional: true }, ...outParams },
    async run(i) {
      const { bytes: b, name } = await bytesOf(i);
      const f = fnArg(i.function);
      const report = f === undefined ? await analyze(b, { name }) : undefined;
      const pack = await packFor({ bytes: b, name, function: f, report, arch: i.arch });
      const text = typeof i.answer === 'string' ? i.answer : JSON.stringify(i.answer ?? '');
      const answer: Answer = parseAnswer(text, typeof i.model === 'string' ? i.model.slice(0, 200) : undefined);
      const verification = verifyAnswer(b, pack, answer, { report });
      const extra = await finish(i, b, { verification }, pack);
      if (i.format === 'text' || i.format === 'markdown') return { text: renderVerification(verification, { markdown: i.format === 'markdown' }), ...extra };
      return { verification, names: toNamesDoc(verification), ...extra };
    },
  },
  {
    name: 'explain_providers',
    description: 'Which local model servers answer right now (Ollama on 11434, LM Studio on 1234) and the models they offer. Nothing is sent but a model list request to localhost.',
    inputSchema: { timeoutMs: { type: 'number', description: 'Per server timeout in ms (default 1500)', optional: true } },
    async run(i) {
      const servers = await probeLocal({ timeoutMs: typeof i.timeoutMs === 'number' ? i.timeoutMs : undefined });
      const env = hooks?.env() ?? {};
      return { servers, configured: { provider: env.provider ?? null, baseUrl: env.baseUrl ?? null, model: env.model ?? null, apiKey: env.apiKey ? 'set' : null, allowRemote: !!env.allowRemote }, evidenceOnly: 'always available', hint: servers.some((s) => s.up) ? undefined : 'Start Ollama (ollama serve; ollama pull qwen2.5-coder:1.5b) or LM Studio\'s local server, or use --provider evidence-only.' };
    },
  },
];

export { heuristicExplain, ProviderError };
