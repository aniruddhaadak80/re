// RevLens agent bench: scripted reverse engineering questions on real fixtures, with byte-grounded scoring.
// Three ways to use it, all reproducible from a repository checkout:
//   grade      score answers produced by any MCP client or model (a JSON map of task id to answer + offset)
//   routing    model-free: does the tool profile put a tool that can answer in front of the agent, and how
//              many tools and schema characters does the agent have to read
//   run        drive an OpenAI-compatible chat endpoint (Ollama, LM Studio, llama.cpp server, vLLM or a hosted
//              API) through the RevLens MCP server and grade what it answers
// The bench never sends a file anywhere by itself: only `run` talks to the endpoint you give it.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { BENCH_TASKS, type BenchTask } from './bench-tasks.js';
import { createServer, type ServerOptions } from './server.js';

export { BENCH_TASKS, type BenchTask } from './bench-tasks.js';
export const BENCH_VERSION = 'revlens-agent-bench@1';

/** A task as an agent sees it: no answer, no reference, no offset. */
export interface PublicBenchTask { id: string; file: string; question: string; answerType: BenchTask['answerType']; tags: string[] }
export function publicBenchTasks(): PublicBenchTask[] {
  return BENCH_TASKS.map((t) => ({ id: t.id, file: t.file, question: t.question, answerType: t.answerType, tags: t.tags }));
}

/** Find the repository root that holds the fixtures: the given dir, then up from cwd, then next to this module. */
export function findBenchRoot(start?: string): string {
  const probe = 'samples/disasm/hello-x64.elf';
  const tried: string[] = [];
  const walk = (dir: string): string | undefined => {
    let d = resolve(dir);
    for (let i = 0; i < 8; i++) {
      tried.push(d);
      if (existsSync(join(d, probe))) return d;
      const up = dirname(d);
      if (up === d) break;
      d = up;
    }
    return undefined;
  };
  const found = (start && walk(start)) || walk(process.cwd()) || walk(dirname(fileURLToPath(import.meta.url)));
  if (!found) throw new Error('could not find the RevLens fixtures (samples/). Run from a clone of https://github.com/aniruddhaadak80/re or pass --root.');
  return found;
}

// ---- grading -----------------------------------------------------------------------------------------------

/** What a client may submit for one task: a bare answer, or an answer with the offset(s) that back it. */
export type BenchSubmission = string | number | string[] | { answer: unknown; offset?: unknown; offsets?: unknown[] };

export interface BenchTaskScore {
  id: string; correct: boolean; grounded: boolean; score: number;
  expected: string | string[]; got: unknown; offsets: number[]; note?: string;
}
export interface BenchScore {
  bench: string; agent?: string; tasks: number; answered: number; correct: number; grounded: number;
  /** correct and grounded = 1, correct without valid evidence = 0.5, wrong = 0; averaged over tasks */
  score: number; accuracy: number; groundedRate: number;
  byTag: Record<string, { tasks: number; correct: number; grounded: number }>;
  results: BenchTaskScore[];
}

const norm = (s: unknown): string => String(s ?? '').normalize('NFKC').trim().toLowerCase().replace(/\s+/g, ' ');
const WORD = /[a-z0-9_]/;

/** True when needle appears in hay as a whole token (not inside a longer word or path). Linear scan, no regex built from input. */
export function containsToken(hay: string, needle: string): boolean {
  const h = norm(hay), n = norm(needle);
  if (!n) return false;
  for (let i = h.indexOf(n); i >= 0; i = h.indexOf(n, i + 1)) {
    const before = i > 0 ? h[i - 1]! : ' ';
    const after = i + n.length < h.length ? h[i + n.length]! : ' ';
    const edgeOk = (c: string, inner: string) => !WORD.test(c) || !WORD.test(inner);
    // "shout" must not match inside "shouted"; punctuation around the token is fine
    if (edgeOk(before, n[0]!) && edgeOk(after, n[n.length - 1]!)) return true;
  }
  return false;
}

function toNumber(x: unknown): number | undefined {
  if (typeof x === 'number' && Number.isSafeInteger(x) && x >= 0) return x;
  if (typeof x === 'string') {
    const s = x.trim().toLowerCase();
    if (/^0x[0-9a-f]{1,13}$/.test(s)) return Number.parseInt(s.slice(2), 16);
    if (/^\d{1,15}$/.test(s)) return Number(s);
  }
  return undefined;
}

function answerList(x: unknown): string[] {
  if (Array.isArray(x)) return x.map((v) => norm(v)).filter(Boolean);
  return String(x ?? '').split(/[\n,;]+|\s+and\s+/).map((v) => norm(v).replace(/^(and|or)\s+/, '').replace(/^["'`]|["'`.]$/g, '')).filter(Boolean);
}

/** Is the answer right? Exact answers must appear as a whole token; hex answers compare as numbers; sets compare as sets. */
export function isCorrect(t: BenchTask, got: unknown): boolean {
  if (got === undefined || got === null || got === '') return false;
  if (t.answerType === 'hex') {
    const want = toNumber(t.answer);
    const text = Array.isArray(got) ? got.join(' ') : String(got);
    for (const m of text.match(/0x[0-9a-fA-F]{1,13}|\b\d{1,15}\b/g) ?? []) if (toNumber(m) === want) return true;
    return false;
  }
  if (t.answerType === 'set') {
    const want = new Set((t.answer as string[]).map(norm));
    const have = new Set(answerList(got));
    return want.size === have.size && [...want].every((w) => have.has(w));
  }
  const text = Array.isArray(got) ? got.join(' ') : String(got);
  return [t.answer as string, ...(t.aliases ?? [])].some((a) => containsToken(text, a));
}

const enc = new TextEncoder();
function utf16le(s: string): Uint8Array {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); out[i * 2] = c & 0xff; out[i * 2 + 1] = c >> 8; }
  return out;
}
function startsAt(b: Uint8Array, at: number, needle: Uint8Array): boolean {
  if (at < 0 || at + needle.length > b.length || !needle.length) return false;
  for (let i = 0; i < needle.length; i++) if (b[at + i] !== needle[i]) return false;
  return true;
}
function hexBytes(h: string): Uint8Array {
  const clean = h.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Does the cited offset hold the evidence for this task? Checked against the fixture's bytes. */
export function isGrounded(t: BenchTask, bytes: Uint8Array, offset: number): boolean {
  if (t.ground.hex) return (t.ground.offset === undefined || t.ground.offset === offset) && startsAt(bytes, offset, hexBytes(t.ground.hex));
  const texts = t.ground.text ?? (Array.isArray(t.answer) ? t.answer : [t.answer]);
  return texts.some((x) => startsAt(bytes, offset, enc.encode(x)) || startsAt(bytes, offset, utf16le(x)));
}

function offsetsOf(sub: BenchSubmission | undefined): { answer: unknown; offsets: number[] } {
  if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
    const raw = [sub.offset, ...(Array.isArray(sub.offsets) ? sub.offsets : [])];
    return { answer: sub.answer, offsets: raw.map(toNumber).filter((x): x is number => x !== undefined).slice(0, 16) };
  }
  return { answer: sub, offsets: [] };
}

/** Grade one task. Reads the fixture under root. */
export function gradeTask(t: BenchTask, sub: BenchSubmission | undefined, root: string, bytes?: Uint8Array): BenchTaskScore {
  const { answer, offsets } = offsetsOf(sub);
  const base = { id: t.id, expected: t.answer, got: answer, offsets };
  if (answer === undefined || answer === null || answer === '') return { ...base, correct: false, grounded: false, score: 0, note: 'no answer' };
  const correct = isCorrect(t, answer);
  const b = bytes ?? new Uint8Array(readFileSync(join(root, t.file)));
  const grounded = offsets.some((o) => isGrounded(t, b, o));
  const note = !offsets.length ? 'no offset cited' : grounded ? undefined : 'cited offset does not hold the evidence';
  return { ...base, correct, grounded, score: correct ? (grounded ? 1 : 0.5) : 0, note };
}

/** Grade a whole submission. Unknown task ids are an error, so typos are visible. */
export function gradeBench(answers: Record<string, BenchSubmission>, opts: { root?: string; agent?: string; tasks?: readonly BenchTask[] } = {}): BenchScore {
  const tasks = opts.tasks ?? BENCH_TASKS;
  const ids = new Set(tasks.map((t) => t.id));
  const unknown = Object.keys(answers ?? {}).filter((k) => !ids.has(k));
  if (unknown.length) throw new Error(`unknown task ids: ${unknown.slice(0, 10).join(', ')}`);
  const root = findBenchRoot(opts.root);
  const results = tasks.map((t) => gradeTask(t, answers[t.id], root));
  const byTag: BenchScore['byTag'] = {};
  tasks.forEach((t, i) => {
    const r = results[i]!;
    for (const tag of t.tags) {
      const b = (byTag[tag] ??= { tasks: 0, correct: 0, grounded: 0 });
      b.tasks++; if (r.correct) b.correct++; if (r.correct && r.grounded) b.grounded++;
    }
  });
  const n = Math.max(1, tasks.length);
  const correct = results.filter((r) => r.correct).length;
  const grounded = results.filter((r) => r.correct && r.grounded).length;
  const r3 = (x: number) => Math.round(x * 1000) / 1000;
  return {
    bench: BENCH_VERSION, agent: opts.agent, tasks: tasks.length, answered: results.filter((r) => r.note !== 'no answer').length,
    correct, grounded, score: r3(results.reduce((a, r) => a + r.score, 0) / n), accuracy: r3(correct / n), groundedRate: r3(grounded / n), byTag, results,
  };
}

// ---- in-process MCP client ------------------------------------------------------------------------------

type CallResult = { isError?: boolean; content: { type: string; text?: string }[] };
export interface BenchSession { client: Client; close: () => Promise<void>; listTools: () => Promise<{ name: string; description?: string; inputSchema: unknown }[]>; call: (name: string, args: Record<string, unknown>) => Promise<{ ok: boolean; text: string }> }

/** Start a RevLens MCP server in this process with the given profile and connect a client to it. */
export async function openBenchSession(options: ServerOptions): Promise<BenchSession> {
  const { server } = createServer(options);
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'revlens-bench', version: '1.0.0' });
  await Promise.all([server.connect(a), client.connect(b)]);
  return {
    client,
    close: async () => { await client.close(); await server.close(); },
    listTools: async () => (await client.listTools()).tools,
    call: async (name, args) => {
      const r = await client.callTool({ name, arguments: args }) as CallResult;
      return { ok: !r.isError, text: r.content.map((c) => c.text ?? '').join('\n') };
    },
  };
}

/** Characters of the tools/list answer: names, descriptions and schemas an agent reads before it can start. */
export function toolListChars(tools: unknown[]): number { return JSON.stringify(tools).length; }

// ---- routing check (no model) ---------------------------------------------------------------------------

export interface RoutingTaskResult { id: string; advertised: number; routedHit: boolean; routed: string[]; answerable: boolean; grounded: boolean; offset?: number; note?: string }
export interface RoutingReport {
  bench: string; profile: string; maxTools: number;
  initialTools: number; initialToolListChars: number; maxAdvertised: number;
  routedHitRate: number; answerableRate: number; reference: BenchScore; tasks: RoutingTaskResult[];
}

/**
 * Model-free reference run through the real MCP protocol. For each task: route with the question as the goal,
 * check that a tool able to answer is advertised, run the probe call through revlens_route (so it also works
 * for clients that never refresh their tool list), check its answer holds the expected value, then find the
 * evidence offset with x_search_bytes through the router and grade the result. This shows every task is
 * answerable inside the tool budget. It knows the answers, so it is a reference, not a model score.
 */
export async function runRouting(options: ServerOptions & { root?: string } = { profile: 'local' }): Promise<RoutingReport> {
  const root = findBenchRoot(options.root);
  const s = await openBenchSession(options);
  try {
    const initial = await s.listTools();
    const out: RoutingTaskResult[] = [];
    const answers: Record<string, BenchSubmission> = {};
    let maxAdvertised = initial.length;
    for (const t of BENCH_TASKS) {
      const path = join(root, t.file);
      const r = await s.call('revlens_route', { path, goal: t.question });
      if (!r.ok) { out.push({ id: t.id, advertised: 0, routedHit: false, routed: [], answerable: false, grounded: false, note: r.text.slice(0, 300) }); continue; }
      const routed = (JSON.parse(r.text) as { tools: { name: string }[] }).tools.map((x) => x.name);
      const listed = (await s.listTools()).map((x) => x.name);
      maxAdvertised = Math.max(maxAdvertised, listed.length);
      const routedHit = t.expectTools.some((x) => listed.includes(x) || (options.profile !== 'local' && routed.includes(x)));
      const probe = await s.call('revlens_route', { path, call: t.probe.tool, args: t.probe.args ?? {} });
      const answerable = probe.ok && (Array.isArray(t.answer) ? t.answer.every((a) => containsToken(probe.text, a)) : [t.answer, ...(t.aliases ?? [])].some((a) => containsToken(probe.text, a) || (t.answerType === 'hex' && probe.text.toLowerCase().includes(String(a).toLowerCase()))));
      let offset: number | undefined;
      if (t.ground.hex) {
        const hit = await s.call('revlens_route', { path, call: 'x_read_bytes', args: { at: t.ground.offset ?? 0, length: t.ground.hex.length / 2 } });
        if (hit.ok && hit.text.replace(/\s+/g, '').toLowerCase().includes(t.ground.hex)) offset = t.ground.offset ?? 0;
      } else {
        const text = (t.ground.text ?? (Array.isArray(t.answer) ? t.answer : [t.answer]))[0]!;
        const hit = await s.call('revlens_route', { path, call: 'x_search_bytes', args: { text, limit: 1 } });
        const m = hit.ok ? /"offset":\s*(\d+)/.exec(hit.text) : null;
        if (m) offset = Number(m[1]);
      }
      answers[t.id] = { answer: answerable ? t.answer : '', offset };
      out.push({ id: t.id, advertised: listed.length, routedHit, routed, answerable, grounded: offset !== undefined && isGrounded(t, new Uint8Array(readFileSync(path)), offset), offset, note: probe.ok ? undefined : probe.text.slice(0, 300) });
    }
    const reference = gradeBench(answers, { root, agent: `reference (${options.profile ?? 'full'} profile)` });
    const n = Math.max(1, out.length);
    return {
      bench: BENCH_VERSION, profile: options.profile ?? 'full', maxTools: options.maxTools ?? 10,
      initialTools: initial.length, initialToolListChars: toolListChars(initial), maxAdvertised,
      routedHitRate: Math.round((out.filter((x) => x.routedHit).length / n) * 1000) / 1000,
      answerableRate: Math.round((out.filter((x) => x.answerable).length / n) * 1000) / 1000,
      reference, tasks: out,
    };
  } finally { await s.close(); }
}

// ---- model run over an OpenAI-compatible endpoint -------------------------------------------------------

export interface ModelRunOptions extends ServerOptions {
  /** Chat completions base URL, for example http://127.0.0.1:11434/v1 (Ollama) or http://127.0.0.1:1234/v1 (LM Studio). */
  baseUrl: string;
  model: string;
  apiKey?: string;
  /** Most model turns per task. Default 12. */
  maxTurns?: number;
  /** Characters of each tool answer passed back to the model. Default 12000. */
  maxToolChars?: number;
  /** Only these task ids. */
  only?: string[];
  root?: string;
  /** Per request timeout. Default 180 s. */
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  onTask?: (r: ModelTaskLog) => void;
}
export interface ModelTaskLog { id: string; turns: number; toolCalls: string[]; ms: number; promptTokens?: number; completionTokens?: number; final?: string; error?: string }
export interface ModelRunReport { bench: string; model: string; baseUrl: string; profile: string; initialTools: number; initialToolListChars: number; score: BenchScore; log: ModelTaskLog[] }

const SYSTEM = (profile: string) => [
  'You are a reverse engineer. Answer the question about the file using the RevLens tools.',
  profile === 'local' ? 'Start by calling revlens_route with the file path and the question as goal. It tells you which tools fit and can run them for you with call and args.' : 'Start with analyze_file or revlens_route.',
  'Every fact must come from a tool answer. Find the file offset (byte position from the start of the file) where the answer text or bytes appear, for example with get_strings or revlens_route call x_search_bytes.',
  'When you are done, reply with only one JSON object and nothing else: {"answer": "...", "offset": 1234}. For a list, make answer a JSON array.',
].join('\n');

function parseFinal(content: string): BenchSubmission | undefined {
  const s = content.trim();
  const tryParse = (x: string) => { try { return JSON.parse(x) as unknown; } catch { return undefined; } };
  let v = tryParse(s);
  if (v === undefined) {
    const a = s.indexOf('{'), b = s.lastIndexOf('}');
    if (a >= 0 && b > a) v = tryParse(s.slice(a, b + 1));
  }
  if (v && typeof v === 'object' && !Array.isArray(v) && 'answer' in (v as object)) return v as BenchSubmission;
  return s ? s.slice(0, 2000) : undefined;
}

/** Run the bench against a chat model with tool calling, through an in-process RevLens MCP server. */
export async function runModel(o: ModelRunOptions): Promise<ModelRunReport> {
  if (!/^https?:\/\//i.test(o.baseUrl)) throw new Error('baseUrl must start with http:// or https://');
  const root = findBenchRoot(o.root);
  const doFetch = o.fetchImpl ?? fetch;
  const url = o.baseUrl.replace(/\/+$/, '') + '/chat/completions';
  const maxTurns = Math.min(40, Math.max(1, o.maxTurns ?? 12));
  const maxToolChars = Math.min(60_000, Math.max(1_000, o.maxToolChars ?? 12_000));
  const tasks = BENCH_TASKS.filter((t) => !o.only?.length || o.only.includes(t.id));
  if (!tasks.length) throw new Error('no tasks selected');
  const answers: Record<string, BenchSubmission> = {};
  const log: ModelTaskLog[] = [];
  let initialTools = 0, initialToolListChars = 0;
  for (const t of tasks) {
    // a fresh server per task, so routing from one task never helps the next
    const s = await openBenchSession({ profile: o.profile, maxTools: o.maxTools });
    const entry: ModelTaskLog = { id: t.id, turns: 0, toolCalls: [], ms: 0 };
    const t0 = Date.now();
    try {
      let tools = await s.listTools();
      if (!initialTools) { initialTools = tools.length; initialToolListChars = toolListChars(tools); }
      const messages: Record<string, unknown>[] = [
        { role: 'system', content: SYSTEM(o.profile ?? 'full') },
        { role: 'user', content: `File: ${join(root, t.file)}\nQuestion: ${t.question}` },
      ];
      for (let turn = 0; turn < maxTurns; turn++) {
        entry.turns = turn + 1;
        const res = await doFetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...(o.apiKey ? { authorization: `Bearer ${o.apiKey}` } : {}) },
          body: JSON.stringify({
            model: o.model, temperature: 0, messages,
            tools: tools.map((x) => ({ type: 'function', function: { name: x.name, description: x.description ?? '', parameters: x.inputSchema } })),
          }),
          signal: AbortSignal.timeout(o.timeoutMs ?? 180_000),
        });
        if (!res.ok) throw new Error(`model endpoint answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
        const body = await res.json() as { choices?: { message?: { content?: string | null; tool_calls?: { id: string; function: { name: string; arguments: string } }[] } }[]; usage?: { prompt_tokens?: number; completion_tokens?: number } };
        if (body.usage) { entry.promptTokens = (entry.promptTokens ?? 0) + (body.usage.prompt_tokens ?? 0); entry.completionTokens = (entry.completionTokens ?? 0) + (body.usage.completion_tokens ?? 0); }
        const msg = body.choices?.[0]?.message;
        if (!msg) throw new Error('model answer has no message');
        const calls = msg.tool_calls ?? [];
        messages.push({ role: 'assistant', content: msg.content ?? '', ...(calls.length ? { tool_calls: calls } : {}) });
        if (!calls.length) { entry.final = (msg.content ?? '').slice(0, 2000); answers[t.id] = parseFinal(msg.content ?? '') ?? ''; break; }
        let routedNow = false;
        for (const c of calls.slice(0, 8)) {
          entry.toolCalls.push(c.function.name);
          let args: Record<string, unknown> = {};
          try { const p = JSON.parse(c.function.arguments || '{}') as unknown; if (p && typeof p === 'object' && !Array.isArray(p)) args = p as Record<string, unknown>; } catch { /* the tool reports the missing arguments */ }
          const r = await s.call(c.function.name, args).catch((e: Error) => ({ ok: false, text: e.message }));
          messages.push({ role: 'tool', tool_call_id: c.id, content: r.text.slice(0, maxToolChars) });
          if (c.function.name === 'revlens_route') routedNow = true;
        }
        // routing may have changed the advertised tools
        if (routedNow) tools = await s.listTools();
      }
    } catch (e) {
      entry.error = (e as Error).message;
    } finally {
      entry.ms = Date.now() - t0;
      await s.close();
    }
    log.push(entry);
    o.onTask?.(entry);
  }
  const score = gradeBench(answers, { root, agent: `${o.model} (${o.profile ?? 'full'} profile)`, tasks });
  return { bench: BENCH_VERSION, model: o.model, baseUrl: o.baseUrl, profile: o.profile ?? 'full', initialTools, initialToolListChars, score, log };
}
