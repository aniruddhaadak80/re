// Model providers: any OpenAI-compatible chat completions server. Local by default (Ollama,
// LM Studio, llama.cpp server, vLLM on localhost), so no key is needed and nothing leaves the
// machine. A remote endpoint (bring your own key) must be allowed explicitly, and even then only
// the evidence pack text is sent: never the file.

import type { ChatMessage } from './answer.js';

export type ProviderKind = 'ollama' | 'lmstudio' | 'openai-compatible';

export interface ProviderConfig {
  kind: ProviderKind;
  /** base URL ending in /v1 (for example http://127.0.0.1:11434/v1) */
  baseUrl: string;
  model?: string;
  /** only for remote BYOK endpoints; never logged or returned */
  apiKey?: string;
  /** allow a non-loopback baseUrl (BYOK). Off by default. */
  allowRemote?: boolean;
  timeoutMs?: number;
}

export const PRESETS: Record<'ollama' | 'lmstudio', { baseUrl: string; title: string }> = {
  ollama: { baseUrl: 'http://127.0.0.1:11434/v1', title: 'Ollama' },
  lmstudio: { baseUrl: 'http://127.0.0.1:1234/v1', title: 'LM Studio' },
};

export class ProviderError extends Error {}

const MAX_RESPONSE = 2 * 1024 * 1024;

/** True for localhost, 127.0.0.0/8 and ::1. */
export function isLoopbackUrl(u: string): boolean {
  let url: URL;
  try { url = new URL(u); } catch { return false; }
  const h = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/** Check and normalise a provider config. Throws ProviderError with a plain reason. */
export function checkProvider(cfg: ProviderConfig): ProviderConfig {
  let url: URL;
  try { url = new URL(cfg.baseUrl); } catch { throw new ProviderError(`baseUrl is not a URL: ${String(cfg.baseUrl).slice(0, 200)}`); }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new ProviderError('baseUrl must be http or https');
  if (url.username || url.password) throw new ProviderError('put credentials in apiKey, not in the URL');
  const local = isLoopbackUrl(url.href);
  if (!local && !cfg.allowRemote) throw new ProviderError(`${url.host} is not on this machine. RevLens only talks to local model servers unless you allow a remote endpoint (--allow-remote or REVLENS_LLM_ALLOW_REMOTE=1); then the evidence pack text, not the file, is sent there.`);
  if (!local && url.protocol !== 'https:') throw new ProviderError('a remote endpoint must use https');
  if (cfg.model !== undefined && (typeof cfg.model !== 'string' || cfg.model.length > 200 || /[\r\n]/.test(cfg.model))) throw new ProviderError('model must be a model id');
  const baseUrl = url.href.replace(/\/+$/, '');
  return { ...cfg, baseUrl, timeoutMs: Math.max(1000, Math.min(cfg.timeoutMs ?? 120_000, 15 * 60_000)) };
}

/** Provider config from a preset name or URL plus optional model, key and remote switch. */
export function providerFrom(o: { provider?: string; baseUrl?: string; model?: string; apiKey?: string; allowRemote?: boolean; timeoutMs?: number }): ProviderConfig {
  const p = (o.provider ?? '').toLowerCase();
  if (p === 'ollama' || p === 'lmstudio' || p === 'lm-studio') {
    const k = p === 'ollama' ? 'ollama' : 'lmstudio';
    return checkProvider({ kind: k, baseUrl: o.baseUrl ?? PRESETS[k].baseUrl, model: o.model, apiKey: o.apiKey, allowRemote: o.allowRemote, timeoutMs: o.timeoutMs });
  }
  const base = o.baseUrl ?? (p.startsWith('http') ? o.provider : undefined);
  if (!base) throw new ProviderError('give provider (ollama, lmstudio or a base URL) or baseUrl');
  return checkProvider({ kind: 'openai-compatible', baseUrl: base, model: o.model, apiKey: o.apiKey, allowRemote: o.allowRemote, timeoutMs: o.timeoutMs });
}

async function request(cfg: ProviderConfig, path: string, body?: unknown, fetchImpl: typeof fetch = fetch): Promise<unknown> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), cfg.timeoutMs ?? 120_000);
  try {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (cfg.apiKey) headers.authorization = `Bearer ${cfg.apiKey}`;
    const res = await fetchImpl(cfg.baseUrl + path, { method: body === undefined ? 'GET' : 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctl.signal, redirect: 'error' });
    const text = await res.text();
    if (text.length > MAX_RESPONSE) throw new ProviderError(`response larger than ${MAX_RESPONSE} bytes`);
    if (!res.ok) throw new ProviderError(`${cfg.kind} answered HTTP ${res.status}: ${text.slice(0, 300).replace(/\s+/g, ' ')}`);
    try { return JSON.parse(text); } catch { throw new ProviderError(`${cfg.kind} did not answer JSON`); }
  } catch (e) {
    if (e instanceof ProviderError) throw e;
    if ((e as Error).name === 'AbortError') throw new ProviderError(`${cfg.kind} at ${cfg.baseUrl} did not answer within ${cfg.timeoutMs} ms`);
    throw new ProviderError(`cannot reach ${cfg.kind} at ${cfg.baseUrl}: ${(e as Error).message}`);
  } finally { clearTimeout(timer); }
}

/** Model ids the server offers (GET /models). */
export async function listModels(cfg: ProviderConfig, fetchImpl?: typeof fetch): Promise<string[]> {
  const c = checkProvider(cfg);
  const r = await request(c, '/models', undefined, fetchImpl) as { data?: { id?: unknown }[]; models?: { name?: unknown }[] };
  const ids = (r.data ?? []).map((m) => m?.id).concat((r.models ?? []).map((m) => m?.name));
  return ids.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= 200).slice(0, 500);
}

export interface ChatResult { content: string; model: string; usage?: { prompt_tokens?: number; completion_tokens?: number } }

/** One chat completion. Asks for JSON output and temperature 0, which most local servers honour. */
export async function chat(cfg: ProviderConfig, messages: ChatMessage[], opts: { maxTokens?: number; json?: boolean; fetchImpl?: typeof fetch } = {}): Promise<ChatResult> {
  const c = checkProvider(cfg);
  let model = c.model;
  if (!model) {
    const models = await listModels(c, opts.fetchImpl);
    model = models.find((m) => !/embed/i.test(m));
    if (!model) throw new ProviderError(`${c.kind} at ${c.baseUrl} has no chat model loaded. Pull one first, for example: ollama pull qwen2.5-coder:1.5b`);
  }
  const body: Record<string, unknown> = { model, messages, temperature: 0, stream: false, max_tokens: Math.max(64, Math.min(opts.maxTokens ?? 1200, 8192)) };
  if (opts.json !== false) body.response_format = { type: 'json_object' };
  let r: { choices?: { message?: { content?: unknown } }[]; model?: unknown; usage?: ChatResult['usage'] };
  try {
    r = await request(c, '/chat/completions', body, opts.fetchImpl) as typeof r;
  } catch (e) {
    // some servers reject response_format; retry once without it
    if (opts.json !== false && e instanceof ProviderError && /HTTP 4\d\d/.test(e.message) && /response_format|json/i.test(e.message)) {
      delete body.response_format;
      r = await request(c, '/chat/completions', body, opts.fetchImpl) as typeof r;
    } else throw e;
  }
  const content = r.choices?.[0]?.message?.content;
  if (typeof content !== 'string') throw new ProviderError(`${c.kind} answered without message content`);
  return { content, model: typeof r.model === 'string' ? r.model : model, ...(r.usage ? { usage: r.usage } : {}) };
}

/** Which local servers answer right now, with their models. Short timeouts; never throws. */
export async function probeLocal(opts: { timeoutMs?: number; fetchImpl?: typeof fetch; urls?: Partial<Record<'ollama' | 'lmstudio', string>> } = {}): Promise<{ provider: 'ollama' | 'lmstudio'; baseUrl: string; up: boolean; models: string[]; error?: string }[]> {
  const out = [];
  for (const k of ['ollama', 'lmstudio'] as const) {
    const baseUrl = opts.urls?.[k] ?? PRESETS[k].baseUrl;
    try {
      const models = await listModels({ kind: k, baseUrl, timeoutMs: opts.timeoutMs ?? 1500 }, opts.fetchImpl);
      out.push({ provider: k, baseUrl, up: true, models });
    } catch (e) { out.push({ provider: k, baseUrl, up: false, models: [], error: (e as Error).message }); }
  }
  return out;
}
