// In-browser language model for "explain this function", on WebGPU through WebLLM (Apache-2.0).
// Opt in only: nothing is downloaded until the person presses the download button. Weights come
// from Hugging Face and the compiled model library from the WebLLM model-lib repository, are kept
// in the browser's Cache Storage, and run on this device. The file being analysed never leaves
// the page; only the evidence facts go into the prompt, and the prompt stays local too.
import type { ChatMessage } from '@revlens/explain/answer';

export interface BrowserModel { id: string; label: string; license: string; downloadMB: number; note: string }

/**
 * Small instruction models with permissive licences, compiled for WebLLM. The f16 builds need the
 * shader-f16 GPU feature; GPUs without it get the f32 builds. Both have a 4096 token context, so
 * prompts are trimmed to fit (see PROMPT_CHARS).
 */
const MODELS = [
  { key: 'qwen-coder', f16: 'Qwen2.5-Coder-0.5B-Instruct-q4f16_1-MLC', f32: 'Qwen2.5-Coder-0.5B-Instruct-q4f32_1-MLC', label: 'Qwen2.5 Coder 0.5B', license: 'Apache-2.0', downloadMB: 300, note: 'Trained on code. Best default.' },
  { key: 'smollm2', f16: 'SmolLM2-360M-Instruct-q4f16_1-MLC', f32: 'SmolLM2-360M-Instruct-q4f32_1-MLC', label: 'SmolLM2 360M', license: 'Apache-2.0', downloadMB: 220, note: 'Smallest and fastest; weaker at code.' },
];
export function browserModels(f16: boolean): BrowserModel[] { return MODELS.map((m) => ({ id: f16 ? m.f16 : m.f32, label: m.label, license: m.license, downloadMB: f16 ? m.downloadMB : Math.round(m.downloadMB * 1.4), note: m.note })); }
export const BROWSER_MODELS: BrowserModel[] = [...browserModels(true), ...browserModels(false)];
/** Prompt budget in characters for a 4096 token context with room for the reply. */
export const PROMPT_CHARS = 9000;

export interface GpuStatus { ok: boolean; f16?: boolean; reason?: string }

/** Whether this browser can run a WebGPU model, with a plain reason when it cannot. */
export async function webgpuStatus(): Promise<GpuStatus> {
  const nav = (typeof navigator !== 'undefined' ? navigator : undefined) as (Navigator & { gpu?: { requestAdapter(): Promise<{ features: { has(f: string): boolean } } | null> } }) | undefined;
  if (!nav?.gpu) return { ok: false, reason: 'This browser has no WebGPU. Chrome or Edge 113+, or Safari 26+, can run the in-browser model.' };
  try {
    const adapter = await nav.gpu.requestAdapter();
    return adapter ? { ok: true, f16: adapter.features.has('shader-f16') } : { ok: false, reason: 'WebGPU is present but no GPU adapter is available (blocked or unsupported hardware).' };
  } catch (e) { return { ok: false, reason: `WebGPU failed: ${(e as Error).message}` }; }
}

type WebLLM = typeof import('@mlc-ai/web-llm');
interface Engine { chat: { completions: { create(req: Record<string, unknown>): Promise<{ choices: { message: { content: string | null } }[] }> } }; unload(): Promise<void> }

let lib: Promise<WebLLM> | null = null;
const loadLib = () => (lib ??= import('@mlc-ai/web-llm'));
let engine: { id: string; e: Promise<Engine> } | null = null;

export interface LoadProgress { progress: number; text: string }

/** Download (or open from cache) and start a model in a dedicated worker. */
export async function loadBrowserModel(id: string, onProgress: (p: LoadProgress) => void): Promise<void> {
  if (!BROWSER_MODELS.some((m) => m.id === id)) throw new Error('unknown model');
  if (engine?.id === id) { await engine.e; return; }
  if (engine) { const old = engine.e; engine = null; void old.then((x) => x.unload()).catch(() => undefined); }
  const p = (async () => {
    const w = await loadLib();
    const worker = new Worker(new URL('./llm.worker.ts', import.meta.url), { type: 'module', name: 'revlens-llm' });
    return await w.CreateWebWorkerMLCEngine(worker, id, { initProgressCallback: (r: { progress: number; text: string }) => onProgress({ progress: r.progress, text: r.text }) }) as unknown as Engine;
  })();
  engine = { id, e: p };
  try { await p; } catch (e) { engine = null; throw e; }
}

/** One chat completion on the loaded model, asking for JSON. */
export async function browserChat(messages: ChatMessage[], maxTokens = 900): Promise<string> {
  if (!engine) throw new Error('load a model first');
  const e = await engine.e;
  const req = { messages, temperature: 0, max_tokens: maxTokens };
  let r;
  try { r = await e.chat.completions.create({ ...req, response_format: { type: 'json_object' } }); }
  catch { r = await e.chat.completions.create(req); }
  return r.choices[0]?.message.content ?? '';
}

/** Whether a model's files are already in Cache Storage (no download needed). */
export async function isModelCached(id: string): Promise<boolean> {
  try { return await (await loadLib()).hasModelInCache(id); } catch { return false; }
}

/** Remove a model's weights and library from Cache Storage. */
export async function deleteCachedModel(id: string): Promise<void> {
  if (engine?.id === id) { const old = engine.e; engine = null; await old.then((x) => x.unload()).catch(() => undefined); }
  await (await loadLib()).deleteModelAllInfoInCache(id);
}

export const loadedModel = (): string | null => engine?.id ?? null;
