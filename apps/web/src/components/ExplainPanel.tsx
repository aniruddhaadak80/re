// "Explain this function" with evidence: the evidence-only explainer (always available), an
// in-browser WebGPU model (opt in, downloaded once and cached), or a model server on this
// machine (Ollama, LM Studio). Whatever writes the explanation, the worker re-checks every
// citation against the bytes and the page shows which statements hold up.
import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Cpu, Download, HelpCircle, Loader2, Server, Sparkles, Trash2, XCircle } from 'lucide-react';
import type { Verification, NamesDoc } from '@revlens/explain/verify';
import type { ChatMessage } from '@revlens/explain/answer';
import { chat, providerFrom } from '@revlens/explain/provider';
import { toolInWorker } from '../lib/engine';
import { browserModels, browserChat, PROMPT_CHARS, deleteCachedModel, isModelCached, loadBrowserModel, loadedModel, webgpuStatus, type GpuStatus } from '../lib/llm';
import { cx } from '../lib/util';
import { CopyButton } from './ui';

type Mode = 'evidence' | 'browser' | 'local';
interface Result { verification: Verification; names: NamesDoc; raw?: string; engine: string }

const VERDICT = {
  supported: { icon: CheckCircle2, label: 'Supported', cls: 'border-teal/60 bg-teal/10 text-teal-700 dark:text-teal-300' },
  partial: { icon: HelpCircle, label: 'Partly supported', cls: 'border-accent/60 bg-accent/10 text-ink' },
  unsupported: { icon: XCircle, label: 'Unsupported', cls: 'border-red-500/50 bg-red-500/10 text-red-600 dark:text-red-300' },
} as const;

function download(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.rel = 'noopener';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function markdown(v: Verification): string {
  const L = [`## ${v.function ? `${v.function.name} at ${v.function.addr}` : v.file.name ?? 'file'}`, '', v.summary?.text ?? '', '', `${v.score.supported}/${v.score.statements} statements supported by byte evidence (sha256 ${v.file.sha256}).`, ''];
  for (const s of v.statements) L.push(`- ${s.verdict === 'supported' ? '[x]' : '[ ]'} ${s.text} (${s.cites.join(', ') || 'no citation'})${s.verdict === 'supported' ? '' : ` -- ${s.verdict}`}`);
  return L.join('\n');
}

export function ExplainPanel({ fileId, fn, fileName }: { fileId: string; fn: { addr: string; name: string }; fileName?: string }) {
  const [mode, setMode] = useState<Mode>('evidence');
  const [gpu, setGpu] = useState<GpuStatus | null>(null);
  const [model, setModel] = useState('');
  const [cached, setCached] = useState<Record<string, boolean>>({});
  const [consent, setConsent] = useState(false);
  const [progress, setProgress] = useState<{ progress: number; text: string } | null>(null);
  const [localUrl, setLocalUrl] = useState('http://127.0.0.1:11434/v1');
  const [localModel, setLocalModel] = useState('');
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [res, setRes] = useState<Result | null>(null);

  useEffect(() => { setRes(null); setErr(''); }, [fileId, fn.addr]);
  useEffect(() => {
    if (mode !== 'browser' || gpu) return;
    void webgpuStatus().then((g) => {
      setGpu(g);
      if (!g.ok) return;
      const list = browserModels(!!g.f16);
      setModel(list[0]!.id);
      void Promise.all(list.map(async (m) => [m.id, await isModelCached(m.id)] as const)).then((xs) => setCached(Object.fromEntries(xs)));
    });
  }, [mode, gpu]);

  const verify = async (answer: string, engine: string): Promise<void> => {
    setBusy('Checking every citation against the bytes');
    const v = await toolInWorker<{ verification: Verification; names: NamesDoc }>(fileId, 'explain_verify', { function: fn.addr, answer, model: engine });
    setRes({ ...v.result, raw: answer, engine });
  };

  const run = async () => {
    setErr(''); setRes(null);
    try {
      if (mode === 'evidence') {
        setBusy('Explaining from the evidence');
        const r = await toolInWorker<{ verification: Verification; names: NamesDoc }>(fileId, 'explain_function', { function: fn.addr, evidenceOnly: true });
        setRes({ ...r.result, engine: 'evidence-only' });
        return;
      }
      setBusy('Building the evidence pack');
      const ev = await toolInWorker<{ messages: ChatMessage[] }>(fileId, 'explain_evidence', { function: fn.addr, ...(mode === 'browser' ? { maxPromptChars: PROMPT_CHARS } : {}) });
      if (mode === 'browser') {
        if (!gpu?.ok || !model) throw new Error(gpu?.reason ?? 'WebGPU is not available');
        if (loadedModel() !== model) {
          if (!cached[model] && !consent) throw new Error('Tick the box to allow the one-time model download first.');
          setBusy('Starting the model');
          await loadBrowserModel(model, setProgress);
          setCached((c) => ({ ...c, [model]: true }));
          setProgress(null);
        }
        setBusy('The model is writing (on your GPU)');
        await verify(await browserChat(ev.result.messages), model);
      } else {
        const cfg = providerFrom({ baseUrl: localUrl.trim(), model: localModel.trim() || undefined, timeoutMs: 300_000 });
        setBusy(`Asking the model at ${cfg.baseUrl}`);
        const r = await chat(cfg, ev.result.messages);
        await verify(r.content, r.model);
      }
    } catch (e) { setErr((e as Error).message); setProgress(null); } finally { setBusy(''); }
  };

  const modeBtn = (id: Mode, label: string, Icon: typeof Cpu) => (
    <button key={id} type="button" role="tab" aria-selected={mode === id} data-testid={`explain-mode-${id}`} onClick={() => setMode(id)}
      className={cx('inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-sm transition', mode === id ? 'border-accent/70 bg-accent/10 text-ink' : 'border-line text-muted hover:text-fg')}><Icon size={14} />{label}</button>
  );
  const v = res?.verification;
  const accepted = v?.renames.filter((r) => r.accepted) ?? [];
  const models = browserModels(!!gpu?.f16);
  const sel = models.find((m) => m.id === model) ?? models[0]!;

  return (
    <div className="card p-4" data-testid="explain-panel">
      <p className="mb-1 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-widest text-ink"><Sparkles size={13} />Explain with evidence</p>
      <p className="mb-3 text-xs text-muted">Every statement must cite RevLens facts (addresses, offsets, strings, imports). The checker re-reads the bytes and flags anything it cannot back. Your file never leaves this page.</p>
      <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Explanation engine">
        {modeBtn('evidence', 'Evidence only', CheckCircle2)}
        {modeBtn('browser', 'In-browser model', Cpu)}
        {modeBtn('local', 'Local server', Server)}
      </div>

      {mode === 'browser' && (
        <div className="mt-3 space-y-2 text-xs" data-testid="explain-browser">
          {!gpu && <p className="flex items-center gap-2 text-muted"><Loader2 size={13} className="animate-spin" />Checking WebGPU</p>}
          {gpu && !gpu.ok && <p className="flex items-start gap-2 text-muted" data-testid="webgpu-missing"><AlertTriangle size={14} className="mt-0.5 shrink-0 text-gold" /><span>{gpu.reason} Use Evidence only, or a local server.</span></p>}
          {gpu?.ok && (
            <>
              <label className="block"><span className="text-muted">Model</span>
                <select className="input mt-1" value={model} onChange={(e) => setModel(e.target.value)} aria-label="In-browser model">
                  {models.map((m) => <option key={m.id} value={m.id}>{m.label} ({m.license}, about {m.downloadMB} MB{cached[m.id] ? ', cached' : ''})</option>)}
                </select>
              </label>
              <p className="text-muted">{sel.note}</p>
              {!cached[model] && (
                <label className="flex items-start gap-2"><input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} data-testid="explain-consent" className="mt-0.5" />
                  <span>Download about {sel.downloadMB} MB once from Hugging Face and the WebLLM model library on GitHub, and keep it in this browser. Only the model is downloaded; nothing about your file is sent.</span></label>
              )}
              {cached[model] && <button type="button" className="btn-ghost btn-sm" onClick={() => void deleteCachedModel(model).then(() => setCached((c) => ({ ...c, [model]: false })))}><Trash2 size={12} />Remove cached model</button>}
            </>
          )}
        </div>
      )}
      {mode === 'local' && (
        <div className="mt-3 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2" data-testid="explain-local">
          <label className="block"><span className="text-muted">Server (OpenAI compatible, on this machine)</span><input className="input mt-1 font-mono" value={localUrl} onChange={(e) => setLocalUrl(e.target.value)} data-testid="explain-local-url" aria-label="Local server URL" /></label>
          <label className="block"><span className="text-muted">Model (blank: first listed)</span><input className="input mt-1 font-mono" value={localModel} onChange={(e) => setLocalModel(e.target.value)} placeholder="qwen2.5-coder:1.5b" data-testid="explain-local-model" aria-label="Local model" /></label>
          <p className="text-muted sm:col-span-2">Ollama: start it with OLLAMA_ORIGINS set to this site. LM Studio: turn on CORS in the server tab. Only localhost addresses are allowed here.</p>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button type="button" className="btn-primary btn-sm" onClick={() => void run()} disabled={!!busy} data-testid="explain-run"><Sparkles size={13} />Explain {fn.name}</button>
        {busy && <span className="flex items-center gap-2 text-xs text-muted" role="status"><Loader2 size={13} className="animate-spin text-ink" />{busy}</span>}
      </div>
      {progress && (
        <div className="mt-2" data-testid="explain-progress">
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface2" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress.progress * 100)} aria-label="Model download">
            <div className="h-full bg-accent transition-all" style={{ width: `${Math.round(progress.progress * 100)}%` }} />
          </div>
          <p className="mt-1 break-all text-xs text-muted">{progress.text}</p>
        </div>
      )}
      {err && <p className="mt-3 text-sm text-red-500" role="alert" data-testid="explain-error">{err}</p>}

      {v && res && (
        <div className="mt-4 space-y-3" data-testid="explain-result">
          <p className="text-sm" data-testid="explain-score"><span className="font-semibold">{v.score.supported} of {v.score.statements}</span> statements supported by byte evidence{v.score.partial ? `, ${v.score.partial} partly` : ''}{v.score.unsupported ? `, ${v.score.unsupported} unsupported` : ''}. <span className="text-muted">Written by {res.engine}; {v.score.factsChecked} facts re-checked.</span></p>
          {v.summary && <p className="text-sm text-fg">{v.summary.text}</p>}
          <ul className="space-y-2">
            {v.statements.map((s, i) => {
              const V = VERDICT[s.verdict];
              return (
                <li key={i} className="rounded-xl border border-line p-3 text-sm" data-testid="explain-statement" data-verdict={s.verdict}>
                  <div className="flex flex-wrap items-start gap-2">
                    <span className={cx('inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-xs', V.cls)}><V.icon size={12} />{V.label}</span>
                    <span className="min-w-0 flex-1 break-words">{s.text}</span>
                  </div>
                  {s.evidence.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {s.evidence.map((e) => <span key={e.id} className={cx('chip font-mono', e.ok === false && 'border-red-500/60 text-red-500')} title={`${e.text ?? ''}\n${e.reason}`}>{e.id}{e.addr ? ` ${e.addr}` : e.offset !== undefined ? ` @${e.offset.toString(16)}` : ''}</span>)}
                    </div>
                  )}
                  {s.issues.length > 0 && <ul className="mt-2 space-y-0.5 text-xs text-muted">{s.issues.slice(0, 4).map((x, k) => <li key={k} className={x.severity === 'error' ? 'text-red-500' : ''}>{x.severity === 'error' ? 'Problem' : 'Note'}: {x.detail}</li>)}</ul>}
                </li>
              );
            })}
          </ul>
          {v.renames.length > 0 && (
            <div className="text-xs" data-testid="explain-renames">
              <p className="mb-1 font-semibold uppercase tracking-widest text-ink">Rename suggestions</p>
              <ul className="space-y-1 font-mono">
                {v.renames.map((r, i) => <li key={i} className={r.accepted ? '' : 'text-muted line-through'}>{r.address} {r.currentName ?? '?'} {'->'} {r.name}{r.accepted ? '' : ` (${r.issues.filter((x) => x.severity === 'error').map((x) => x.detail).join('; ')})`}</li>)}
              </ul>
            </div>
          )}
          {v.unknowns.length > 0 && <div className="text-xs text-muted"><p className="mb-1 font-semibold uppercase tracking-widest text-ink">Unknowns</p><ul className="list-disc pl-5">{v.unknowns.map((u, i) => <li key={i}>{u}</li>)}</ul></div>}
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-ghost btn-sm" data-testid="explain-names-download" disabled={!accepted.length && !res.names.comments.length}
              onClick={() => download(`${(fileName ?? 'binary').replace(/[^\w.-]+/g, '_')}.names.json`, JSON.stringify(res.names, null, 1))}><Download size={12} />Names file for Ghidra, IDA, radare2 ({accepted.length} renames)</button>
            <CopyButton text={markdown(v)} label="Copy as Markdown" />
          </div>
        </div>
      )}
    </div>
  );
}
