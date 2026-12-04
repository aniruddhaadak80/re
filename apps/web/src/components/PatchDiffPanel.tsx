// Security patch diff of two native builds, run in the analysis worker. Everything is rendered as
// text nodes (no HTML from the files), and the side by side table scrolls on small screens.
import { useEffect, useState } from 'react';
import { AlertTriangle, Download, Loader2, ShieldCheck, ShieldAlert } from 'lucide-react';
import { patchDiffToHTML, patchDiffToMarkdown, patchDiffToSARIF, type PatchDiffReport, type PatchRow, type RankedFunction } from '@revlens/core';
import { forgetInWorker, loadInWorker, newId, toolInWorker } from '../lib/engine';
import { cx, download } from '../lib/util';

const SEV_CLASS: Record<string, string> = {
  high: 'bg-orange-500/15 text-orange-700 dark:text-orange-300',
  medium: 'bg-accent/15 text-ink',
  low: 'bg-teal/15 text-teal-700 dark:text-teal-300',
  info: 'bg-surface2 text-muted',
};

function Rows({ rows, label }: { rows: PatchRow[]; label: string }) {
  return (
    <div className="overflow-x-auto rounded-xl border border-line" tabIndex={0} role="region" aria-label={label}>
      <table className="w-full border-collapse font-mono text-[12px] leading-5" data-testid="patch-rows">
        <thead><tr className="text-left text-muted"><th scope="col" className="px-2 py-1" colSpan={2}>Old</th><th scope="col" className="px-2 py-1" colSpan={2}>New</th></tr></thead>
        <tbody>
          {rows.map((r, i) => r.op === '@@' ? (
            <tr key={i} className="bg-surface2/70 text-muted"><td colSpan={4} className="px-2 py-0.5 text-center">{r.a?.text ?? `${r.skipped ?? 0} unchanged lines`}</td></tr>
          ) : (
            <tr key={i}>
              <td className="whitespace-nowrap px-2 text-muted">{r.a?.addr ?? ''}</td>
              <td className={cx('whitespace-pre px-2', r.op === '-' || r.op === '~' ? 'bg-red-500/10' : '')}>{r.op === '-' || r.op === '~' ? <span className="sr-only">removed: </span> : null}{r.a?.text ?? ''}</td>
              <td className="whitespace-nowrap px-2 text-muted">{r.b?.addr ?? ''}</td>
              <td className={cx('whitespace-pre px-2', r.op === '+' || r.op === '~' ? 'bg-teal/10' : '')}>{r.op === '+' || r.op === '~' ? <span className="sr-only">added: </span> : null}{r.b?.text ?? ''}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FunctionDetail({ f }: { f: RankedFunction }) {
  const [view, setView] = useState<'asm' | 'pseudo'>('asm');
  useEffect(() => setView('asm'), [f.rank]);
  return (
    <div className="space-y-3" data-testid="patch-detail">
      <div className="flex flex-wrap items-baseline gap-2">
        <h3 className="text-lg font-semibold">{f.b.name}</h3>
        <span className={cx('rounded-md px-1.5 py-0.5 text-xs font-semibold', SEV_CLASS[f.severity])}>{f.severity} {f.score}</span>
        <span className="text-sm text-muted">{f.verdict}</span>
      </div>
      <p className="text-sm text-muted">Old {f.a.name} at <code>{f.a.addr}</code>, new at <code>{f.b.addr}</code>. Matched by {f.match.method}, confidence {f.match.confidence}. {f.stats.added} lines added, {f.stats.removed} removed.</p>
      <ul className="space-y-2 text-sm" data-testid="patch-signals">
        {f.signals.map((s, i) => (
          <li key={i} className="rounded-lg border border-line p-2">
            <p><b>{s.kind}</b> <span className="text-muted">(+{s.weight}, {s.direction})</span>: {s.detail}</p>
            {s.evidence.length ? <ul className="mt-1 space-y-0.5 font-mono text-xs text-muted">{s.evidence.map((e, k) => <li key={k} className="break-all">{e.side === 'a' ? 'old' : 'new'} {e.addr}: {e.text}</li>)}</ul> : null}
          </li>
        ))}
      </ul>
      <div className="flex gap-1.5" role="tablist" aria-label="Diff view">
        <button type="button" role="tab" aria-selected={view === 'asm'} className={cx('chip', view === 'asm' && 'border-accent text-fg')} onClick={() => setView('asm')}>Disassembly</button>
        <button type="button" role="tab" aria-selected={view === 'pseudo'} disabled={!f.pseudo} className={cx('chip', view === 'pseudo' && 'border-accent text-fg', !f.pseudo && 'opacity-50')} onClick={() => setView('pseudo')}>Pseudo code</button>
      </div>
      <Rows rows={view === 'pseudo' && f.pseudo ? f.pseudo : f.asm} label={`${view === 'pseudo' ? 'Pseudo code' : 'Disassembly'} diff of ${f.b.name}`} />
    </div>
  );
}

/** Run and show a patch diff for two loaded native files. */
export function PatchDiffPanel({ a, b }: { a: { name: string; bytes: Uint8Array }; b: { name: string; bytes: Uint8Array } }) {
  const [state, setState] = useState<{ status: 'idle' | 'running' | 'done' | 'error'; report?: PatchDiffReport; error?: string; ms?: number }>({ status: 'idle' });
  const [sel, setSel] = useState(0);
  useEffect(() => { setState({ status: 'idle' }); setSel(0); }, [a, b]);
  const run = async () => {
    setState({ status: 'running' });
    const ia = newId('pa'), ib = newId('pb');
    try {
      await loadInWorker(ia, a.bytes);
      await loadInWorker(ib, b.bytes);
      const { result, ms } = await toolInWorker<PatchDiffReport>(ia, 'patch_diff', { secondFileId: ib, nameA: a.name, nameB: b.name });
      setState({ status: 'done', report: result, ms });
      setSel(0);
    } catch (e) {
      setState({ status: 'error', error: (e as Error).message });
    } finally { forgetInWorker(ia); forgetInWorker(ib); }
  };
  const r = state.report;
  const ranked = r ? r.functions.filter((f) => f.score > 0) : [];
  const cur = ranked[sel];
  return (
    <section className="card space-y-4 p-5" aria-labelledby="patch-title" data-testid="patch-panel">
      <div className="flex flex-wrap items-center gap-3">
        <ShieldCheck size={18} className="text-ink" aria-hidden />
        <h2 id="patch-title" className="min-w-0 flex-1 font-semibold">Security patch diff</h2>
        <button type="button" className="btn-primary btn-sm" onClick={run} disabled={state.status === 'running'} data-testid="patch-run">
          {state.status === 'running' ? <><Loader2 size={14} className="animate-spin" aria-hidden /> Diffing</> : state.status === 'done' ? 'Run again' : 'Run patch diff'}
        </button>
      </div>
      <p className="text-sm text-muted">Pairs the functions of both builds, then ranks the changed ones by how likely the change is a security fix: new bounds checks before copies, changed allocation sizes, new error paths, dangerous calls removed, canaries and fortified calls, and hardening flags. Runs on your device.</p>
      {state.status === 'error' ? <p className="flex items-center gap-2 text-sm text-red-600 dark:text-red-300" role="alert"><AlertTriangle size={16} aria-hidden /> {state.error}</p> : null}
      {r ? (
        <div className="space-y-4" data-testid="patch-result">
          <p className="font-medium" data-testid="patch-summary">{r.summary}</p>
          <div className="flex flex-wrap gap-1.5 text-xs">
            <span className="chip">{r.totals.matched} matched</span><span className="chip">{r.totals.identical} identical</span><span className="chip">{r.totals.changed} changed</span>
            <span className="chip">{r.totals.high} high, {r.totals.medium} medium, {r.totals.low} low</span>{state.ms !== undefined ? <span className="chip">{state.ms} ms</span> : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-ghost btn-sm" onClick={() => download('revlens-patchdiff.json', r)}><Download size={14} aria-hidden /> JSON</button>
            <button type="button" className="btn-ghost btn-sm" onClick={() => download('revlens-patchdiff.md', patchDiffToMarkdown(r), 'text/markdown')}><Download size={14} aria-hidden /> Markdown</button>
            <button type="button" className="btn-ghost btn-sm" onClick={() => download('revlens-patchdiff.html', patchDiffToHTML(r), 'text/html')}><Download size={14} aria-hidden /> HTML</button>
            <button type="button" className="btn-ghost btn-sm" onClick={() => download('revlens-patchdiff.sarif', patchDiffToSARIF(r), 'application/sarif+json')}><Download size={14} aria-hidden /> SARIF</button>
          </div>
          {r.hardening.length ? (
            <div className="overflow-x-auto" data-testid="patch-hardening">
              <table className="w-full text-sm">
                <caption className="mb-1 text-left font-semibold">Hardening changes</caption>
                <thead><tr className="text-left text-muted"><th scope="col">Check</th><th scope="col">Old</th><th scope="col">New</th><th scope="col">Change</th></tr></thead>
                <tbody>{r.hardening.map((h) => <tr key={h.name} className="border-t border-line"><td className="py-1 pr-2">{h.name}</td><td className="pr-2">{h.before}</td><td className="pr-2">{h.after}</td><td className={h.direction === 'regressed' ? 'text-red-600 dark:text-red-300' : h.direction === 'improved' ? 'text-teal-700 dark:text-teal-300' : ''}>{h.direction}</td></tr>)}</tbody>
              </table>
            </div>
          ) : null}
          {r.imports.dangerousRemoved.length || r.imports.dangerousAdded.length ? (
            <p className="text-sm">{r.imports.dangerousRemoved.length ? <>Dangerous imports removed: <code>{r.imports.dangerousRemoved.join(', ')}</code>. </> : null}{r.imports.dangerousAdded.length ? <><ShieldAlert size={14} className="inline text-red-500" aria-hidden /> Dangerous imports added: <code>{r.imports.dangerousAdded.join(', ')}</code>.</> : null}</p>
          ) : null}
          {ranked.length ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)]">
              <ol className="max-h-[32rem] space-y-1 overflow-auto" aria-label="Changed functions by security relevance" data-testid="patch-ranked">
                {ranked.map((f, i) => (
                  <li key={f.rank}>
                    <button type="button" aria-current={i === sel ? 'true' : undefined} onClick={() => setSel(i)} className={cx('flex w-full min-w-0 items-center gap-2 rounded-lg border px-2 py-1.5 text-left text-sm', i === sel ? 'border-accent bg-accent/10' : 'border-line hover:border-accent/60')}>
                      <span className={cx('shrink-0 rounded px-1.5 font-mono text-xs', SEV_CLASS[f.severity])}>{f.score}</span>
                      <span className="min-w-0 flex-1 truncate font-mono">{f.b.name}</span>
                    </button>
                  </li>
                ))}
              </ol>
              {cur ? <FunctionDetail f={cur} /> : null}
            </div>
          ) : <p className="text-sm text-muted">No changed function carries a security signal.</p>}
          {r.notes.length ? <ul className="text-xs text-muted">{r.notes.map((n, i) => <li key={i}>{n}</li>)}</ul> : null}
        </div>
      ) : null}
    </section>
  );
}
