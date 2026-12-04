import { useMemo, useState } from 'react';
import { Download, Loader2, Play, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { TriageCapability, TriageResult } from '@revlens/disasm';
import { AttackBadge, Empty } from '../../components/ui';
import { toolInWorker } from '../../lib/engine';
import { cx, download } from '../../lib/util';
import { EvidenceRow, Stat, type TabProps } from './shared';

const TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion',
  'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];

const PROFILE: Record<TriageResult['summary']['profile'], { label: string; cls: string; icon: JSX.Element }> = {
  quiet: { label: 'Quiet', cls: 'border-line bg-surface2 text-muted', icon: <ShieldQuestion size={15} /> },
  common: { label: 'Common capabilities', cls: 'border-teal/40 bg-teal/10 text-teal-700 dark:text-teal-300', icon: <ShieldCheck size={15} /> },
  notable: { label: 'Notable capabilities', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300', icon: <ShieldAlert size={15} /> },
  suspicious: { label: 'Malware-like profile', cls: 'border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300', icon: <ShieldAlert size={15} /> },
};

const EXAMPLE_RULE = `rule:
  meta:
    name: reference my product name
    namespace: custom/strings
    scopes: {static: function}
    att&ck: ['Discovery::System Information Discovery [T1082]']
  features:
    - or:
      - substring: RevLens
      - api: GetComputerName`;

const mbcUrl = (id: string) => `https://github.com/MBCProject/mbc-markdown/search?q=${encodeURIComponent(id)}`;

function MbcChip({ id, text }: { id: string; text: string }) {
  return (
    <a href={mbcUrl(id)} target="_blank" rel="noreferrer" title={`Malware Behavior Catalog: ${text}`}
      className="inline-flex items-center rounded-md border border-violet-500/40 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[11px] text-violet-700 transition hover:bg-violet-500/20 dark:text-violet-300">
      MBC {id}
    </a>
  );
}

function CapabilityCard({ c, jump }: { c: TriageCapability; jump: TabProps['jump'] }) {
  return (
    <li className="rounded-xl border border-line/80 bg-surface2/40 p-3" data-testid="triage-capability">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{c.name}</span>
        <span className="chip">{c.scope}</span>
        {c.count > 1 && <span className="text-xs text-muted">{c.count} matches</span>}
        {c.source !== 'revlens' && <span className="chip">{c.source}</span>}
      </div>
      {c.namespace && <p className="mt-0.5 font-mono text-[11px] text-muted">{c.namespace}</p>}
      {c.description && <p className="mt-1 text-sm text-muted">{c.description}</p>}
      {(c.attack.length > 0 || c.mbc.length > 0) && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {c.attack.map((a) => <AttackBadge key={a.id} id={a.id} />)}
          {c.mbc.map((m) => <MbcChip key={m.id} id={m.id} text={m.text} />)}
        </div>
      )}
      <div className="mt-2 space-y-2">
        {c.matches.slice(0, 4).map((m, i) => (
          <div key={i}>
            <p className="text-xs text-muted">
              {m.scope === 'file' ? 'file' : <>{m.scope} <span className="font-mono text-fg">{m.addr}</span>{m.function && <> in <span className="font-mono text-fg">{m.function}</span></>}</>}
            </p>
            <div className="mt-1 space-y-1">
              {m.evidence.slice(0, 4).map((e, j) => <EvidenceRow key={j} e={{ offset: e.offset, snippet: `${e.feature} @${e.addr}` }} jump={jump} />)}
            </div>
          </div>
        ))}
      </div>
    </li>
  );
}

export function Triage({ file, report, jump }: TabProps) {
  const initial = report.meta.triage as TriageResult | undefined;
  const [result, setResult] = useState<TriageResult | undefined>(initial);
  const [rules, setRules] = useState('');
  const [busy, setBusy] = useState<'' | 'run' | 'sarif'>('');
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');

  const groups = useMemo(() => {
    const g = new Map<string, TriageCapability[]>();
    const f = filter.trim().toLowerCase();
    for (const c of result?.capabilities ?? []) {
      if (f && ![c.name, c.namespace ?? '', ...c.attack.map((a) => a.id), ...c.mbc.map((m) => m.id)].some((s) => s.toLowerCase().includes(f))) continue;
      const k = (c.namespace ?? 'other').split('/')[0]!;
      g.set(k, [...(g.get(k) ?? []), c]);
    }
    return [...g];
  }, [result, filter]);

  const run = async (format?: 'sarif') => {
    setBusy(format ?? 'run');
    setError(null);
    try {
      const args: Record<string, unknown> = { budgetMs: 30000 };
      if (rules.trim()) args.rules = rules;
      if (format) args.format = format;
      const { result: r } = await toolInWorker<TriageResult | Record<string, unknown>>(file.id, 'disasm_triage', args);
      if (format === 'sarif') download(`${file.name}.triage.sarif`, r, 'application/sarif+json');
      else setResult(r as TriageResult);
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(''); }
  };

  if (!result) {
    return <Empty title="Capability triage runs on native code" icon={<ShieldQuestion size={28} />}>Open an ELF, PE or Mach-O file to see its capabilities mapped to MITRE ATT&amp;CK and MBC. The Capabilities tab still lists what imports and strings reveal for this file.</Empty>;
  }
  const prof = PROFILE[result.summary.profile];
  const covered = new Set(result.attack.map((t) => t.tactic));
  return (
    <div className="space-y-4" data-testid="triage">
      <div className="card p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs font-semibold uppercase tracking-[0.18em] text-ink">Triage card</p>
            <div className={cx('mt-2 inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-sm font-medium', prof.cls)} data-testid="triage-profile" data-profile={result.summary.profile}>{prof.icon}{prof.label}</div>
            <p className="mt-2 max-w-2xl text-sm text-muted">{result.summary.profileReason}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn-ghost btn-sm" onClick={() => download(`${file.name}.triage.json`, result)}><Download size={13} />JSON</button>
            <button type="button" className="btn-ghost btn-sm" onClick={() => void run('sarif')} disabled={!!busy} data-testid="triage-sarif">
              {busy === 'sarif' ? <Loader2 size={13} className="animate-spin" /> : <Download size={13} />}SARIF
            </button>
          </div>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Stat label="Capabilities" value={<span data-testid="triage-count">{result.summary.capabilities}</span>} />
          <Stat label="ATT&CK techniques" value={result.summary.techniques} sub={`${result.summary.tactics.length} tactics`} />
          <Stat label="MBC behaviors" value={result.summary.mbcBehaviors} />
          <Stat label="Functions" value={`${result.stats.functionsAnalyzed} / ${result.stats.functionsTotal}`} sub={result.stats.complete ? `${result.stats.rules} rules, ${result.stats.ms} ms` : 'partial pass, run again for all'} />
        </div>
        {result.notes.length > 0 && <ul className="mt-3 space-y-1 text-xs text-muted">{result.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
      </div>

      <div className="card p-4">
        <p className="font-semibold">MITRE ATT&amp;CK</p>
        <div className="mt-3 flex flex-wrap gap-1.5" aria-label="Tactics covered">
          {TACTICS.map((t) => <span key={t} className={cx('rounded-md border px-2 py-0.5 text-[11px]', covered.has(t) ? 'border-accent/60 bg-accent/15 text-fg' : 'border-line text-muted/70')}>{t}</span>)}
        </div>
        {result.attack.length ? (
          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" data-testid="triage-attack">
            {result.attack.map((t) => (
              <div key={t.tactic} className="rounded-xl border border-line bg-surface2/50 p-3">
                <p className="text-sm font-semibold">{t.tactic}</p>
                <ul className="mt-2 space-y-2">
                  {t.techniques.map((x) => (
                    <li key={x.id}>
                      <div className="flex flex-wrap items-center gap-1.5"><AttackBadge id={x.id} /><span className="text-xs">{x.name}</span></div>
                      <p className="mt-0.5 text-[11px] text-muted">{x.capabilities.join(', ')}</p>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        ) : <p className="mt-3 text-sm text-muted">No capability mapped to an ATT&amp;CK technique.</p>}
        {result.mbc.length > 0 && (
          <>
            <p className="mt-5 font-semibold">Malware Behavior Catalog</p>
            <ul className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2" data-testid="triage-mbc">
              {result.mbc.map((o) => (
                <li key={o.objective} className="text-sm"><span className="font-medium">{o.objective}</span>: <span className="inline-flex flex-wrap gap-1.5 align-middle">{o.behaviors.map((b) => <MbcChip key={b.id} id={b.id} text={`${o.objective} :: ${b.name}`} />)}</span> <span className="text-xs text-muted">{o.behaviors.map((b) => b.name).join(', ')}</span></li>
              ))}
            </ul>
          </>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <input className="input max-w-sm" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name, namespace, T or MBC id" aria-label="Filter capabilities" data-testid="triage-filter" />
        <p className="text-xs text-muted">Click an offset to see the bytes in the hex view.</p>
      </div>
      {groups.length ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {groups.map(([ns, list]) => (
            <div key={ns} className="card p-4">
              <p className="mb-3 font-semibold">{ns} <span className="font-normal text-muted">{list.length}</span></p>
              <ul className="space-y-3">{list.map((c) => <CapabilityCard key={c.name} c={c} jump={jump} />)}</ul>
            </div>
          ))}
        </div>
      ) : <Empty title={result.capabilities.length ? 'No capability matches the filter' : 'No capability rule matched'} icon={<ShieldCheck size={28} />} />}

      <details className="card p-4">
        <summary className="cursor-pointer font-semibold">Run with your own rules (capa format YAML)</summary>
        <p className="mt-2 text-sm text-muted">Rules use the capa rule format: api, string, substring, bytes, number, offset, mnemonic, characteristic, section, import, export and match features, with and, or, not, optional, N or more and count. Your rules run with the built in pack in this tab, in your browser. Separate rules with a line of three dashes.</p>
        <textarea value={rules} onChange={(e) => setRules(e.target.value)} placeholder={EXAMPLE_RULE} spellCheck={false} aria-label="Custom capability rules"
          className="mt-3 h-56 w-full resize-y rounded-xl border border-line bg-surface2/50 p-3 font-mono text-[12px] leading-5 outline-none focus:border-accent/60" data-testid="triage-rules" />
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <button type="button" className="btn-primary btn-sm" onClick={() => void run()} disabled={!!busy} data-testid="triage-run">
            {busy === 'run' ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}Run triage
          </button>
          {!rules && <button type="button" className="btn-ghost btn-sm" onClick={() => setRules(EXAMPLE_RULE)}>Insert an example</button>}
        </div>
        {error && <p className="mt-2 text-sm text-red-600 dark:text-red-300" data-testid="triage-error">{error}</p>}
        {result.ruleErrors.length > 0 && (
          <ul className="mt-2 space-y-1 text-sm text-red-600 dark:text-red-300" data-testid="triage-rule-errors">
            {result.ruleErrors.slice(0, 10).map((e, i) => <li key={i}>{e.rule}: {e.message}</li>)}
          </ul>
        )}
      </details>
    </div>
  );
}
