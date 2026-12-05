import { Fragment, useMemo, useState } from 'react';
import { CheckCircle2, ChevronRight, Cpu, XCircle } from 'lucide-react';
import type { Severity } from '@revlens/core';
import { Empty, SeverityBadge } from '../../components/ui';
import { formatBytes, hex } from '../../lib/util';
import { SearchBox, type TabProps } from './shared';

interface FwNode { label: string; kind: string; offset?: number; size?: number; inner?: { offset: number; container: number }; detail?: string; status?: 'ok' | 'bad' | 'unknown'; props?: Record<string, unknown>; children?: FwNode[] }
interface FwPack { format: string; summary: string; nodes: number; shown: number; truncated: boolean; problems: { message: string; offset?: number; severity: Severity }[]; root: FwNode; error?: string }

/** The firmware pack result the extras analyzer stored on the report, if any. */
export function firmwarePackOf(meta: Record<string, unknown>): FwPack | undefined {
  const x = (meta.extras as Record<string, unknown> | undefined)?.firmwarePack as FwPack | undefined;
  return x && x.root ? x : undefined;
}

function matches(n: FwNode, q: string): boolean {
  if (!q) return true;
  const s = `${n.label} ${n.kind} ${n.detail ?? ''}`.toLowerCase();
  return s.includes(q) || (n.children ?? []).some((c) => matches(c, q));
}

function StatusIcon({ s }: { s?: FwNode['status'] }) {
  if (s === 'ok') return <CheckCircle2 size={13} className="shrink-0 text-teal" aria-label="check passed" />;
  if (s === 'bad') return <XCircle size={13} className="shrink-0 text-red-500" aria-label="check failed" />;
  return null;
}

function Node({ n, depth, q, jump, path }: { n: FwNode; depth: number; q: string; jump: TabProps['jump']; path: string }) {
  const kids = (n.children ?? []).filter((c) => matches(c, q));
  const [open, setOpen] = useState(depth < 2);
  const isOpen = open || (q !== '' && kids.length > 0);
  const hidden = typeof n.props?.hiddenChildren === 'number' ? n.props.hiddenChildren : 0;
  const props = Object.entries(n.props ?? {}).filter(([k, v]) => k !== 'hiddenChildren' && v !== null && v !== '');
  return (
    <li role="treeitem" aria-expanded={kids.length ? isOpen : undefined} aria-level={depth + 1} aria-selected={false} data-testid="fw-node" data-kind={n.kind}>
      <div className="flex min-w-0 items-start gap-1.5 rounded-lg px-1.5 py-1 text-sm hover:bg-surface2" style={{ paddingLeft: 6 + depth * 14 }}>
        {kids.length ? (
          <button type="button" className="mt-0.5 shrink-0 rounded text-muted hover:text-fg" onClick={() => setOpen(!isOpen)} aria-label={`${isOpen ? 'Collapse' : 'Expand'} ${n.label}`}>
            <ChevronRight size={14} className={`transition ${isOpen ? 'rotate-90' : ''}`} />
          </button>
        ) : <span className="w-[14px] shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
            <StatusIcon s={n.status} />
            <span className="min-w-0 break-all font-mono text-xs font-semibold">{n.label}</span>
            {n.offset !== undefined && (
              <button type="button" onClick={() => jump(n.offset!, Math.max(1, Math.min(n.size ?? 16, 4096)))} className="rounded bg-accent/15 px-1.5 py-0.5 font-mono text-[11px] text-ink transition hover:bg-accent/30" title="Show in hex view" data-testid="fw-offset">
                {hex(n.offset, 6)}
              </button>
            )}
            {n.inner && <span className="rounded bg-surface px-1.5 py-0.5 font-mono text-[11px] text-muted" title="Offset inside decompressed data">+{hex(n.inner.offset, 4)} in {hex(n.inner.container, 6)}</span>}
            {n.size !== undefined && <span className="font-mono text-[11px] text-muted">{formatBytes(n.size)}</span>}
          </div>
          {n.detail && <p className="break-words text-xs text-muted">{n.detail}</p>}
          {props.length > 0 && isOpen && (
            <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px]">
              {props.slice(0, 24).map(([k, v]) => (<Fragment key={k}><dt className="text-muted">{k}</dt><dd className="min-w-0 break-all font-mono">{String(v)}</dd></Fragment>))}
            </dl>
          )}
        </div>
      </div>
      {kids.length > 0 && isOpen && (
        <ul role="group">
          {kids.map((c, i) => <Node key={`${path}.${i}`} n={c} depth={depth + 1} q={q} jump={jump} path={`${path}.${i}`} />)}
          {hidden > 0 && <li className="px-2 py-1 text-xs text-muted" style={{ paddingLeft: 26 + depth * 14 }}>{hidden} more not shown here; run revlens x-firmware-tree for the full tree</li>}
        </ul>
      )}
    </li>
  );
}

export function Firmware({ report, jump }: TabProps) {
  const fw = firmwarePackOf(report.meta as Record<string, unknown>);
  const [query, setQuery] = useState('');
  const q = query.trim().toLowerCase();
  const root = useMemo(() => fw?.root, [fw]);
  if (!fw || !root) return <Empty title="No firmware structures" icon={<Cpu size={28} />}>Android boot, vendor_boot, DTBO, vbmeta and OTA payloads, UEFI images and NVRAM, Apple Image4, Qualcomm signed ELF and UBI images open here as a tree, unpacked in your browser.</Empty>;
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.6fr_1fr]">
      <div className="card min-w-0 p-3" data-testid="firmware-tree">
        <div className="flex flex-wrap items-center justify-between gap-2 px-1 pb-2">
          <p className="text-sm font-semibold">{fw.summary}</p>
          <SearchBox value={query} onChange={setQuery} placeholder="Filter nodes" testId="fw-filter" />
        </div>
        <p className="px-1 pb-2 text-xs text-muted">{fw.nodes.toLocaleString()} structures{fw.shown < fw.nodes ? `, ${fw.shown.toLocaleString()} shown` : ''}{fw.truncated ? ', cut short by a size cap' : ''}. Offsets open the hex view.</p>
        <ul role="tree" aria-label="Firmware structure" className="overflow-x-auto">
          <Node n={root} depth={0} q={q} jump={jump} path="r" />
        </ul>
      </div>
      <div className="card h-fit p-4" data-testid="firmware-problems">
        <p className="mb-2 text-sm font-semibold">Checks</p>
        {fw.problems.length === 0 ? <p className="text-sm text-muted">Every digest, CRC and signature that could be checked passed.</p> : (
          <ul className="space-y-2">
            {fw.problems.map((p, i) => (
              <li key={i} className="flex min-w-0 items-start gap-2 text-sm">
                <SeverityBadge s={p.severity} />
                <span className="min-w-0 break-words">{p.message}{p.offset !== undefined && <button type="button" className="ml-1 font-mono text-xs text-ink hover:underline" onClick={() => jump(p.offset!)}>{hex(p.offset, 6)}</button>}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
