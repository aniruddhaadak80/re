// Analyzer for @revlens/core: capability triage for native binaries. Puts the triage card under
// report.meta.triage, adds each capability (with ATT&CK and MBC ids and evidence offsets) to
// report.capabilities, and raises one finding when the capability profile looks like malware.
import type { Analyzer, Evidence } from '@revlens/core';
import { Program } from '../analysis/program.js';
import { programsByBytes } from '../analyzer.js';
import { triage } from './index.js';

const NATIVE = new Set(['elf', 'pe', 'dotnet', 'macho', 'macho-fat']);

export const triageAnalyzer: Analyzer = {
  id: 'triage',
  title: 'Capability triage',
  description: 'capa style capability rules over instructions, basic blocks, functions and the file, mapped to MITRE ATT&CK and MBC with evidence addresses.',
  applies: (ctx) => NATIVE.has(ctx.format) && ctx.bytes.length <= 128 * 1024 * 1024,
  async run(ctx) {
    let program = programsByBytes.get(ctx.bytes);
    if (!program) {
      try { program = await Program.open(ctx.bytes, { discoveryMs: 2500 }); } catch { program = undefined; }
    }
    const r = await triage(ctx.bytes, { name: ctx.name, program, budgetMs: 6000, maxMatches: 4, maxEvidence: 4 });
    ctx.report.meta.triage = r;
    for (const c of r.capabilities) {
      const evidence: Evidence[] = [];
      for (const m of c.matches) for (const e of m.evidence) {
        if (evidence.length >= 4) break;
        evidence.push({ offset: e.offset, snippet: `${e.feature} @${e.addr}${m.function ? ` in ${m.function}` : ''}` });
      }
      ctx.report.capabilities.push({
        name: c.name, namespace: c.namespace, attack: c.attack[0]?.id, techniques: c.attack.map((a) => a.id), mbc: c.mbc.map((m) => m.id),
        scope: c.scope, origin: 'triage', evidence,
      });
    }
    const ids = [...new Set(r.capabilities.flatMap((c) => c.attack.map((a) => a.id)))];
    if (ids.length) ctx.report.meta.attack = [...new Set([...((ctx.report.meta.attack as string[] | undefined) ?? []), ...ids])];
    if (r.summary.profile === 'suspicious') {
      const flagged = r.capabilities.filter((c) => /^(anti-analysis\/(anti-debugging|anti-vm|obfuscation|packer)|persistence|collection\/(keylog|credentials)|communication\/c2|impact|host-interaction\/process\/(inject|memory\/rwx)|linking\/runtime-linking\/peb-walk|executable\/pe\/embedded)/.test(c.namespace ?? ''));
      ctx.report.findings.push({
        id: 'triage.profile', analyzer: 'triage', title: 'Capability profile typical of malware', severity: 'medium',
        detail: `${r.summary.profileReason} Capabilities: ${flagged.map((c) => c.name).join(', ')}.`,
        evidence: flagged.slice(0, 8).map((c) => ({ offset: c.matches[0]?.offset ?? c.matches[0]?.evidence[0]?.offset, snippet: `${c.name}${c.matches[0]?.addr ? ` @${c.matches[0].addr}` : ''}` })),
        tags: ['triage', 'behavior'], attack: [...new Set(flagged.flatMap((c) => c.attack.map((a) => a.id)))],
      });
    }
  },
};
