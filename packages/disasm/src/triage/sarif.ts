// SARIF 2.1.0 for triage results. No runtime imports, so the web page can use it without the disassembler.
import type { TriageCapability, TriageResult } from './index.js';

/** Namespaces whose capabilities malware leans on; used for the profile and SARIF levels. */
export const SUSPICIOUS_NS = ['host-interaction/process/inject', 'anti-analysis/anti-debugging', 'anti-analysis/anti-vm', 'anti-analysis/obfuscation', 'anti-analysis/packer', 'persistence', 'collection/keylog', 'collection/credentials', 'communication/c2', 'impact', 'linking/runtime-linking/peb-walk', 'host-interaction/process/memory/rwx', 'executable/pe/embedded'];

/** SARIF 2.1.0: one rule per capability, one result per match, with file offsets as byte regions. */
export function triageToSarif(r: TriageResult, uri = r.file.name ?? 'input.bin'): Record<string, unknown> {
  const level = (c: TriageCapability) => (SUSPICIOUS_NS.some((n) => c.namespace?.startsWith(n)) ? 'warning' : 'note');
  const ruleId = (c: TriageCapability) => `revlens.triage/${(c.namespace ?? 'other')}/${c.name.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase()}`;
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'RevLens triage', informationUri: 'https://github.com/aniruddhaadak80/re', version: '1.0.0',
          rules: r.capabilities.map((c) => ({
            id: ruleId(c), name: c.name, shortDescription: { text: c.name }, fullDescription: { text: c.description ?? c.name },
            properties: { namespace: c.namespace, scope: c.scope, tags: [...c.attack.map((a) => `attack:${a.id}`), ...c.mbc.map((m) => `mbc:${m.id}`)], attack: c.attack.map((a) => a.text), mbc: c.mbc.map((m) => m.text), source: c.source },
            helpUri: c.attack[0] ? `https://attack.mitre.org/techniques/${c.attack[0].id.replace('.', '/')}/` : undefined,
          })),
        },
      },
      artifacts: [{ location: { uri }, length: r.file.size, hashes: { 'sha-256': r.file.sha256 } }],
      results: r.capabilities.flatMap((c) => c.matches.map((m) => ({
        ruleId: ruleId(c), level: level(c),
        message: { text: `${c.name}${m.scope === 'file' ? '' : ` at ${m.addr}${m.function ? ` (${m.function})` : ''}`}: ${m.evidence.map((e) => `${e.feature} @${e.addr}`).join(', ')}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri, index: 0 },
            ...(m.offset ?? m.evidence.find((e) => e.offset !== undefined)?.offset) !== undefined ? { region: { byteOffset: m.offset ?? m.evidence.find((e) => e.offset !== undefined)!.offset, byteLength: 1 } } : {},
          },
          ...(m.addr ? { logicalLocations: [{ name: m.function ?? m.addr, fullyQualifiedName: m.functionAddr ?? m.addr, kind: 'function' }] } : {}),
        }],
        relatedLocations: m.evidence.filter((e) => e.offset !== undefined).map((e, i) => ({ id: i + 1, message: { text: `${e.feature} @${e.addr}` }, physicalLocation: { artifactLocation: { uri, index: 0 }, region: { byteOffset: e.offset, byteLength: 1 } } })),
        properties: { scope: m.scope, attack: c.attack.map((a) => a.id), mbc: c.mbc.map((x) => x.id) },
      }))),
    }],
  };
}
