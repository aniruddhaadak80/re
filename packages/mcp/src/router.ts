// Adaptive tool router. Local models cope with about ten tools, while RevLens offers more than two hundred.
// The "local" profile advertises a small base set plus the tools that fit the file in front of the agent,
// picked from its detected format (magic bytes first, then the name), its extension and the agent's goal.
// revlens_route swaps the routed tools in and out at run time (tools/list_changed) and can also run a
// read-only tool directly, for clients that never refresh their tool list. Pure functions only: no I/O here.
import { detectFormat, type FormatId } from '@revlens/core';

export type Profile = 'full' | 'local';

export interface ServerOptions {
  /** "full" advertises every tool (the default). "local" advertises at most maxTools, routed to the file. */
  profile?: Profile;
  /** Most tools the local profile advertises at once, base set included. 5 to 40, default 10. */
  maxTools?: number;
  /** Optional file to route for at start, so the first tools/list already fits it. */
  file?: string;
}

/** Always advertised in the local profile. The router itself, triage, strings with offsets and the two evidence tools. */
export const LOCAL_BASE_TOOLS = ['revlens_route', 'analyze_file', 'get_strings', 'verify_claim', 'hexdump'] as const;
export const DEFAULT_MAX_TOOLS = 10;
export const MIN_MAX_TOOLS = LOCAL_BASE_TOOLS.length;
export const MAX_MAX_TOOLS = 40;

/** Clamp a requested tool budget to what the router supports. NaN and junk fall back to the default. */
export function clampMaxTools(n: unknown): number {
  const v = typeof n === 'string' ? Number(n) : typeof n === 'number' ? n : NaN;
  if (!Number.isFinite(v)) return DEFAULT_MAX_TOOLS;
  return Math.min(MAX_MAX_TOOLS, Math.max(MIN_MAX_TOOLS, Math.floor(v)));
}

/** Server options from command line flags, then environment variables. Flags win. */
export function serverOptionsFromArgv(argv: string[], env: NodeJS.ProcessEnv = process.env): ServerOptions {
  const val = (name: string): string | undefined => {
    const i = argv.indexOf(name);
    if (i >= 0) return argv[i + 1];
    const eq = argv.find((a) => a.startsWith(name + '='));
    return eq ? eq.slice(name.length + 1) : undefined;
  };
  const raw = (val('--profile') ?? env.REVLENS_MCP_PROFILE ?? 'full').trim().toLowerCase();
  if (raw !== 'full' && raw !== 'local') throw new Error(`--profile must be full or local, not "${raw}"`);
  const max = val('--max-tools') ?? env.REVLENS_MCP_MAX_TOOLS;
  const file = val('--file') ?? env.REVLENS_MCP_FILE;
  return { profile: raw, maxTools: max === undefined ? undefined : clampMaxTools(max), file: file || undefined };
}

/** Tools that answer the usual questions for each detected format, best first. */
export const FORMAT_ROUTES: Partial<Record<FormatId, string[]>> = {
  elf: ['get_imports', 'disasm_list_functions', 'disasm_pseudocode', 'disasm_find_references', 'x_elf_inspect', 'disasm_xrefs', 'x_checksec', 'disasm_info', 'get_sections', 'x_container'],
  pe: ['get_imports', 'disasm_list_functions', 'disasm_pseudocode', 'x_pe_inspect', 'disasm_find_references', 'x_pe_resources', 'x_checksec', 'x_pe_authenticode', 'get_sections', 'disasm_xrefs'],
  macho: ['get_imports', 'x_macho_inspect', 'disasm_list_functions', 'disasm_pseudocode', 'disasm_find_references', 'x_checksec', 'x_swift_demangle', 'get_sections', 'disasm_xrefs'],
  'macho-fat': ['x_macho_inspect', 'get_imports', 'disasm_info', 'disasm_list_functions', 'disasm_pseudocode', 'x_container', 'x_checksec'],
  dotnet: ['managed_dotnet_info', 'managed_dotnet_types', 'managed_dotnet_search', 'managed_dotnet_method_il', 'managed_pinvoke_map', 'x_pe_inspect', 'get_imports'],
  apk: ['mobile_manifest', 'mobile_apk_report', 'mobile_dex_classes', 'mobile_dex_search', 'mobile_dex_method', 'mobile_signing', 'mobile_native_libs', 'mobile_dex_xrefs', 'mobile_app_framework'],
  dex: ['mobile_dex_classes', 'mobile_dex_search', 'mobile_dex_method', 'mobile_dex_xrefs'],
  class: ['mobile_java_class', 'get_imports'],
  jar: ['mobile_java_class', 'mobile_dex_classes', 'mobile_dex_search', 'sbom', 'list_findings'],
  ipa: ['mobile_ipa_info', 'mobile_ipa_graph', 'mobile_app_framework', 'mobile_signing', 'list_findings'],
  js: ['web_js_endpoints', 'web_js_deobfuscate', 'web_bundle_modules', 'web_js_beautify', 'sbom', 'x_api_contracts', 'list_findings'],
  sourcemap: ['sbom', 'list_findings', 'web_js_endpoints'],
  asar: ['web_asar_list', 'web_electron_audit', 'list_findings', 'sbom'],
  pcap: ['web_pcap_summary', 'web_pcap_flows', 'list_findings'],
  pcapng: ['web_pcap_summary', 'web_pcap_flows', 'list_findings'],
  sqlite: ['web_sqlite_tables', 'web_sqlite_query'],
  har: ['web_har_summary', 'web_capture_compare', 'list_findings'],
  pyc: ['managed_pyc_disasm'],
  lua: ['managed_lua_info'],
  beam: ['managed_beam_info'],
  'il2cpp-metadata': ['mobile_il2cpp_types'],
  wasm: ['get_imports', 'get_sections', 'list_findings', 'x_read_bytes'],
  'npm-tgz': ['sbom', 'list_findings', 'scan_rules', 'report_markdown'],
  zip: ['list_findings', 'sbom', 'scan_rules', 'report_markdown'],
  crx: ['list_findings', 'sbom', 'web_js_endpoints', 'scan_rules'],
  xpi: ['list_findings', 'sbom', 'web_js_endpoints', 'scan_rules'],
  vsix: ['list_findings', 'sbom', 'scan_rules'],
  gzip: ['x_firmware_scan', 'list_findings', 'x_read_bytes'],
  tar: ['list_findings', 'sbom', 'x_firmware_scan'],
  json: ['list_findings', 'web_capture_compare', 'x_api_contracts'],
  pdf: ['list_findings', 'scan_rules', 'x_search_bytes'],
};

function ascii(b: Uint8Array, at: number, s: string): boolean {
  if (at + s.length > b.length) return false;
  for (let i = 0; i < s.length; i++) if (b[at + i] !== s.charCodeAt(i)) return false;
  return true;
}
function magic(b: Uint8Array, ...m: number[]): boolean {
  if (b.length < m.length) return false;
  return m.every((x, i) => b[i] === x);
}

/** Kinds the core detector calls unknown or text, recognised by a cheap magic check or the extension. */
const EXTRA_ROUTES: { id: string; ext?: string[]; magic?: (b: Uint8Array) => boolean; tools: string[] }[] = [
  { id: 'model', ext: ['gguf', 'safetensors', 'npy'], magic: (b) => ascii(b, 0, 'GGUF') || ascii(b, 1, 'NUMPY'), tools: ['x_model_inspect', 'x_read_bytes'] },
  { id: 'lnk', ext: ['lnk'], magic: (b) => b.length > 20 && magic(b, 0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0), tools: ['x_lnk_inspect'] },
  { id: 'prefetch', ext: ['pf'], magic: (b) => ascii(b, 4, 'SCCA') || ascii(b, 0, 'MAM'), tools: ['x_prefetch'] },
  { id: 'registry', ext: ['dat', 'hve'], magic: (b) => ascii(b, 0, 'regf'), tools: ['x_registry_hive'] },
  { id: 'jumplist', ext: ['automaticdestinations-ms', 'customdestinations-ms'], tools: ['x_jump_list', 'x_ole_compound'] },
  { id: 'ole', ext: ['msi', 'doc', 'xls', 'ppt'], magic: (b) => magic(b, 0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1), tools: ['x_ole_compound'] },
  { id: 'v8', ext: ['jsc'], tools: ['x_v8_inspect'] },
  { id: 'gpu', ext: ['spv', 'ptx', 'cubin', 'fatbin'], magic: (b) => magic(b, 0x03, 0x02, 0x23, 0x07), tools: ['x_gpu_inspect'] },
  { id: 'firmware', ext: ['bin', 'img', 'hex', 'uf2', 'srec', 'dtb', 'squashfs', 'cpio', 'fw', 'rom'], magic: (b) => ascii(b, 0, 'hsqs') || ascii(b, 0, '070701') || magic(b, 0xd0, 0x0d, 0xfe, 0xed) || magic(b, 0x27, 0x05, 0x19, 0x56), tools: ['x_firmware_scan', 'x_firmware_parse', 'x_read_bytes', 'x_search_bytes'] },
  { id: 'kernel-module', ext: ['ko'], tools: ['x_kernel_module', 'x_elf_inspect'] },
  { id: 'apple-crash', ext: ['ips', 'crash'], tools: ['x_apple_ips'] },
  { id: 'nib', ext: ['nib'], magic: (b) => ascii(b, 0, 'NIBArchive'), tools: ['x_nib', 'x_keyed_archive'] },
  { id: 'plist', ext: ['keyedarchive', 'plist'], magic: (b) => ascii(b, 0, 'bplist00'), tools: ['desktop_plist_parse', 'x_keyed_archive'] },
  { id: 'asset-catalog', ext: ['car'], tools: ['x_asset_catalog'] },
  { id: 'wxapkg', ext: ['wxapkg'], tools: ['x_wxapkg'] },
  { id: 'unity', ext: ['unity3d', 'assets', 'bundle'], magic: (b) => ascii(b, 0, 'UnityFS'), tools: ['x_unity_bundle', 'mobile_il2cpp_types'] },
  { id: 'evm', ext: ['evm'], tools: ['managed_evm_disasm', 'managed_evm_selectors'] },
  { id: 'desktop-entry', ext: ['desktop'], tools: ['desktop_entry_parse'] },
  { id: 'pyinstaller', ext: ['exe'], tools: ['managed_pyinstaller_list'] },
];

/** A tool as the router sees it. */
export interface RouteCandidate { name: string; description: string; group: string; readOnly: boolean; openWorld?: boolean }
export interface RoutedTool { name: string; score: number; why: string }
export interface RouteResult { format: FormatId; kind: string; routed: RoutedTool[] }

const STOP = new Set(['the', 'and', 'for', 'with', 'what', 'which', 'does', 'that', 'this', 'from', 'file', 'into', 'are', 'its', 'how', 'any', 'all', 'one', 'use', 'give', 'find', 'show', 'list', 'get', 'tell', 'about', 'there', 'their', 'have', 'has', 'was', 'were', 'you', 'your', 'not', 'path', 'answer', 'offset', 'byte', 'bytes', 'cite', 'call', 'tool', 'tools', 'exact', 'value', 'name', 'only']);

/** Lower case word tokens of 3 to 32 characters, without stop words. Linear, no regex backtracking. */
export function tokens(s: string): string[] {
  const out: string[] = [];
  let cur = '';
  const flush = () => { if (cur.length >= 3 && cur.length <= 32 && !STOP.has(cur)) out.push(cur); cur = ''; };
  for (const ch of s.slice(0, 2000).toLowerCase()) {
    const c = ch.charCodeAt(0);
    if ((c >= 97 && c <= 122) || (c >= 48 && c <= 57)) cur += ch;
    else flush();
  }
  flush();
  return [...new Set(out)];
}

function extOf(name: string): string {
  const base = name.slice(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1).toLowerCase();
  const i = base.lastIndexOf('.');
  return i > 0 ? base.slice(i + 1) : '';
}

/**
 * Pick the tools that fit a file and a goal. The format route gives a strong prior; goal words that hit a
 * tool's name or description add to it; tools that write, run programs or reach the network only surface
 * when the goal pulls them in hard. Returns at most `slots` tools, never the ones in `exclude`.
 */
export function routeTools(input: { bytes?: Uint8Array; name?: string; goal?: string; catalog: RouteCandidate[]; slots: number; exclude?: Iterable<string> }): RouteResult {
  const bytes = input.bytes ?? new Uint8Array();
  const name = input.name ?? '';
  const format = detectFormat(bytes, name);
  const ext = extOf(name);
  const exclude = new Set(input.exclude ?? []);
  const known = new Map(input.catalog.map((t) => [t.name, t]));
  const score = new Map<string, { s: number; why: string[] }>();
  const add = (tool: string, s: number, why: string) => {
    if (!known.has(tool) || exclude.has(tool)) return;
    const cur = score.get(tool) ?? { s: 0, why: [] };
    cur.s += s;
    if (!cur.why.includes(why)) cur.why.push(why);
    score.set(tool, cur);
  };
  let kind: string = format;
  (FORMAT_ROUTES[format] ?? []).forEach((t, i) => add(t, 20 - i, `fits ${format}`));
  const plain = format === 'unknown' || format === 'text' || format === 'json' || format === 'gzip';
  for (const r of EXTRA_ROUTES) {
    const byMagic = !!r.magic?.(bytes);
    const byExt = !!ext && !!r.ext?.includes(ext);
    if (!byMagic && !byExt) continue;
    // a magic hit, or an extension on an otherwise plain file, is strong; an extension on a known format is a hint
    const strong = byMagic || plain;
    if (strong && kind === format) kind = r.id;
    r.tools.forEach((t, i) => add(t, (byMagic ? 24 : strong ? 18 : 6) - i, `fits ${r.id}${byMagic ? ' (magic bytes)' : ' (extension)'}`));
  }
  if (!score.size) for (const [i, t] of ['list_findings', 'x_firmware_scan', 'x_search_bytes', 'x_read_bytes', 'scan_rules'].entries()) add(t, 10 - i, 'generic bytes');
  const goal = tokens(input.goal ?? '');
  if (goal.length) {
    // rare words count more: "architecture" says more about a tool than "function" does
    const docs = input.catalog.map((t) => ({ t, n: t.name.toLowerCase(), d: t.description.toLowerCase() }));
    const weight = new Map(goal.map((g) => {
      const df = docs.filter((x) => x.n.includes(g) || x.d.includes(g)).length;
      return [g, df ? Math.log((docs.length + 1) / (df + 1)) : 0];
    }));
    for (const { t, n, d } of docs) {
      let s = 0;
      for (const g of goal) { const w = weight.get(g) ?? 0; if (n.includes(g)) s += 2 * w; else if (d.includes(g)) s += w; }
      s = Math.round(s * 2 * 10) / 10;
      // a tool outside the format route needs a real match, not one common word
      if (s >= 6 || (s > 0 && score.has(t.name))) add(t.name, s, 'matches the goal');
    }
  }
  const ranked = [...score.entries()].map(([n, v]) => {
    const t = known.get(n) as RouteCandidate;
    const risky = !t.readOnly || !!t.openWorld;
    // bridges and live system tools need something installed or running; zero-install tools go first
    const external = (t.group === 'bridges' || t.group === 'desktop') && !v.why.some((w) => w.startsWith('fits'));
    return { name: n, score: v.s - (risky ? 15 : 0) - (external ? 8 : 0), why: v.why.join(', ') };
  }).filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  return { format, kind, routed: ranked.slice(0, Math.max(0, input.slots)) };
}

/** One short line for a tool's parameters, so a small model can call a routed tool through revlens_route. */
export function compactParams(schema: unknown): string {
  const s = schema as { properties?: Record<string, { type?: string }>; required?: string[] } | undefined;
  const props = s?.properties ?? {};
  const req = new Set(s?.required ?? []);
  const names = Object.keys(props);
  if (!names.length) return 'no parameters';
  return names.map((n) => `${n}${req.has(n) ? '' : '?'}: ${props[n]?.type ?? 'value'}`).join(', ');
}
