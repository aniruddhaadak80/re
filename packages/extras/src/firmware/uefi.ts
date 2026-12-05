// UEFI firmware images, deep: Intel flash descriptor regions, firmware volumes (FFS v2/v3,
// extended headers, block maps, header checksums), FFS files (header and data checksums,
// state), sections with recursion into GUID defined (LZMA, LZMA+x86 BCJ, CRC32) and
// uncompressed encapsulation, nested volumes, PE32/TE images, UI and version strings,
// dependency expressions, Intel microcode, and NVRAM: VSS variable stores (plain and
// authenticated) and AMI NVAR entries. Everything is bounded by a node budget, a nesting
// depth and a total decompression budget.

import { View, latin1, guid, toHex, crc32 } from '../util.js';
import { sha256 } from '@revlens/core';
import { lzmaDecompress, lzmaHeader, bcjX86Decode } from './lzma.js';
import { efiDecompressAny, efiCompressHeader } from './tiano.js';
import type { FwNode, FwTree } from './fwtypes.js';
import { NodeBudget, hx } from './fwtypes.js';

export const UEFI_GUIDS: Record<string, string> = {
  '8C8CE578-8A3D-4F1C-9935-896185C32DD3': 'FFS2', '5473C07A-3DCB-4DCA-BD6F-1E9689E7349A': 'FFS3', '7A9354D9-0468-444A-81CE-0BF617D890DF': 'FFS1',
  'FFF12B8D-7696-4C8B-A985-2747075B4F50': 'NVRAM', '04ADEEAD-61FF-4D31-B6BA-64F8BF901F5A': 'Apple boot volume', 'CD3E5AC5-5B1A-4D25-8D45-BC0B8C7B30FE': 'AMI NVRAM backup?',
  'EE4E5898-3914-4259-9D6E-DC7BD79403CF': 'LZMA', 'D42AE6BD-1352-4BFB-909A-CA72A6EAE889': 'LZMA + x86 BCJ', 'A31280AD-481E-41B6-95E8-127F4C984779': 'Tiano compress',
  'FC1BCDB0-7D31-49AA-936A-A4600D9DD083': 'CRC32', '3D532050-5CDA-4FD0-879E-0F7F630D5AFB': 'Brotli', '0F9D89E8-9259-4F76-A5AF-0C89E34023DF': 'Firmware contents signed',
  'CEF5B9A3-476D-497F-9FDC-E98143E0422C': 'AMI NVAR store', '197DB236-F856-4924-90F8-CDF12FB875F3': 'Intel microcode', '17088572-377F-44EF-8F4E-B09FFF46A070': 'Intel microcode (FV)',
  '8BE4DF61-93CA-11D2-AA0D-00E098032B8C': 'EFI_GLOBAL_VARIABLE', 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F': 'EFI_IMAGE_SECURITY_DATABASE',
  'AAF32C78-947B-439A-A180-2E144EC37792': 'authenticated variable store', 'DDCF3616-3275-4164-98B6-FE85707FFE7D': 'variable store',
  'EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9': 'AMI Setup', '4599D26F-1A11-49B8-B91F-858745CFF824': 'AMI global variable',
  '1B45CC0A-156A-428A-AF62-49864DA0E6E6': 'PEI apriori', 'FC510EE7-FFDC-11D4-BD41-0080C73C8881': 'DXE apriori',
  '1BA0062E-C779-4582-8566-336AE8F78F09': 'reset vector', 'DF1CCEF6-F301-4A63-9661-FC6030DCC880': 'SEC core',
  '52C05B14-0B98-496C-BC3B-04B50211D680': 'PEI core', 'D6A2CB7F-6A18-4E2F-B43B-9920A733700A': 'DXE core', '7C04A583-9E3E-4F1C-AD65-E05268D0B4D1': 'UEFI shell',
};
const FFS_TYPES: Record<number, string> = { 1: 'RAW', 2: 'FREEFORM', 3: 'SECURITY_CORE', 4: 'PEI_CORE', 5: 'DXE_CORE', 6: 'PEIM', 7: 'DRIVER', 8: 'COMBINED_PEIM_DRIVER', 9: 'APPLICATION', 0xa: 'MM', 0xb: 'FIRMWARE_VOLUME_IMAGE', 0xc: 'COMBINED_MM_DXE', 0xd: 'MM_CORE', 0xe: 'MM_STANDALONE', 0xf: 'MM_CORE_STANDALONE', 0xf0: 'PAD' };
const SECTION_TYPES: Record<number, string> = { 1: 'COMPRESSION', 2: 'GUID_DEFINED', 3: 'DISPOSABLE', 0x10: 'PE32', 0x11: 'PIC', 0x12: 'TE', 0x13: 'DXE_DEPEX', 0x14: 'VERSION', 0x15: 'USER_INTERFACE', 0x16: 'COMPATIBILITY16', 0x17: 'FIRMWARE_VOLUME_IMAGE', 0x18: 'FREEFORM_SUBTYPE_GUID', 0x19: 'RAW', 0x1b: 'PEI_DEPEX', 0x1c: 'MM_DEPEX' };
const REGION_NAMES = ['Descriptor', 'BIOS', 'ME', 'GbE', 'PDR', 'DevExp1', 'BIOS2', 'Microcode', 'EC', 'DevExp2', 'IE', '10GbE1', '10GbE2', 'Reserved13', 'Reserved14', 'PTT'];
const MACHINES: Record<number, string> = { 0x14c: 'IA32', 0x8664: 'X64', 0xaa64: 'AARCH64', 0x1c2: 'ARM Thumb', 0x1c0: 'ARM', 0x5064: 'RISCV64', 0xebc: 'EBC', 0x6264: 'LOONGARCH64' };
const gname = (g: string): string => UEFI_GUIDS[g] ? `${UEFI_GUIDS[g]} (${g})` : g;

export interface NvVariable {
  store: 'vss' | 'nvar'; offset: number; name: string; guid: string; guidName?: string; state: string; attributes: string[]; dataOffset: number; dataSize: number;
  /** decoded meaning of well known variables */
  value?: string; preview: string;
}

interface Ctx { b: Uint8Array; budget: NodeBudget; decompBudget: number; problems: FwTree['problems']; variables: NvVariable[]; volumes: number; files: number; maxDepth: number }

function sum8(b: Uint8Array, s: number, e: number): number { let x = 0; for (let i = s; i < e; i++) x = (x + (b[i] as number)) & 0xff; return x; }
function sum16(v: View, s: number, n: number): number { let x = 0; for (let i = 0; i + 1 < n; i += 2) x = (x + v.u16(s + i)) & 0xffff; return x; }

/** Position helper: nodes inside decompressed buffers report inner offsets instead of file offsets. */
interface Where { buf: Uint8Array; container?: number }
function place(w: Where, off: number, size?: number): Pick<FwNode, 'offset' | 'inner' | 'size'> {
  return w.container === undefined ? { offset: off, size } : { inner: { offset: off, container: w.container }, size };
}

// ---------------- flash descriptor ----------------
export interface FlashRegion { index: number; name: string; base: number; limit: number; size: number }
export function flashDescriptor(b: Uint8Array): FlashRegion[] | null {
  const v = new View(b, true);
  if (b.length < 0x1000 || v.u32(0x10) !== 0x0ff0a55a) return null;
  const frba = ((v.u32(0x14) >>> 16) & 0xff) << 4;
  if (frba < 0x20 || frba + 64 > 0x1000) return null;
  const out: FlashRegion[] = [];
  for (let i = 0; i < 16; i++) {
    const r = v.u32(frba + i * 4);
    const base = (r & 0x7fff) << 12, limit = (((r >>> 16) & 0x7fff) << 12) | 0xfff;
    if (r === 0x00007fff || r === 0xffffffff || base > limit || (i > 0 && base === 0)) continue;
    out.push({ index: i, name: REGION_NAMES[i] ?? `Region${i}`, base, limit, size: limit - base + 1 });
  }
  return out;
}

// ---------------- volumes ----------------
function isVolume(b: Uint8Array, off: number): boolean {
  if (off < 0 || off + 0x40 > b.length) return false;
  if (b[off + 40] !== 0x5f || b[off + 41] !== 0x46 || b[off + 42] !== 0x56 || b[off + 43] !== 0x48) return false;
  const v = new View(b, true);
  const hlen = v.u16(off + 48);
  const len = v.u64(off + 32);
  return hlen >= 0x38 && hlen <= 0x1000 && len >= BigInt(hlen) && len < 1n << 40n;
}

/** Find firmware volumes at 8 byte aligned offsets, skipping over each one found. */
export function findVolumes(b: Uint8Array, start = 0, end = b.length, max = 512): number[] {
  const out: number[] = [];
  const v = new View(b, true);
  for (let off = start - (start % 8); off + 0x40 <= end && out.length < max; off += 8) {
    if (!isVolume(b, off)) continue;
    out.push(off);
    const next = Math.ceil((off + Number(v.u64(off + 32))) / 8) * 8;
    off = next - 8;
  }
  return out;
}

function volumeNode(ctx: Ctx, w: Where, off: number, depth: number): FwNode {
  const b = w.buf;
  const v = new View(b, true);
  const fsGuid = guid(b, off + 16);
  const length = Number(v.u64(off + 32));
  const attrs = v.u32(off + 44);
  const hlen = v.u16(off + 48);
  const checksumOk = sum16(v, off, hlen) === 0;
  const extOff = v.u16(off + 52);
  const revision = v.u8(off + 55);
  const erase = attrs & 0x800 ? 0xff : 0;
  const fs = UEFI_GUIDS[fsGuid] ?? 'unknown';
  const end = Math.min(b.length, off + length);
  ctx.volumes++;
  const blocks: string[] = [];
  for (let p = off + 56; p + 8 <= off + hlen && blocks.length < 16; p += 8) { const n = v.u32(p), l = v.u32(p + 4); if (!n && !l) break; blocks.push(`${n}x${hx(l)}`); }
  const node: FwNode = {
    label: `Volume ${fs !== 'unknown' ? fs : fsGuid}`, kind: 'uefi.volume', ...place(w, off, length),
    detail: `${fsGuid}, ${length} bytes, rev ${revision}, attributes ${hx(attrs)}, header checksum ${checksumOk ? 'ok' : 'BAD'}${length > b.length - off ? ', TRUNCATED' : ''}`,
    status: checksumOk ? 'ok' : 'bad', props: { fileSystem: fs, fileSystemGuid: fsGuid, blockMap: blocks.join(', '), erasePolarity: erase ? 1 : 0 }, children: [],
  };
  if (!checksumOk && w.container === undefined) ctx.problems.push({ message: `Firmware volume header checksum does not sum to zero`, offset: off, severity: 'low' });
  let p = off + hlen;
  if (extOff && extOff + 20 <= length) {
    const eo = off + extOff;
    if (v.has(eo, 20)) {
      node.props!.volumeName = guid(b, eo);
      const es = v.u32(eo + 16);
      if (es >= 20 && es < length) p = Math.max(p, eo + es);
    }
  }
  if (fs === 'NVRAM') {
    const store = vssNode(ctx, w, p, end);
    if (store) node.children!.push(store);
    return node;
  }
  if (!/^FFS/.test(fs)) return node;
  const large = fs === 'FFS3';
  const fixed = fs === 'FFS1' ? 0x5a : 0xaa;
  const al8 = (x: number): number => off + Math.ceil((x - off) / 8) * 8;
  p = al8(p);
  while (p + 24 <= end) {
    if (!ctx.budget.take()) break;
    let blank = true;
    for (let i = 0; i < 24; i++) if (b[p + i] !== erase) { blank = false; break; }
    if (blank) { ctx.budget.used--; const free = end - p; if (free > 0) node.children!.push({ label: 'free space', kind: 'uefi.free', ...place(w, p, free) }); break; }
    const f = fileNode(ctx, w, p, end, depth, large, fixed, erase);
    if (!f) { node.children!.push({ label: 'unparsed data', kind: 'uefi.garbage', ...place(w, p, end - p), status: 'bad' }); break; }
    node.children!.push(f.node);
    p = al8(p + f.size);
  }
  return node;
}

function fileState(s: number, erase: number): string {
  const x = erase ? ~s & 0xff : s;
  if (x & 0x20) return 'header invalid';
  if (x & 0x10) return 'deleted';
  if (x & 0x08) return 'marked for update';
  if (x & 0x04) return 'valid';
  if (x & 0x02) return 'header only';
  if (x & 0x01) return 'under construction';
  return 'empty';
}

function fileNode(ctx: Ctx, w: Where, p: number, end: number, depth: number, large: boolean, fixed: number, erase: number): { node: FwNode; size: number } | null {
  const b = w.buf;
  const v = new View(b, true);
  const g = guid(b, p);
  const type = v.u8(p + 18), attr = v.u8(p + 19);
  let size = v.u8(p + 20) | (v.u8(p + 21) << 8) | (v.u8(p + 22) << 16);
  let hdr = 24;
  if (large && attr & 0x01 && (size === 0 || size === 0xffffff)) { if (!v.has(p, 32)) return null; size = Number(v.u64(p + 24)); hdr = 32; }
  if (size < hdr || p + size > end) return null;
  ctx.files++;
  // header checksum: header bytes with State and the file checksum treated as zero sum to zero
  const hsum = (sum8(b, p, p + hdr) - (b[p + 23] as number) - (b[p + 17] as number)) & 0xff;
  const fileChk = b[p + 17] as number;
  const dataOk = attr & 0x40 ? ((sum8(b, p + hdr, p + size) + fileChk) & 0xff) === 0 : fileChk === fixed;
  const typeName = FFS_TYPES[type] ?? hx(type);
  const node: FwNode = {
    label: `${typeName} ${UEFI_GUIDS[g] ?? g}`, kind: `uefi.file`, ...place(w, p, size),
    detail: `${g}, ${size} bytes, ${fileState(v.u8(p + 23), erase)}`,
    status: hsum === 0 && dataOk ? 'ok' : 'bad', props: { guid: g, type: typeName, headerChecksum: hsum === 0, dataChecksum: dataOk }, children: [],
  };
  if ((hsum !== 0 || !dataOk) && type !== 0xf0) ctx.problems.push({ message: `FFS file ${g} ${hsum !== 0 ? 'header' : 'data'} checksum mismatch`, offset: w.container ?? p, severity: 'low' });
  const body = p + hdr;
  if (type === 0xf0) node.label = 'PAD';
  else if (g === 'CEF5B9A3-476D-497F-9FDC-E98143E0422C') { const n = nvarNode(ctx, w, body, p + size); if (n) node.children!.push(n); }
  else if (g === '197DB236-F856-4924-90F8-CDF12FB875F3' || g === '17088572-377F-44EF-8F4E-B09FFF46A070') node.children!.push(...microcodeNodes(ctx, w, body + (type === 1 ? 0 : 4), p + size));
  else if (type === 1) { /* raw file: no sections */ }
  else sectionNodes(ctx, w, body, p + size, depth, node);
  // a UI section names the file
  // a UI section names the file, also when it sits inside a compressed or GUID defined encapsulation
  const findUi = (list: FwNode[], d: number): FwNode | undefined => {
    for (const c of list) if (c.kind === 'uefi.section.ui') return c;
    if (d < 4) for (const c of list) if ((c.kind === 'uefi.section.compression' || c.kind === 'uefi.section.guid_defined') && c.children) { const r = findUi(c.children, d + 1); if (r) return r; }
    return undefined;
  };
  const ui = findUi(node.children!, 0);
  if (ui?.detail) node.label = `${typeName} ${ui.detail}`;
  if (!node.children!.length) delete node.children;
  return { node, size };
}

const DEPEX_OPS: Record<number, [string, number]> = { 0: ['BEFORE', 16], 1: ['AFTER', 16], 2: ['PUSH', 16], 3: ['AND', 0], 4: ['OR', 0], 5: ['NOT', 0], 6: ['TRUE', 0], 7: ['FALSE', 0], 8: ['END', 0], 9: ['SOR', 0] };
function depex(b: Uint8Array, s: number, e: number): string {
  const out: string[] = [];
  let p = s;
  while (p < e && out.length < 64) {
    const op = DEPEX_OPS[b[p] as number];
    if (!op) { out.push(`?${hx(b[p] as number)}`); break; }
    out.push(op[1] ? `${op[0]} ${UEFI_GUIDS[guid(b, p + 1)] ?? guid(b, p + 1)}` : op[0]);
    if (op[0] === 'END') break;
    p += 1 + op[1];
    if (op[1] && p > e) break;
  }
  return out.join('; ');
}

function sectionNodes(ctx: Ctx, w: Where, s: number, end: number, depth: number, parent: FwNode): void {
  const b = w.buf;
  const base = s;
  const v = new View(b, true);
  while (s + 4 <= end) {
    if (!ctx.budget.take()) return;
    let size = v.u8(s) | (v.u8(s + 1) << 8) | (v.u8(s + 2) << 16);
    const type = v.u8(s + 3);
    let h = 4;
    if (size === 0xffffff) { if (!v.has(s, 8)) return; size = v.u32(s + 4); h = 8; }
    if (size < h || s + size > end) { parent.children!.push({ label: 'bad section', kind: 'uefi.section.bad', ...place(w, s, end - s), status: 'bad' }); return; }
    const t = SECTION_TYPES[type] ?? hx(type);
    const n: FwNode = { label: t, kind: `uefi.section.${t.toLowerCase()}`, ...place(w, s, size) };
    const body = s + h;
    try {
      if (type === 0x15) { n.kind = 'uefi.section.ui'; n.detail = v.utf16z(body, Math.min(256, (size - h) / 2)); }
      else if (type === 0x14) n.detail = `build ${v.u16(body)} ${v.utf16z(body + 2, Math.min(128, (size - h - 2) / 2))}`;
      else if (type === 0x10 || type === 0x12) pe(n, b, body, s + size, type === 0x12);
      else if (type === 0x13 || type === 0x1b || type === 0x1c) n.detail = depex(b, body, s + size);
      else if (type === 0x18) n.detail = gname(guid(b, body));
      else if (type === 0x17) {
        if (depth < ctx.maxDepth && isVolume(b, body)) n.children = [volumeNode(ctx, w, body, depth + 1)];
      } else if (type === 0x03) { n.children = []; sectionNodes(ctx, w, body, s + size, depth + 1, n); }
      else if (type === 0x01) {
        const ulen = v.u32(body), ctype = v.u8(body + 4);
        n.detail = `${ctype === 0 ? 'not compressed' : ctype === 1 ? 'EFI standard compression' : `type ${ctype}`}, ${ulen} bytes`;
        if (ctype === 0 && depth < ctx.maxDepth) { n.children = []; sectionNodes(ctx, w, body + 5, s + size, depth + 1, n); }
        else if (ctype === 1 && depth < ctx.maxDepth) efiSection(ctx, w, s, body + 5, s + size, depth, n, 'efi', ulen);
      } else if (type === 0x02) guided(ctx, w, s, h, size, depth, n);
    } catch (e) { n.detail = `${n.detail ? `${n.detail}; ` : ''}error: ${(e as Error).message}`; n.status = 'bad'; }
    parent.children!.push(n);
    s = base + Math.ceil((s + size - base) / 4) * 4;
  }
}

function pe(n: FwNode, b: Uint8Array, s: number, e: number, te: boolean): void {
  const v = new View(b, true);
  if (te) {
    if (v.u16(s) !== 0x5a56) { n.detail = 'TE image without VZ signature'; return; }
    const m = v.u16(s + 2);
    n.detail = `TE ${MACHINES[m] ?? hx(m)}, ${v.u8(s + 4)} sections, subsystem ${v.u8(s + 5)}`;
  } else {
    if (v.u16(s) !== 0x5a4d) { n.detail = 'no MZ header'; return; }
    const pe = s + v.u32(s + 0x3c);
    if (pe + 24 > e || v.u32(pe) !== 0x4550) { n.detail = 'MZ without PE header'; return; }
    const m = v.u16(pe + 4);
    const sub = v.has(pe + 24 + 68, 2) ? v.u16(pe + 24 + 68) : 0;
    n.detail = `PE32 ${MACHINES[m] ?? hx(m)}, subsystem ${sub}`;
  }
  n.props = { sha256: sha256(b.subarray(s, e)) };
}

function guided(ctx: Ctx, w: Where, s: number, h: number, size: number, depth: number, n: FwNode): void {
  const b = w.buf;
  const v = new View(b, true);
  const g = guid(b, s + h);
  const dataOff = v.u16(s + h + 16), attrs = v.u16(s + h + 18);
  const name = UEFI_GUIDS[g];
  n.label = `GUID_DEFINED ${name ?? g}`;
  n.detail = `${g}, data at +${hx(dataOff)}${attrs & 1 ? ', processing required' : ''}`;
  if (dataOff < h + 20 || dataOff > size) { n.status = 'bad'; return; }
  const d = s + dataOff, e = s + size;
  if (depth >= ctx.maxDepth) return;
  if (name === 'LZMA' || name === 'LZMA + x86 BCJ') {
    const want = lzmaHeader(b, d).unpackedSize ?? 0;
    if (want > ctx.decompBudget) { n.detail += `, ${want} bytes unpacked would pass the decompression budget`; return; }
    const out = lzmaDecompress(b, { offset: d, end: e, maxOut: Math.max(0, Math.min(ctx.decompBudget, 256 << 20)) });
    ctx.decompBudget -= out.length;
    if (name !== 'LZMA') bcjX86Decode(out, 0);
    n.detail += `, ${out.length} bytes unpacked`;
    n.status = 'ok';
    n.children = [];
    sectionNodes(ctx, { buf: out, container: w.container ?? s }, 0, out.length, depth + 1, n);
  } else if (name === 'Tiano compress') {
    efiSection(ctx, w, s, d, e, depth, n, 'tiano');
  } else if (name === 'CRC32') {
    const want = v.u32(s + h + 20);
    const ok = crc32(b, d, e) === want;
    n.status = ok ? 'ok' : 'bad';
    n.detail += `, CRC32 ${ok ? 'ok' : 'BAD'}`;
    n.children = [];
    sectionNodes(ctx, w, d, e, depth + 1, n);
  } else if (!(attrs & 1)) { n.children = []; sectionNodes(ctx, w, d, e, depth + 1, n); }
  else n.detail += ', not expanded';
}

/** Expands an EFI or Tiano compressed body (8 byte size header + bit stream) and walks its sections. */
function efiSection(ctx: Ctx, w: Where, s: number, d: number, e: number, depth: number, n: FwNode, prefer: 'efi' | 'tiano', declared?: number): void {
  const want = efiCompressHeader(w.buf, d).originalSize;
  if (want > ctx.decompBudget) { n.detail += `, ${want} bytes unpacked would pass the decompression budget`; return; }
  const { data, variant } = efiDecompressAny(w.buf, prefer, { offset: d, end: e, maxOut: Math.min(ctx.decompBudget, 256 << 20) });
  ctx.decompBudget -= data.length;
  const mismatch = declared !== undefined && declared !== data.length;
  n.detail += `, ${variant === 'efi' ? 'EFI 1.1' : 'Tiano'} format, ${data.length} bytes unpacked${mismatch ? `, section declares ${declared}` : ''}`;
  n.status = mismatch ? 'bad' : 'ok';
  n.props = { ...(n.props ?? {}), compression: variant };
  n.children = [];
  sectionNodes(ctx, { buf: data, container: w.container ?? s }, 0, data.length, depth + 1, n);
}

// ---------------- microcode ----------------
function microcodeNodes(ctx: Ctx, w: Where, p: number, end: number): FwNode[] {
  const v = new View(w.buf, true);
  const out: FwNode[] = [];
  while (p + 48 <= end && out.length < 256) {
    if (v.u32(p) !== 1 || !ctx.budget.take()) break;
    const total = v.u32(p + 32) || 2048;
    if (total < 48 || p + total > end) break;
    const date = v.u32(p + 8).toString(16).padStart(8, '0');
    let sum = 0;
    for (let i = 0; i < total; i += 4) sum = (sum + v.u32(p + i)) >>> 0;
    out.push({ label: `microcode CPUID ${hx(v.u32(p + 12))}`, kind: 'uefi.microcode', ...place(w, p, total), detail: `revision ${hx(v.u32(p + 4))}, ${date.slice(4)}-${date.slice(0, 2)}-${date.slice(2, 4)}, platforms ${hx(v.u32(p + 24))}, checksum ${sum === 0 ? 'ok' : 'BAD'}`, status: sum === 0 ? 'ok' : 'bad' });
    p += total;
  }
  return out;
}

// ---------------- NVRAM: VSS ----------------
const VAR_ATTRS: [number, string][] = [[1, 'NV'], [2, 'BS'], [4, 'RT'], [8, 'HW_ERROR'], [0x10, 'AUTH_WRITE'], [0x20, 'TIME_AUTH'], [0x40, 'APPEND']];
const attrNames = (a: number): string[] => VAR_ATTRS.filter(([m]) => a & m).map(([, n]) => n);

function decodeVar(name: string, g: string, data: Uint8Array): string | undefined {
  const v = new View(data, true);
  if (g === '8BE4DF61-93CA-11D2-AA0D-00E098032B8C') {
    if (['SecureBoot', 'SetupMode', 'AuditMode', 'DeployedMode'].includes(name) && data.length >= 1) return `${name} = ${data[0]}`;
    if (/^(Boot|Driver|SysPrep)[0-9A-F]{4}$/.test(name) && data.length >= 8) return `load option "${v.utf16z(6, 128)}"${v.u32(0) & 1 ? '' : ' (inactive)'}`;
    if (name === 'BootOrder' && data.length % 2 === 0) { const o: string[] = []; for (let i = 0; i < data.length && o.length < 64; i += 2) o.push(v.u16(i).toString(16).toUpperCase().padStart(4, '0')); return `BootOrder ${o.join(',')}`; }
    if (['PK', 'KEK'].includes(name)) return sigLists(data);
  }
  if (g === 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F' && ['db', 'dbx', 'dbt', 'dbr'].includes(name)) return sigLists(data);
  return undefined;
}
function sigLists(data: Uint8Array): string {
  const v = new View(data, true);
  let p = 0, lists = 0, sigs = 0;
  const types = new Set<string>();
  const known: Record<string, string> = { 'C1C41626-504C-4092-ACA9-41F936934328': 'SHA256', 'A5C059A1-94E4-4AA7-87B5-AB155C2BF072': 'X509', '3C5766E8-269C-4E34-AA14-ED776E85B3B6': 'RSA2048' };
  while (p + 28 <= data.length && lists < 256) {
    const ls = v.u32(p + 16), hs = v.u32(p + 20), ss = v.u32(p + 24);
    if (ls < 28 || p + ls > data.length || !ss) break;
    types.add(known[guid(data, p)] ?? guid(data, p));
    sigs += Math.floor((ls - 28 - hs) / ss);
    lists++; p += ls;
  }
  return `${lists} signature list(s), ${sigs} entries (${[...types].join(', ')})`;
}
function preview(d: Uint8Array): string { return toHex(d.subarray(0, 24)) + (d.length > 24 ? '...' : ''); }

function vssNode(ctx: Ctx, w: Where, p: number, end: number): FwNode | null {
  const b = w.buf;
  const v = new View(b, true);
  if (p + 16 > end) return null;
  let hdr: number;
  let auth: boolean | null;
  let label: string;
  const sig = latin1(b.subarray(p, p + 4));
  const g = guid(b, p);
  if (g === 'AAF32C78-947B-439A-A180-2E144EC37792' || g === 'DDCF3616-3275-4164-98B6-FE85707FFE7D') { hdr = 28; auth = g.startsWith('AAF3'); label = 'variable store (GUID)'; }
  else if (sig === '$VSS' || sig === '$SVS' || sig === '$FSV' || sig === '$NSV') { hdr = 16; auth = null; label = `variable store (${sig})`; }
  else return null;
  const storeSize = v.u32(hdr === 28 ? p + 16 : p + 4);
  const send = Math.min(end, storeSize >= hdr ? p + storeSize : end);
  const node: FwNode = { label, kind: 'nvram.vss', ...place(w, p, send - p), children: [] };
  let q = (p + hdr + 3) & ~3;
  if (auth === null) {
    // decide the header layout by which one yields a plausible first variable
    const nameAt = (hs: number, ns: number): string => (v.has(q + hs, Math.min(ns, 64)) ? v.utf16z(q + hs, 32) : '');
    const okAuth = v.has(q, 60) && v.u16(q) === 0x55aa && v.u32(q + 36) < 4096 && /^[\x20-\x7e]{1,}$/.test(nameAt(60, v.u32(q + 36)));
    auth = okAuth;
  }
  let count = 0, live = 0;
  while (q + 32 <= send) {
    if (v.u16(q) !== 0x55aa || !ctx.budget.take()) break;
    const state = v.u8(q + 2), attrs = v.u32(q + 4);
    const h = auth ? 60 : 32;
    if (!v.has(q, h)) break;
    const ns = v.u32(q + (auth ? 36 : 8)), ds = v.u32(q + (auth ? 40 : 12));
    const vg = guid(b, q + (auth ? 44 : 16));
    if (ns > 4096 || ds > send - q || q + h + ns + ds > send) break;
    const name = v.utf16z(q + h, Math.floor(ns / 2));
    const data = b.subarray(q + h + ns, q + h + ns + ds);
    const st = state === 0x3f ? 'added' : state === 0x3e ? 'in deleted transition' : state === 0x7f ? 'header valid only' : (state & 0x02) === 0 ? 'deleted' : hx(state);
    const val = decodeVar(name, vg, data);
    const nv: NvVariable = { store: 'vss', offset: w.container ?? q, name, guid: vg, guidName: UEFI_GUIDS[vg], state: st, attributes: attrNames(attrs), dataOffset: w.container ?? q + h + ns, dataSize: ds, value: val, preview: preview(data) };
    if (ctx.variables.length < 5000) ctx.variables.push(nv);
    count++; if (st === 'added') live++;
    node.children!.push({ label: name || '(no name)', kind: 'nvram.variable', ...place(w, q, h + ns + ds), detail: `${UEFI_GUIDS[vg] ?? vg}, ${st}, ${nv.attributes.join('|')}, ${ds} bytes${val ? `, ${val}` : ''}`, status: st === 'added' ? undefined : 'unknown' });
    q = (q + h + ns + ds + 3) & ~3;
  }
  node.detail = `${auth ? 'authenticated' : 'plain'} variables, ${count} entries, ${live} live, size ${storeSize}`;
  return node;
}

// ---------------- NVRAM: AMI NVAR ----------------
function nvarNode(ctx: Ctx, w: Where, p: number, end: number): FwNode | null {
  const b = w.buf;
  const v = new View(b, true);
  if (p + 10 > end || latin1(b.subarray(p, p + 4)) !== 'NVAR') return null;
  const node: FwNode = { label: 'AMI NVAR store', kind: 'nvram.nvar', ...place(w, p, end - p), children: [] };
  let q = p, count = 0, live = 0;
  while (q + 10 <= end) {
    if (latin1(b.subarray(q, q + 4)) !== 'NVAR' || !ctx.budget.take()) break;
    const size = v.u16(q + 4), next = v.u8(q + 6) | (v.u8(q + 7) << 8) | (v.u8(q + 8) << 16), attr = v.u8(q + 9);
    if (size < 10 || q + size > end) break;
    let r = q + 10;
    let name = '', g = '';
    const flags = [attr & 0x80 ? 'VALID' : 'INVALID', attr & 1 ? 'RT' : '', attr & 2 ? 'ASCII_NAME' : '', attr & 4 ? 'GUID' : '', attr & 8 ? 'DATA_ONLY' : '', attr & 0x10 ? 'EXT_HEADER' : '', attr & 0x20 ? 'HW_ERROR' : '', attr & 0x40 ? 'AUTH_WRITE' : ''].filter(Boolean);
    if (!(attr & 8)) {
      if (attr & 4) { g = guid(b, r); r += 16; }
      else {
        const idx = v.u8(r); r += 1;
        const gp = end - (idx + 1) * 16;
        g = gp >= q + size && v.has(gp, 16) ? guid(b, gp) : `guid #${idx}`;
      }
      if (attr & 2) { name = v.cstr(r, Math.min(256, q + size - r)); r += name.length + 1; }
      else { name = v.utf16z(r, Math.min(256, (q + size - r) / 2)); r += name.length * 2 + 2; }
    }
    const ds = Math.max(0, q + size - r);
    const current = next === 0xffffff || next === 0;
    const st = !(attr & 0x80) ? 'deleted' : current ? 'current' : 'superseded';
    const val = name ? decodeVar(name, g, b.subarray(r, r + ds)) : undefined;
    if (ctx.variables.length < 5000) ctx.variables.push({ store: 'nvar', offset: w.container ?? q, name: name || '(data only update)', guid: g, guidName: UEFI_GUIDS[g], state: st, attributes: flags, dataOffset: w.container ?? r, dataSize: ds, value: val, preview: preview(b.subarray(r, r + ds)) });
    count++; if (st === 'current') live++;
    node.children!.push({ label: name || '(data only update)', kind: 'nvram.nvar-entry', ...place(w, q, size), detail: `${g ? `${UEFI_GUIDS[g] ?? g}, ` : ''}${st}, ${flags.join('|')}, ${ds} bytes${val ? `, ${val}` : ''}${!current && next ? `, next +${hx(next)}` : ''}` });
    q += size;
  }
  node.detail = `${count} entries, ${live} current`;
  return node;
}

// ---------------- top level ----------------
export interface UefiOptions { maxNodes?: number; decompressBudget?: number; maxDepth?: number }

/** True when the bytes look like a UEFI image, a firmware volume, a capsule or a bare variable store. */
export function looksUefi(b: Uint8Array): boolean {
  if (flashDescriptor(b)) return true;
  // a volume whose header checksum sums to zero, so a stray "_FVH" string is not enough
  const v = new View(b, true);
  for (const off of findVolumes(b, 0, Math.min(b.length, 1 << 20), 4)) { const hl = v.u16(off + 48); if (v.has(off, hl) && sum16(v, off, hl) === 0) return true; }
  const s = latin1(b.subarray(0, 4));
  return s === '$VSS' || s === 'NVAR' || (b.length > 28 && ['AAF32C78-947B-439A-A180-2E144EC37792', 'DDCF3616-3275-4164-98B6-FE85707FFE7D'].includes(guid(b, 0)));
}

export function uefiTree(b: Uint8Array, opts: UefiOptions = {}): FwTree & { variables: NvVariable[]; volumes: number; files: number } {
  const ctx: Ctx = { b, budget: new NodeBudget(opts.maxNodes ?? 20000), decompBudget: opts.decompressBudget ?? 128 << 20, problems: [], variables: [], volumes: 0, files: 0, maxDepth: opts.maxDepth ?? 8 };
  const w: Where = { buf: b };
  const root: FwNode = { label: 'UEFI image', kind: 'uefi.image', offset: 0, size: b.length, children: [] };
  const regions = flashDescriptor(b);
  let format = 'uefi-volume';
  const addVolumes = (parent: FwNode, s: number, e: number): void => {
    let last = s;
    for (const off of findVolumes(b, s, e)) {
      if (off > last && off - last >= 16) parent.children!.push({ label: 'gap', kind: 'uefi.gap', offset: last, size: off - last, detail: gapInfo(b, last, off) });
      const vn = volumeNode(ctx, w, off, 0);
      parent.children!.push(vn);
      last = off + (vn.size ?? 0);
    }
    if (e > last && e - last >= 16 && parent.children!.length) parent.children!.push({ label: 'gap', kind: 'uefi.gap', offset: last, size: e - last, detail: gapInfo(b, last, e) });
  };
  if (regions) {
    format = 'intel-flash';
    root.label = 'SPI flash image (Intel descriptor)';
    for (const r of regions) {
      const n: FwNode = { label: `${r.name} region`, kind: 'uefi.region', offset: r.base, size: r.size, detail: `${hx(r.base)}-${hx(r.limit)}${r.limit >= b.length ? ', past the end of the file' : ''}`, children: [] };
      if (r.name === 'BIOS' || r.name === 'BIOS2') addVolumes(n, r.base, Math.min(b.length, r.limit + 1));
      if (r.name === 'ME' && r.base + 0x30 <= b.length) { const fpt = latin1(b.subarray(r.base + 0x10, r.base + 0x14)) === '$FPT' ? r.base + 0x10 : latin1(b.subarray(r.base, r.base + 4)) === '$FPT' ? r.base : -1; if (fpt >= 0) n.detail += ', $FPT partition table'; }
      if (!n.children!.length) delete n.children;
      root.children!.push(n);
    }
  } else {
    const store = vssNode(ctx, w, 0, b.length);
    if (store) { format = 'uefi-nvram'; root.label = 'UEFI variable store'; root.children!.push(store); }
    else if (latin1(b.subarray(0, 4)) === 'NVAR') { const n = nvarNode(ctx, w, 0, b.length); format = 'uefi-nvram'; root.label = 'AMI NVAR store'; if (n) root.children!.push(n); }
    else {
      const vols = findVolumes(b, 0, b.length, 1);
      if (vols[0]! > 0) {
        const hdr = vols[0]!;
        const cg = guid(b, 0);
        const v = new View(b, true);
        const hs = v.u32(16);
        if (hs === hdr || (hs <= hdr && hs >= 28)) { format = 'uefi-capsule'; root.label = 'UEFI capsule'; root.children!.push({ label: 'capsule header', kind: 'uefi.capsule', offset: 0, size: hs, detail: `${gname(cg)}, flags ${hx(v.u32(20))}, image size ${v.u32(24)}` }); }
      }
      addVolumes(root, 0, b.length);
    }
  }
  const nodes = ctx.budget.used;
  const vars = ctx.variables;
  const sb = vars.find((x) => x.name === 'SecureBoot' && (x.state === 'added' || x.state === 'current'));
  if (sb?.value?.endsWith('= 0')) ctx.problems.push({ message: 'Stored SecureBoot variable is 0 (Secure Boot off)', offset: sb.offset, severity: 'info' });
  const sm = vars.find((x) => x.name === 'SetupMode' && (x.state === 'added' || x.state === 'current'));
  if (sm?.value?.endsWith('= 1')) ctx.problems.push({ message: 'Stored SetupMode is 1: no platform key enrolled, Secure Boot keys can be replaced', offset: sm.offset, severity: 'medium' });
  root.detail = `${ctx.volumes} volume(s), ${ctx.files} file(s), ${vars.length} NVRAM variable(s)`;
  return { format, summary: `${root.label}: ${root.detail}`, root, nodes, problems: ctx.problems, truncated: ctx.budget.truncated, variables: vars, volumes: ctx.volumes, files: ctx.files };
}

function gapInfo(b: Uint8Array, s: number, e: number): string {
  let ff = 0, z = 0;
  const n = Math.min(e, s + 65536);
  for (let i = s; i < n; i++) { if (b[i] === 0xff) ff++; else if (b[i] === 0) z++; }
  const total = n - s;
  return ff === total ? 'erased (0xFF)' : z === total ? 'zeros' : 'data';
}
