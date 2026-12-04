// UBI images (raw NAND dumps or ubinize output): erase counter and volume identifier headers
// with their CRCs, the layout volume's volume table, per volume LEB maps, static volume data
// CRCs, and UBIFS superblock and master nodes inside each dynamic volume. UBI and UBIFS use
// CRC-32 with an all ones seed and no final inversion.

import { ParseError, View, latin1, crc32, toHex } from '../util.js';
import type { FwNode } from './fwtypes.js';
import { hx } from './fwtypes.js';

const ubiCrc = (b: Uint8Array, s: number, e: number): number => (~crc32(b, s, e)) >>> 0;
const LAYOUT_VOL = 0x7fffefff;
const UBIFS_MAGIC = 0x06101831;
const COMPR = ['none', 'lzo', 'zlib', 'zstd'];

export interface UbiVolume {
  id: number; name: string; type: 'dynamic' | 'static' | string; reservedPebs: number; alignment: number; dataPad: number; flags: number; updateMarker: boolean; crcOk: boolean;
  lebs: { lnum: number; peb: number; dataSize?: number; dataCrcOk?: boolean | null }[]; usedEbs?: number; size: number; ubifs?: Ubifs; error?: string;
}
export interface Ubifs {
  superblock: { offset: number; crcOk: boolean; minIoSize: number; lebSize: number; lebCount: number; maxLebCount: number; logLebs: number; lptLebs: number; orphLebs: number; journalHeads: number; fanout: number; fmtVersion: number; roCompatVersion: number; compression: string; keyHash: number; uuid: string; flags: number; timeGran: number };
  master?: { offset: number; crcOk: boolean; highestInum: string; commitNumber: string; rootLeb: number; rootOffset: number; totalUsed: string; totalFree: string; indexSize: string };
}
export interface UbiImage {
  pebSize: number; pebCount: number; vidHeaderOffset: number; dataOffset: number; imageSeq: number; version: number;
  badEcHeaders: number[]; badVidHeaders: number[]; emptyPebs: number; ecMin: string; ecMax: string;
  layoutCopies: number; volumes: UbiVolume[];
}

function guessPebSize(b: Uint8Array, at: number): number {
  for (let sh = 12; sh <= 21; sh++) {
    const s = 1 << sh;
    if (at + s + 4 > b.length) break;
    if (latin1(b.subarray(at + s, at + s + 4)) === 'UBI#') return s;
  }
  // a single PEB image or erased blocks between: fall back to the largest power of two that divides the file
  for (let sh = 21; sh >= 12; sh--) if (b.length % (1 << sh) === 0 && b.length >= 1 << sh) return 1 << sh;
  throw new ParseError('could not work out the UBI physical eraseblock size');
}

export function parseUbi(b: Uint8Array, opts: { offset?: number; maxPebs?: number } = {}): UbiImage {
  const base = opts.offset ?? 0;
  const v = new View(b, false);
  if (latin1(b.subarray(base, base + 4)) !== 'UBI#') throw new ParseError('not a UBI image', base);
  const peb = guessPebSize(b, base);
  const vidOff = v.u32(base + 16), dataOff = v.u32(base + 20);
  if (vidOff + 64 > peb || dataOff >= peb || dataOff < 64) throw new ParseError('UBI header offsets do not fit the eraseblock', base + 16);
  const lebSize = peb - dataOff;
  const count = Math.min(Math.floor((b.length - base) / peb), opts.maxPebs ?? 65536);
  const img: UbiImage = { pebSize: peb, pebCount: count, vidHeaderOffset: vidOff, dataOffset: dataOff, imageSeq: v.u32(base + 24), version: v.u8(base + 4), badEcHeaders: [], badVidHeaders: [], emptyPebs: 0, ecMin: '', ecMax: '', layoutCopies: 0, volumes: [] };
  let ecMin = -1n, ecMax = -1n;
  const byVol = new Map<number, { lnum: number; peb: number; type: number; dataSize: number; usedEbs: number; dataCrc: number; sqnum: bigint }[]>();
  for (let i = 0; i < count; i++) {
    const p = base + i * peb;
    if (latin1(b.subarray(p, p + 4)) !== 'UBI#') { img.emptyPebs++; continue; }
    if (ubiCrc(b, p, p + 60) !== v.u32(p + 60)) { if (img.badEcHeaders.length < 100) img.badEcHeaders.push(i); continue; }
    const ec = v.u64(p + 8);
    if (ecMin < 0n || ec < ecMin) ecMin = ec;
    if (ec > ecMax) ecMax = ec;
    const q = p + vidOff;
    if (latin1(b.subarray(q, q + 4)) !== 'UBI!') continue;
    if (ubiCrc(b, q, q + 60) !== v.u32(q + 60)) { if (img.badVidHeaders.length < 100) img.badVidHeaders.push(i); continue; }
    const volId = v.u32(q + 8);
    const rec = { lnum: v.u32(q + 12), peb: i, type: v.u8(q + 5), dataSize: v.u32(q + 20), usedEbs: v.u32(q + 24), dataCrc: v.u32(q + 32), sqnum: v.u64(q + 40) };
    const list = byVol.get(volId) ?? [];
    // keep the newest copy of each LEB
    const old = list.findIndex((x) => x.lnum === rec.lnum);
    if (old < 0) list.push(rec); else if (list[old]!.sqnum < rec.sqnum) list[old] = rec;
    byVol.set(volId, list);
  }
  img.ecMin = ecMin < 0n ? '' : ecMin.toString();
  img.ecMax = ecMax < 0n ? '' : ecMax.toString();
  const layout = byVol.get(LAYOUT_VOL) ?? [];
  img.layoutCopies = layout.length;
  const lt = layout.sort((a, c) => a.lnum - c.lnum)[0];
  if (!lt) throw new ParseError('UBI image has no layout volume (volume table)', base);
  const tp = base + lt.peb * peb + dataOff;
  const records = Math.min(128, Math.floor(lebSize / 172));
  for (let i = 0; i < records; i++) {
    const r = tp + i * 172;
    if (!v.has(r, 172)) break;
    const reserved = v.u32(r);
    if (!reserved) continue;
    const nameLen = Math.min(v.u16(r + 14), 127);
    const t = v.u8(r + 12);
    const lebs = (byVol.get(i) ?? []).sort((a, c) => a.lnum - c.lnum);
    const vol: UbiVolume = {
      id: i, name: latin1(v.sub(r + 16, nameLen)), type: t === 1 ? 'dynamic' : t === 2 ? 'static' : String(t), reservedPebs: reserved, alignment: v.u32(r + 4), dataPad: v.u32(r + 8),
      flags: v.u8(r + 144), updateMarker: v.u8(r + 13) !== 0, crcOk: ubiCrc(b, r, r + 168) === v.u32(r + 168), lebs: [], size: 0,
    };
    for (const l of lebs) {
      const e: UbiVolume['lebs'][number] = { lnum: l.lnum, peb: l.peb };
      if (l.type === 2) {
        e.dataSize = l.dataSize;
        const s = base + l.peb * peb + dataOff;
        e.dataCrcOk = l.dataSize <= lebSize && v.has(s, l.dataSize) ? ubiCrc(b, s, s + l.dataSize) === l.dataCrc : null;
        vol.usedEbs = l.usedEbs;
        vol.size += l.dataSize;
      } else vol.size += lebSize - vol.dataPad;
      vol.lebs.push(e);
    }
    if (vol.type === 'dynamic' && vol.lebs[0]?.lnum === 0) {
      try { vol.ubifs = ubifsHeaders(b, base, peb, dataOff, vol.lebs); } catch (e) { vol.error = (e as Error).message; }
    }
    img.volumes.push(vol);
  }
  return img;
}

function ubifsHeaders(b: Uint8Array, base: number, peb: number, dataOff: number, lebs: UbiVolume['lebs']): Ubifs | undefined {
  const at = (lnum: number): number | undefined => { const l = lebs.find((x) => x.lnum === lnum); return l ? base + l.peb * peb + dataOff : undefined; };
  const s0 = at(0);
  if (s0 === undefined) return undefined;
  const sb = parseUbifsSuperblock(b, s0);
  if (!sb) return undefined;
  const out: Ubifs = { superblock: sb };
  for (const ln of [1, 2]) {
    const m = at(ln);
    if (m === undefined) continue;
    // master nodes are written one after another; the last valid one is current
    let p = m, last: Ubifs['master'];
    const v = new View(b, true);
    while (p + 24 <= b.length && p < m + (peb - dataOff)) {
      if (v.u32(p) !== UBIFS_MAGIC) break;
      const len = v.u32(p + 16);
      if (len < 24 || len > 4096 || !v.has(p, len)) break;
      if (v.u8(p + 20) === 7) last = { offset: p, crcOk: ubiCrc(b, p + 8, p + len) === v.u32(p + 4), highestInum: v.u64(p + 24).toString(), commitNumber: v.u64(p + 32).toString(), rootLeb: v.u32(p + 48), rootOffset: v.u32(p + 52), indexSize: v.u64(p + 72).toString(), totalFree: v.u64(p + 80).toString(), totalUsed: v.u64(p + 96).toString() };
      p += (len + 7) & ~7;
      if (p % sb.minIoSize && sb.minIoSize > 8) p = Math.ceil((p - m) / sb.minIoSize) * sb.minIoSize + m;
    }
    if (last) { out.master = last; break; }
  }
  return out;
}

export function parseUbifsSuperblock(b: Uint8Array, p: number): Ubifs['superblock'] | null {
  const v = new View(b, true);
  if (!v.has(p, 128) || v.u32(p) !== UBIFS_MAGIC || v.u8(p + 20) !== 6) return null;
  const len = v.u32(p + 16);
  if (len < 128 || len > 4096 || !v.has(p, len)) return null;
  return {
    offset: p, crcOk: ubiCrc(b, p + 8, p + len) === v.u32(p + 4), keyHash: v.u8(p + 26), flags: v.u32(p + 28), minIoSize: v.u32(p + 32), lebSize: v.u32(p + 36), lebCount: v.u32(p + 40), maxLebCount: v.u32(p + 44),
    logLebs: v.u32(p + 56), lptLebs: v.u32(p + 60), orphLebs: v.u32(p + 64), journalHeads: v.u32(p + 68), fanout: v.u32(p + 72), fmtVersion: v.u32(p + 80),
    compression: COMPR[v.u16(p + 84)] ?? String(v.u16(p + 84)), timeGran: v.u32(p + 104), uuid: toHex(v.sub(p + 108, 16)), roCompatVersion: v.u32(p + 124),
  };
}

export function ubiTree(u: UbiImage): FwNode {
  return {
    label: 'UBI image', kind: 'ubi', offset: 0, size: u.pebCount * u.pebSize,
    detail: `${u.pebCount} PEBs of ${u.pebSize} bytes, ${u.volumes.length} volume(s), image seq ${hx(u.imageSeq)}, erase counters ${u.ecMin}-${u.ecMax}${u.badEcHeaders.length ? `, ${u.badEcHeaders.length} bad EC headers` : ''}${u.badVidHeaders.length ? `, ${u.badVidHeaders.length} bad VID headers` : ''}`,
    status: u.badEcHeaders.length || u.badVidHeaders.length ? 'bad' : 'ok',
    props: { vidHeaderOffset: u.vidHeaderOffset, dataOffset: u.dataOffset, emptyPebs: u.emptyPebs, layoutCopies: u.layoutCopies },
    children: u.volumes.map((vol): FwNode => {
      const bad = vol.lebs.filter((l) => l.dataCrcOk === false).length;
      const kids: FwNode[] = [];
      if (vol.ubifs) {
        const s = vol.ubifs.superblock;
        kids.push({ label: 'UBIFS superblock', kind: 'ubifs.superblock', offset: s.offset, detail: `format ${s.fmtVersion}, ${s.compression}, LEB ${s.lebSize} x ${s.lebCount} (max ${s.maxLebCount}), min I/O ${s.minIoSize}, uuid ${s.uuid}`, status: s.crcOk ? 'ok' : 'bad' });
        const m = vol.ubifs.master;
        if (m) kids.push({ label: 'UBIFS master node', kind: 'ubifs.master', offset: m.offset, detail: `commit ${m.commitNumber}, highest inode ${m.highestInum}, index root LEB ${m.rootLeb}:${hx(m.rootOffset)}, used ${m.totalUsed}, free ${m.totalFree}`, status: m.crcOk ? 'ok' : 'bad' });
      }
      kids.push(...vol.lebs.slice(0, 64).map((l): FwNode => ({ label: `LEB ${l.lnum} -> PEB ${l.peb}`, kind: 'ubi.leb', offset: l.peb * u.pebSize, size: u.pebSize, detail: l.dataSize !== undefined ? `${l.dataSize} data bytes, CRC ${l.dataCrcOk ? 'ok' : l.dataCrcOk === false ? 'BAD' : 'not checked'}` : undefined, status: l.dataCrcOk === false ? 'bad' : undefined })));
      if (vol.lebs.length > 64) kids.push({ label: `... ${vol.lebs.length - 64} more LEBs`, kind: 'more' });
      return {
        label: `volume ${vol.id} "${vol.name}"`, kind: 'ubi.volume', detail: `${vol.type}, ${vol.lebs.length} LEBs mapped of ${vol.reservedPebs} reserved, ${vol.size} bytes${vol.ubifs ? ', UBIFS' : ''}${vol.updateMarker ? ', UPDATE INTERRUPTED' : ''}${vol.error ? `, ${vol.error}` : ''}`,
        status: !vol.crcOk || bad ? 'bad' : 'ok', props: { alignment: vol.alignment, flags: vol.flags, autoresize: (vol.flags & 1) === 1 }, children: kids,
      };
    }),
  };
}

export function ubifsTree(b: Uint8Array): FwNode {
  const s = parseUbifsSuperblock(b, 0);
  if (!s) throw new ParseError('not a UBIFS image');
  return { label: 'UBIFS image', kind: 'ubifs', offset: 0, size: b.length, detail: `format ${s.fmtVersion}, ${s.compression}, LEB ${s.lebSize} x ${s.lebCount}, min I/O ${s.minIoSize}, uuid ${s.uuid}`, status: s.crcOk ? 'ok' : 'bad', props: { logLebs: s.logLebs, lptLebs: s.lptLebs, orphLebs: s.orphLebs, fanout: s.fanout, journalHeads: s.journalHeads } };
}
