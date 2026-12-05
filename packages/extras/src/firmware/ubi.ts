// UBI images (raw NAND dumps or ubinize output): erase counter and volume identifier headers
// with their CRCs, the layout volume's volume table, per volume LEB maps, static volume data
// CRCs, and UBIFS superblock and master nodes inside each dynamic volume, plus a UBIFS file
// listing read from the committed index B+tree (inode, directory entry and data nodes, each
// CRC checked). UBI and UBIFS use CRC-32 with an all ones seed and no final inversion.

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
  files?: UbifsListing;
}
export interface UbifsEntry {
  path: string; inum: number; type: string; size: number; mode: string; uid: number; gid: number; nlink: number; mtime: string | null;
  /** file offset of the inode node */
  offset?: number; crcOk: boolean; target?: string; dataNodes: number; dataBytes: number; compression?: string;
}
export interface UbifsListing {
  entries: UbifsEntry[]; indexNodes: number; leafNodes: number; xattrs: number; badCrcs: number; unreadable: number;
  /** inodes no directory entry reaches */
  unlinked: number; truncated: boolean; note: string;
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
  const map = new Map(lebs.map((l) => [l.lnum, base + l.peb * peb + dataOff]));
  return ubifsRead(b, (lnum) => map.get(lnum), peb - dataOff);
}

/** Superblock, newest master node and the file listing, given a LEB number to file offset map. */
function ubifsRead(b: Uint8Array, at: (lnum: number) => number | undefined, lebBytes: number, opts: UbifsListOptions = {}): Ubifs | undefined {
  const s0 = at(0);
  if (s0 === undefined) return undefined;
  const sb = parseUbifsSuperblock(b, s0);
  if (!sb) return undefined;
  const out: Ubifs = { superblock: sb };
  const peb = lebBytes, dataOff = 0;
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
  if (out.master && opts.list !== false) out.files = listUbifs(b, at, Math.min(lebBytes, sb.lebSize), out.master.rootLeb, out.master.rootOffset, opts);
  return out;
}

export interface UbifsListOptions { list?: boolean; maxEntries?: number; maxNodes?: number }

const ITYPES = ['file', 'dir', 'symlink', 'block', 'char', 'fifo', 'socket'];
const COMPR_NODE = ['none', 'lzo', 'zlib', 'zstd'];

function modeString(m: number): string {
  const t = (m >> 12) & 0xf;
  const c = ({ 4: 'd', 10: 'l', 6: 'b', 2: 'c', 1: 'p', 12: 's' } as Record<number, string>)[t] ?? '-';
  let r = c;
  for (let i = 8; i >= 0; i--) r += m & (1 << i) ? 'rwx'[(8 - i) % 3] : '-';
  return r;
}

/**
 * Walks the committed UBIFS index B+tree from the master node's root and lists every file.
 * Journal entries written after the last commit are not replayed (the listing is what the index
 * says), which matches what mkfs.ubifs output and cleanly unmounted images contain.
 */
export function listUbifs(b: Uint8Array, at: (lnum: number) => number | undefined, lebSize: number, rootLeb: number, rootOffs: number, opts: UbifsListOptions = {}): UbifsListing {
  const v = new View(b, true);
  const maxNodes = opts.maxNodes ?? 200000, maxEntries = opts.maxEntries ?? 20000;
  const res: UbifsListing = { entries: [], indexNodes: 0, leafNodes: 0, xattrs: 0, badCrcs: 0, unreadable: 0, unlinked: 0, truncated: false, note: 'committed index only; journal entries after the last commit are not replayed' };
  type Ino = { offset: number; crcOk: boolean; size: number; mode: number; uid: number; gid: number; nlink: number; mtime: number; data: Uint8Array; compr: number };
  const inodes = new Map<number, Ino>();
  const dents = new Map<number, { name: string; inum: number; type: number }[]>();
  const data = new Map<number, { n: number; bytes: number }>();
  const seen = new Set<string>();
  const node = (lnum: number, offs: number): { p: number; len: number; type: number; crcOk: boolean } | null => {
    const base = at(lnum);
    if (base === undefined || offs < 0 || offs + 24 > lebSize) return null;
    const p = base + offs;
    if (!v.has(p, 24) || v.u32(p) !== UBIFS_MAGIC) return null;
    const len = v.u32(p + 16);
    if (len < 24 || offs + len > lebSize || !v.has(p, len)) return null;
    const crcOk = ubiCrc(b, p + 8, p + len) === v.u32(p + 4);
    if (!crcOk) res.badCrcs++;
    return { p, len, type: v.u8(p + 20), crcOk };
  };
  const stack: [number, number, number][] = [[rootLeb, rootOffs, 0]];
  const dec = new TextDecoder();
  while (stack.length) {
    const [lnum, offs, depth] = stack.pop()!;
    const key = `${lnum}:${offs}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (seen.size > maxNodes) { res.truncated = true; break; }
    const n = node(lnum, offs);
    if (!n) { res.unreadable++; continue; }
    const p = n.p;
    if (n.type === 9) {
      res.indexNodes++;
      const cnt = v.u16(p + 24);
      if (!cnt || depth > 64) { res.unreadable++; continue; }
      // branch = lnum, offs, len, 8 byte key, then a hash when the file system is authenticated
      const bsz = Math.floor((n.len - 28) / cnt);
      if (bsz < 20) { res.unreadable++; continue; }
      for (let i = cnt - 1; i >= 0; i--) { const q = p + 28 + i * bsz; stack.push([v.u32(q), v.u32(q + 4), depth + 1]); }
      continue;
    }
    res.leafNodes++;
    const inum = v.u32(p + 24);
    if (n.type === 0 && v.has(p, 160)) {
      const dl = Math.min(v.u32(p + 112), n.len - 160, 4096);
      inodes.set(inum, { offset: p, crcOk: n.crcOk, size: v.u64n(p + 48), mtime: Number(v.u64(p + 72) & 0xffffffffffn), nlink: v.u32(p + 92), uid: v.u32(p + 96), gid: v.u32(p + 100), mode: v.u32(p + 104), data: dl > 0 ? b.subarray(p + 160, p + 160 + dl) : new Uint8Array(0), compr: v.u16(p + 132) });
    } else if (n.type === 2 && v.has(p, 56)) {
      const nlen = Math.min(v.u16(p + 50), n.len - 56, 255);
      const list = dents.get(inum) ?? [];
      if (list.length < 100000) list.push({ name: dec.decode(b.subarray(p + 56, p + 56 + Math.max(0, nlen))), inum: v.u64n(p + 40), type: v.u8(p + 49) });
      dents.set(inum, list);
    } else if (n.type === 1 && v.has(p, 48)) {
      const d = data.get(inum) ?? { n: 0, bytes: 0 };
      d.n++; d.bytes += v.u32(p + 40);
      data.set(inum, d);
    } else if (n.type === 3) res.xattrs++;
  }
  // build paths from the root inode (1)
  const reached = new Set<number>([1]);
  const walk: [number, string][] = [[1, '']];
  while (walk.length) {
    const [dir, prefix] = walk.shift()!;
    const kids = (dents.get(dir) ?? []).slice().sort((a, c) => (a.name < c.name ? -1 : a.name > c.name ? 1 : 0));
    for (const k of kids) {
      if (res.entries.length >= maxEntries) { res.truncated = true; break; }
      const name = k.name.replace(/[\/\0]/g, '_');
      const path = prefix ? `${prefix}/${name}` : name;
      const ino = inodes.get(k.inum);
      const d = data.get(k.inum);
      const e: UbifsEntry = {
        path, inum: k.inum, type: ITYPES[k.type] ?? String(k.type), size: ino?.size ?? 0, mode: ino ? modeString(ino.mode) : '?', uid: ino?.uid ?? 0, gid: ino?.gid ?? 0, nlink: ino?.nlink ?? 0,
        mtime: ino && ino.mtime > 0 && ino.mtime < 8.64e12 ? new Date(ino.mtime * 1000).toISOString() : null, offset: ino?.offset, crcOk: ino?.crcOk ?? false, dataNodes: d?.n ?? 0, dataBytes: d?.bytes ?? 0,
      };
      if (ino && k.type === 2) e.target = dec.decode(ino.data);
      if (ino && k.type === 0) e.compression = COMPR_NODE[ino.compr] ?? String(ino.compr);
      res.entries.push(e);
      if (k.type === 1 && !reached.has(k.inum)) { reached.add(k.inum); walk.push([k.inum, path]); }
      reached.add(k.inum);
    }
    if (res.truncated) break;
  }
  for (const i of inodes.keys()) if (!reached.has(i)) res.unlinked++;
  return res;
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
        if (vol.ubifs.files) kids.push(filesNode(vol.ubifs.files));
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

/** A bare UBIFS image (mkfs.ubifs output, or a volume pulled out of UBI): LEB n sits at n * LEB size. */
export function parseUbifs(b: Uint8Array, opts: UbifsListOptions = {}): Ubifs {
  const s = parseUbifsSuperblock(b, 0);
  if (!s) throw new ParseError('not a UBIFS image');
  if (s.lebSize < 4096 || s.lebSize > 16 << 20) throw new ParseError('UBIFS LEB size out of range', 36);
  const lebs = Math.floor(b.length / s.lebSize);
  return ubifsRead(b, (lnum) => (lnum < lebs ? lnum * s.lebSize : undefined), s.lebSize, opts) ?? { superblock: s };
}

function filesNode(f: UbifsListing, max = 500): FwNode {
  const kids: FwNode[] = f.entries.slice(0, max).map((e) => ({
    label: e.path, kind: `ubifs.${e.type}`, offset: e.offset, size: e.type === 'file' ? e.size : undefined, status: e.crcOk ? undefined : 'bad',
    detail: `${e.mode} ${e.uid}:${e.gid}${e.target !== undefined ? ` -> ${e.target}` : ''}${e.type === 'file' ? `, ${e.dataNodes} data node(s)` : ''}${e.mtime ? `, ${e.mtime}` : ''}${e.crcOk ? '' : ', inode CRC BAD or missing'}`,
  }));
  if (f.entries.length > max) kids.push({ label: `... ${f.entries.length - max} more entries`, kind: 'more' });
  return {
    label: 'files', kind: 'ubifs.files', detail: `${f.entries.length} entries from ${f.indexNodes} index and ${f.leafNodes} leaf nodes${f.badCrcs ? `, ${f.badCrcs} bad CRCs` : ''}${f.unreadable ? `, ${f.unreadable} unreadable references` : ''}${f.unlinked ? `, ${f.unlinked} unlinked inodes` : ''}${f.truncated ? ', TRUNCATED' : ''}; ${f.note}`,
    status: f.badCrcs || f.unreadable ? 'bad' : 'ok', children: kids,
  };
}

export function ubifsTree(b: Uint8Array): FwNode {
  const u = parseUbifs(b);
  const s = u.superblock;
  const kids: FwNode[] = [];
  const m = u.master;
  if (m) kids.push({ label: 'UBIFS master node', kind: 'ubifs.master', offset: m.offset, detail: `commit ${m.commitNumber}, highest inode ${m.highestInum}, index root LEB ${m.rootLeb}:${hx(m.rootOffset)}, used ${m.totalUsed}, free ${m.totalFree}`, status: m.crcOk ? 'ok' : 'bad' });
  if (u.files) kids.push(filesNode(u.files));
  return { label: 'UBIFS image', kind: 'ubifs', offset: 0, size: b.length, detail: `format ${s.fmtVersion}, ${s.compression}, LEB ${s.lebSize} x ${s.lebCount}, min I/O ${s.minIoSize}, uuid ${s.uuid}${u.files ? `, ${u.files.entries.length} entries` : ''}`, status: s.crcOk ? 'ok' : 'bad', props: { logLebs: s.logLebs, lptLebs: s.lptLebs, orphLebs: s.orphLebs, fanout: s.fanout, journalHeads: s.journalHeads }, children: kids.length ? kids : undefined };
}
