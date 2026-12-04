// Android boot artifacts: boot.img header v0 to v4 (with the id digest check), vendor_boot v3
// and v4 (ramdisk table, bootconfig), DTB/DTBO tables (dt_table_header), concatenated DTBs,
// ramdisk listings (gzip, LZ4 legacy or plain cpio) and Android Verified Boot: the AVB footer,
// vbmeta headers and descriptors, the hash descriptor digest of the image itself and the RSA
// signature over the vbmeta blob, checked in pure TypeScript.

import { ParseError, View, latin1, toHex, inflate, startsWithBytes } from '../util.js';
import { sha1, sha256 } from '@revlens/core';
import { sha512 } from './sha512.js';
import { parseFdt, parseCpio } from './firmware.js';
import type { FwNode } from './fwtypes.js';
import { hx } from './fwtypes.js';

const al = (n: number, pg: number): number => Math.ceil(n / pg) * pg;
function osVersion(x: number): { version?: string; patchLevel?: string } {
  if (!x) return {};
  const ver = x >>> 11, patch = x & 0x7ff;
  return { version: `${(ver >>> 14) & 0x7f}.${(ver >>> 7) & 0x7f}.${ver & 0x7f}`, patchLevel: `${(patch >>> 4) + 2000}-${String(patch & 0xf).padStart(2, '0')}` };
}

export interface Region { offset: number; size: number }
export interface BootImageFull {
  kind: 'boot'; headerVersion: number; headerSize: number; pageSize: number;
  kernel: Region & { address?: number; format?: string }; ramdisk: Region & { address?: number; compression?: string }; second?: Region & { address?: number };
  recoveryDtbo?: Region; dtb?: Region & { address?: number }; bootSignature?: Region;
  tagsAddress?: number; osVersion?: string; osPatchLevel?: string; name?: string; cmdline: string;
  id?: { stored: string; algorithm?: 'sha1' | 'sha256'; matches: boolean | null };
  imageEnd: number; truncated: boolean; note?: string;
}

export function sniffKernelFormat(b: Uint8Array): string {
  if (startsWithBytes(b, [0x1f, 0x8b])) return 'gzip';
  if (startsWithBytes(b, [0x02, 0x21, 0x4c, 0x18])) return 'lz4-legacy';
  if (startsWithBytes(b, [0x04, 0x22, 0x4d, 0x18])) return 'lz4';
  if (b.length >= 60 && b[56] === 0x41 && b[57] === 0x52 && b[58] === 0x4d && b[59] === 0x64) return 'arm64 Image';
  if (b.length >= 40 && b[36] === 0x18 && b[37] === 0x28 && b[38] === 0x6f && b[39] === 0x01) return 'arm zImage';
  if (startsWithBytes(b, [0x4d, 0x5a])) return 'EFI zImage';
  if (startsWithBytes(b, [0x7f, 0x45, 0x4c, 0x46])) return 'ELF';
  if (startsWithBytes(b, [0x30, 0x37, 0x30, 0x37, 0x30])) return 'cpio';
  if (startsWithBytes(b, [0xd0, 0x0d, 0xfe, 0xed])) return 'dtb';
  return toHex(b.subarray(0, 4));
}

export function parseAndroidBoot(b: Uint8Array): BootImageFull {
  const v = new View(b, true);
  if (latin1(b.subarray(0, 8)) !== 'ANDROID!') throw new ParseError('not an Android boot image');
  let hv = v.u32(40);
  let note: string | undefined;
  if (hv > 4) { note = `header_version field holds ${hv}; treated as a v0 header`; hv = 0; }
  if (hv >= 3) {
    const ks = v.u32(8), rs = v.u32(12), os = osVersion(v.u32(16)), hsize = v.u32(20);
    const pg = 4096;
    const kOff = pg, rOff = kOff + al(ks, pg);
    const r: BootImageFull = { kind: 'boot', headerVersion: hv, headerSize: hsize, pageSize: pg, kernel: { offset: kOff, size: ks }, ramdisk: { offset: rOff, size: rs }, osVersion: os.version, osPatchLevel: os.patchLevel, cmdline: v.cstr(44, 1536), imageEnd: rOff + al(rs, pg), truncated: false };
    if (hv === 4) {
      const ss = v.u32(1580);
      if (ss) { r.bootSignature = { offset: r.imageEnd, size: ss }; r.imageEnd += al(ss, pg); }
    }
    finishBoot(b, r);
    return r;
  }
  const ks = v.u32(8), ka = v.u32(12), rs = v.u32(16), ra = v.u32(20), ss = v.u32(24), sa = v.u32(28), pg = v.u32(36);
  if (![2048, 4096, 8192, 16384, 32768, 65536, 131072].includes(pg)) throw new ParseError(`unusual page size ${pg}`, 36);
  const os = osVersion(v.u32(44));
  let p = pg;
  const r: BootImageFull = {
    kind: 'boot', headerVersion: hv, headerSize: hv === 0 ? 1632 : v.u32(1644), pageSize: pg, kernel: { offset: p, size: ks, address: ka }, ramdisk: { offset: 0, size: rs, address: ra },
    tagsAddress: v.u32(32), osVersion: os.version, osPatchLevel: os.patchLevel, name: v.cstr(48, 16), cmdline: v.cstr(64, 512) + (v.has(608, 1024) ? v.cstr(608, 1024) : ''), imageEnd: 0, truncated: false, note,
  };
  p += al(ks, pg);
  r.ramdisk.offset = p; p += al(rs, pg);
  if (ss) r.second = { offset: p, size: ss, address: sa };
  p += al(ss, pg);
  const sections: (Region | undefined)[] = [r.kernel, r.ramdisk, r.second ?? { offset: p, size: 0 }];
  if (hv >= 1) {
    const ds = v.u32(1632);
    const dOffStored = v.u64n(1636);
    r.recoveryDtbo = { offset: ds ? (dOffStored || p) : p, size: ds };
    p += al(ds, pg);
    sections.push(r.recoveryDtbo);
  }
  if (hv === 2) {
    const ds = v.u32(1648);
    r.dtb = { offset: p, size: ds, address: v.u64n(1652) };
    p += al(ds, pg);
    sections.push(r.dtb);
  }
  r.imageEnd = p;
  // the id field: SHA-1 (or on some vendor tools SHA-256) over each section followed by its u32 size
  const stored = toHex(v.sub(576, 32));
  if (/^0+$/.test(stored)) r.id = { stored, matches: null };
  else {
    const parts: Uint8Array[] = [];
    let ok = true;
    for (const s of sections) {
      if (!s) continue;
      if (!v.has(s.offset, s.size)) { ok = false; break; }
      parts.push(b.subarray(s.offset, s.offset + s.size));
      const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, s.size, true); parts.push(len);
    }
    if (!ok) r.id = { stored, matches: null };
    else {
      const total = parts.reduce((n, x) => n + x.length, 0);
      const cat = new Uint8Array(total); let o = 0; for (const x of parts) { cat.set(x, o); o += x.length; }
      const s1 = sha1(cat);
      if (stored.startsWith(s1) && !/[^0]/.test(stored.slice(40))) r.id = { stored: s1, algorithm: 'sha1', matches: true };
      else { const s2 = sha256(cat); r.id = stored === s2 ? { stored, algorithm: 'sha256', matches: true } : { stored: trimZeroBytes(stored), algorithm: 'sha1', matches: false }; }
    }
  }
  finishBoot(b, r);
  return r;
}

function finishBoot(b: Uint8Array, r: BootImageFull): void {
  r.truncated = r.imageEnd > b.length && (r.kernel.offset + r.kernel.size > b.length || r.ramdisk.offset + r.ramdisk.size > b.length);
  if (r.kernel.size && r.kernel.offset + 64 <= b.length) r.kernel.format = sniffKernelFormat(b.subarray(r.kernel.offset, r.kernel.offset + 64));
  if (r.ramdisk.size && r.ramdisk.offset + 8 <= b.length) r.ramdisk.compression = sniffKernelFormat(b.subarray(r.ramdisk.offset, r.ramdisk.offset + 8));
}

// ---------------- vendor_boot ----------------
export interface VendorRamdisk { name: string; type: string; offset: number; size: number; boardId: string }
export interface VendorBootImage {
  kind: 'vendor_boot'; headerVersion: number; headerSize: number; pageSize: number; kernelAddress: number; ramdiskAddress: number; tagsAddress: number;
  name: string; cmdline: string; vendorRamdisk: Region; dtb?: Region & { address: number }; ramdiskTable?: Region & { entries: VendorRamdisk[] };
  bootconfig?: Region & { text: string }; imageEnd: number; truncated: boolean;
}
const VR_TYPES: Record<number, string> = { 0: 'none', 1: 'platform', 2: 'recovery', 3: 'dlkm' };

export function parseVendorBoot(b: Uint8Array): VendorBootImage {
  const v = new View(b, true);
  if (latin1(b.subarray(0, 8)) !== 'VNDRBOOT') throw new ParseError('not a vendor_boot image');
  const hv = v.u32(8), pg = v.u32(12);
  if (hv < 3 || hv > 4) throw new ParseError(`unsupported vendor_boot header version ${hv}`, 8);
  if (pg < 2048 || pg > 1 << 20 || pg & (pg - 1)) throw new ParseError(`bad page size ${pg}`, 12);
  const vrs = v.u32(24), hsize = v.u32(2096), dtbSize = v.u32(2100);
  let p = al(hsize, pg);
  const r: VendorBootImage = {
    kind: 'vendor_boot', headerVersion: hv, headerSize: hsize, pageSize: pg, kernelAddress: v.u32(16), ramdiskAddress: v.u32(20), tagsAddress: v.u32(2076),
    name: v.cstr(2080, 16), cmdline: v.cstr(28, 2048), vendorRamdisk: { offset: p, size: vrs }, imageEnd: 0, truncated: false,
  };
  p += al(vrs, pg);
  if (dtbSize) r.dtb = { offset: p, size: dtbSize, address: v.u64n(2104) };
  p += al(dtbSize, pg);
  if (hv === 4) {
    const ts = v.u32(2112), tn = v.u32(2116), te = v.u32(2120), bc = v.u32(2124);
    const tOff = p;
    const entries: VendorRamdisk[] = [];
    if (te >= 108 && tn <= 4096 && v.has(tOff, tn * te)) {
      for (let i = 0; i < tn; i++) {
        const e = tOff + i * te;
        const bid: string[] = [];
        for (let k = 0; k < 16; k++) bid.push(v.u32(e + 44 + k * 4).toString(16));
        entries.push({ size: v.u32(e), offset: r.vendorRamdisk.offset + v.u32(e + 4), type: VR_TYPES[v.u32(e + 8)] ?? String(v.u32(e + 8)), name: v.cstr(e + 12, 32), boardId: trimZeroIds(bid) });
      }
    }
    r.ramdiskTable = { offset: tOff, size: ts, entries };
    p += al(ts, pg);
    if (bc) { r.bootconfig = { offset: p, size: bc, text: v.has(p, Math.min(bc, 65536)) ? latin1(v.sub(p, Math.min(bc, 65536))) : '' }; p += al(bc, pg); }
  }
  r.imageEnd = p;
  r.truncated = p > b.length;
  return r;
}

// ---------------- DT table (dtbo.img, dtb.img) ----------------
export interface DtEntry { index: number; offset: number; size: number; id: number; rev: number; custom: number[]; compression?: string; model?: string; compatible?: string[]; fragments?: number; targets?: string[]; error?: string }
export interface DtTable { totalSize: number; headerSize: number; entrySize: number; count: number; entriesOffset: number; pageSize: number; version: number; entries: DtEntry[] }

export function describeDtb(b: Uint8Array, off: number): Pick<DtEntry, 'model' | 'compatible' | 'fragments' | 'targets'> {
  // the FDT parser aligns tokens to absolute offsets, so an unaligned blob is parsed from a copy
  const total = off + 8 <= b.length ? new View(b, false).u32(off + 4) : 0;
  const f = off % 4 && total >= 40 && off + total <= b.length ? parseFdt(b.slice(off, off + total), 0, { maxNodes: 50000 }) : parseFdt(b, off, { maxNodes: 50000 });
  const frags = f.root.children.filter((c) => /^fragment@/.test(c.name));
  const targets = frags.map((c) => c.props['target-path']?.text ?? (c.props.target?.u32 ? `phandle ${hx(c.props.target.u32[0] ?? 0)}` : '?')).slice(0, 64);
  return { model: f.model, compatible: f.compatible, fragments: frags.length || undefined, targets: frags.length ? targets : undefined };
}

export function parseDtTable(b: Uint8Array, off = 0): DtTable {
  const v = new View(b, false);
  if (v.u32(off) !== 0xd7b7ab1e) throw new ParseError('not a DT table (dtbo.img)', off);
  const t: DtTable = { totalSize: v.u32(off + 4), headerSize: v.u32(off + 8), entrySize: v.u32(off + 12), count: v.u32(off + 16), entriesOffset: v.u32(off + 20), pageSize: v.u32(off + 24), version: v.u32(off + 28), entries: [] };
  if (t.entrySize < 32 || t.count > 4096) throw new ParseError('bad DT table entry size or count', off);
  for (let i = 0; i < t.count; i++) {
    const e = off + t.entriesOffset + i * t.entrySize;
    if (!v.has(e, 32)) break;
    const size = v.u32(e), o = off + v.u32(e + 4);
    const custom = [v.u32(e + 16), v.u32(e + 20), v.u32(e + 24), v.u32(e + 28)];
    const entry: DtEntry = { index: i, offset: o, size, id: v.u32(e + 8), rev: v.u32(e + 12), custom };
    if (t.version >= 1) { const c = custom[0]! & 0xf; entry.compression = c === 0 ? 'none' : c === 1 ? 'zlib' : c === 2 ? 'gzip' : String(c); entry.custom = custom.slice(1); }
    if (!entry.compression || entry.compression === 'none') {
      try { Object.assign(entry, describeDtb(b, o)); } catch (err) { entry.error = (err as Error).message; }
    }
    t.entries.push(entry);
  }
  return t;
}

/** Device trees laid end to end (the dtb section of boot v2 and vendor_boot). */
export function concatenatedDtbs(b: Uint8Array, off: number, size: number, max = 256): (Region & Pick<DtEntry, 'model' | 'compatible' | 'error'>)[] {
  const out: (Region & Pick<DtEntry, 'model' | 'compatible' | 'error'>)[] = [];
  const v = new View(b, false);
  let p = off;
  const end = Math.min(b.length, off + size);
  while (p + 40 <= end && out.length < max) {
    if (v.u32(p) !== 0xd00dfeed) break;
    const total = v.u32(p + 4);
    if (total < 40 || p + total > end) break;
    const e: Region & Pick<DtEntry, 'model' | 'compatible' | 'error'> = { offset: p, size: total };
    try { const d = describeDtb(b, p); e.model = d.model; e.compatible = d.compatible; } catch (err) { e.error = (err as Error).message; }
    out.push(e);
    p += total;
    while (p < end && p % 4) p++;
  }
  return out;
}

// ---------------- ramdisk ----------------
function lz4Loose(src: Uint8Array, maxOut: number): Uint8Array {
  let out = new Uint8Array(Math.min(maxOut, Math.max(1024, src.length * 3)));
  let i = 0, o = 0;
  const need = (n: number): void => {
    if (o + n <= out.length) return;
    if (o + n > maxOut) throw new ParseError('LZ4 output over the cap');
    const g = new Uint8Array(Math.min(maxOut, Math.max(o + n, out.length * 2))); g.set(out.subarray(0, o)); out = g;
  };
  while (i < src.length) {
    const token = src[i++] as number;
    let lit = token >> 4;
    if (lit === 15) { let c: number; do { if (i >= src.length) throw new ParseError('truncated LZ4'); c = src[i++] as number; lit += c; } while (c === 255); }
    if (i + lit > src.length) throw new ParseError('LZ4 literal out of range');
    need(lit); out.set(src.subarray(i, i + lit), o); i += lit; o += lit;
    if (i >= src.length) break;
    if (i + 2 > src.length) throw new ParseError('truncated LZ4 offset');
    const off = (src[i] as number) | ((src[i + 1] as number) << 8); i += 2;
    if (off === 0 || off > o) throw new ParseError('bad LZ4 match offset');
    let ml = token & 15;
    if (ml === 15) { let c: number; do { if (i >= src.length) throw new ParseError('truncated LZ4'); c = src[i++] as number; ml += c; } while (c === 255); }
    ml += 4;
    need(ml);
    for (let k = 0; k < ml; k++, o++) out[o] = out[o - off] as number;
  }
  return out.subarray(0, o);
}

/** Decompress an Android ramdisk (gzip, LZ4 legacy frames or none). */
export async function unpackRamdisk(data: Uint8Array, maxOut = 256 << 20): Promise<{ compression: string; bytes: Uint8Array }> {
  if (startsWithBytes(data, [0x1f, 0x8b])) return { compression: 'gzip', bytes: await inflate(data, 'gzip', maxOut) };
  if (startsWithBytes(data, [0x02, 0x21, 0x4c, 0x18])) {
    const parts: Uint8Array[] = [];
    let p = 4, total = 0;
    const v = new View(data, true);
    while (p + 4 <= data.length) {
      const n = v.u32(p);
      if (n === 0x184c2102) { p += 4; continue; }
      if (n === 0 || p + 4 + n > data.length) break;
      const chunk = lz4Loose(data.subarray(p + 4, p + 4 + n), Math.min(8 << 20, maxOut - total));
      parts.push(chunk); total += chunk.length; p += 4 + n;
      if (total >= maxOut) break;
    }
    const out = new Uint8Array(total); let o = 0; for (const x of parts) { out.set(x, o); o += x.length; }
    return { compression: 'lz4-legacy', bytes: out };
  }
  return { compression: 'none', bytes: data };
}

// ---------------- Android Verified Boot ----------------
const AVB_ALGS: Record<number, { name: string; hash: 'sha256' | 'sha512' | null; bits: number }> = {
  0: { name: 'NONE', hash: null, bits: 0 }, 1: { name: 'SHA256_RSA2048', hash: 'sha256', bits: 2048 }, 2: { name: 'SHA256_RSA4096', hash: 'sha256', bits: 4096 },
  3: { name: 'SHA256_RSA8192', hash: 'sha256', bits: 8192 }, 4: { name: 'SHA512_RSA2048', hash: 'sha512', bits: 2048 }, 5: { name: 'SHA512_RSA4096', hash: 'sha512', bits: 4096 },
  6: { name: 'SHA512_RSA8192', hash: 'sha512', bits: 8192 },
};
/** SHA-1 of the AVB public key blobs of the AOSP test keys (external/avb/test/data/testkey_rsa*.pem). */
export const AVB_TEST_KEYS: Record<string, string> = {
  cdbb77177f731920bbe0a0f94f84d9038ae0617d: 'AOSP testkey_rsa2048', '2597c218aae470a130f61162feaae70afd97f011': 'AOSP testkey_rsa4096', '5227b569de003adc7f8ec3fc03e05dfbd969abad': 'AOSP testkey_rsa8192',
};

export type AvbDescriptor =
  | { tag: 'property'; offset: number; key: string; value: string }
  | { tag: 'hashtree'; offset: number; partition: string; imageSize: number; treeOffset: number; treeSize: number; dataBlockSize: number; hashBlockSize: number; fecRoots: number; hashAlgorithm: string; salt: string; rootDigest: string; flags: number }
  | { tag: 'hash'; offset: number; partition: string; imageSize: number; hashAlgorithm: string; salt: string; digest: string; flags: number; matches?: boolean | null }
  | { tag: 'kernel_cmdline'; offset: number; flags: number; cmdline: string }
  | { tag: 'chain_partition'; offset: number; partition: string; rollbackIndexLocation: number; publicKeySha1: string; flags: number }
  | { tag: 'unknown'; offset: number; type: string; size: number };

export interface VbMeta {
  offset: number; size: number; libavbVersion: string; algorithm: string; rollbackIndex: string; rollbackIndexLocation: number; flags: number;
  flagNames: string[]; releaseString: string; publicKeySha1?: string; publicKeyBits?: number; testKey?: string;
  hashMatches: boolean | null; signatureValid: boolean | null; descriptors: AvbDescriptor[];
}
export interface AvbFooter { offset: number; version: string; originalImageSize: number; vbmetaOffset: number; vbmetaSize: number }

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let r = 1n; base %= mod;
  while (exp > 0n) { if (exp & 1n) r = (r * base) % mod; base = (base * base) % mod; exp >>= 1n; }
  return r;
}
const bigOf = (b: Uint8Array): bigint => (b.length ? BigInt('0x' + toHex(b)) : 0n);
const DIGEST_INFO: Record<string, string> = { sha256: '3031300d060960864801650304020105000420', sha512: '3051300d060960864801650304020305000440' };

/** PKCS#1 v1.5 RSA check with exponent 65537, as AVB signs vbmeta. */
export function rsaPkcs1Verify(modulus: Uint8Array, signature: Uint8Array, hashName: 'sha256' | 'sha512', digestHex: string): boolean {
  const k = modulus.length;
  if (signature.length !== k || k < 128 || k > 1024) return false;
  const n = bigOf(modulus);
  const s = bigOf(signature);
  if (s >= n) return false;
  const m = modPow(s, 65537n, n).toString(16).padStart(k * 2, '0');
  const t = DIGEST_INFO[hashName] + digestHex;
  const ps = k * 2 - 6 - t.length;
  if (ps < 16) return false;
  return m === '0001' + 'f'.repeat(ps) + '00' + t;
}

export function parseVbmeta(b: Uint8Array, off = 0, limit = b.length): VbMeta {
  const v = new View(b, false);
  if (latin1(b.subarray(off, off + 4)) !== 'AVB0') throw new ParseError('not a vbmeta blob', off);
  v.need(off, 256);
  const authSize = v.u64n(off + 12), auxSize = v.u64n(off + 20), alg = v.u32(off + 28);
  if (256 + authSize + auxSize > limit - off || authSize > 1 << 20 || auxSize > 16 << 20) throw new ParseError('vbmeta blocks run past the image', off);
  const auth = off + 256, aux = auth + authSize;
  const ab = (o: number, n: number, blk: number, blkSize: number): Uint8Array | null => (o + n <= blkSize ? b.subarray(blk + o, blk + o + n) : null);
  const algo = AVB_ALGS[alg] ?? { name: `unknown ${alg}`, hash: null, bits: 0 };
  const flags = v.u32(off + 120);
  const meta: VbMeta = {
    offset: off, size: 256 + authSize + auxSize, libavbVersion: `${v.u32(off + 4)}.${v.u32(off + 8)}`, algorithm: algo.name,
    rollbackIndex: v.u64(off + 112).toString(), rollbackIndexLocation: v.u32(off + 124), flags,
    flagNames: [flags & 1 ? 'HASHTREE_DISABLED' : '', flags & 2 ? 'VERIFICATION_DISABLED' : ''].filter(Boolean),
    releaseString: v.cstr(off + 128, 48), hashMatches: null, signatureValid: null, descriptors: [],
  };
  const hash = ab(v.u64n(off + 32), v.u64n(off + 40), auth, authSize);
  const sig = ab(v.u64n(off + 48), v.u64n(off + 56), auth, authSize);
  const pk = ab(v.u64n(off + 64), v.u64n(off + 72), aux, auxSize);
  if (pk && pk.length >= 8) {
    meta.publicKeySha1 = sha1(pk);
    meta.publicKeyBits = new View(pk, false).u32(0);
    meta.testKey = AVB_TEST_KEYS[meta.publicKeySha1];
  }
  if (algo.hash && hash) {
    const signed = new Uint8Array(256 + auxSize);
    signed.set(b.subarray(off, off + 256)); signed.set(b.subarray(aux, aux + auxSize), 256);
    const d = algo.hash === 'sha256' ? sha256(signed) : sha512(signed);
    meta.hashMatches = d === toHex(hash);
    if (pk && sig && meta.publicKeyBits === algo.bits && pk.length >= 8 + algo.bits / 8) {
      try { meta.signatureValid = meta.hashMatches && rsaPkcs1Verify(pk.subarray(8, 8 + algo.bits / 8), sig, algo.hash, d); } catch { meta.signatureValid = false; }
    }
  }
  const dOff = v.u64n(off + 96), dSize = v.u64n(off + 104);
  if (dOff + dSize <= auxSize) {
    let p = aux + dOff;
    const end = p + dSize;
    while (p + 16 <= end && meta.descriptors.length < 1024) {
      const tag = Number(v.u64(p)), n = v.u64n(p + 8);
      const d = p + 16;
      if (d + n > end) break;
      try { meta.descriptors.push(descriptor(v, tag, d, n, p)); } catch (e) { meta.descriptors.push({ tag: 'unknown', offset: p, type: `bad ${tag}: ${(e as Error).message}`, size: n }); }
      p = d + n;
    }
  }
  return meta;
}

function descriptor(v: View, tag: number, d: number, n: number, at: number): AvbDescriptor {
  const s = (o: number, len: number): string => latin1(v.sub(o, len));
  if (tag === 0) { const kl = v.u64n(d), vl = v.u64n(d + 8); return { tag: 'property', offset: at, key: s(d + 16, Math.min(kl, n)), value: s(d + 16 + kl + 1, Math.min(vl, 4096)) }; }
  if (tag === 1) {
    const nl = v.u32(d + 88), sl = v.u32(d + 92), rl = v.u32(d + 96);
    const x = d + 164;
    return { tag: 'hashtree', offset: at, imageSize: v.u64n(d + 4), treeOffset: v.u64n(d + 12), treeSize: v.u64n(d + 20), dataBlockSize: v.u32(d + 28), hashBlockSize: v.u32(d + 32), fecRoots: v.u32(d + 36), hashAlgorithm: v.cstr(d + 56, 32), partition: s(x, nl), salt: toHex(v.sub(x + nl, sl)), rootDigest: toHex(v.sub(x + nl + sl, rl)), flags: v.u32(d + 100) };
  }
  if (tag === 2) {
    const nl = v.u32(d + 40), sl = v.u32(d + 44), dl = v.u32(d + 48);
    const x = d + 116;
    return { tag: 'hash', offset: at, imageSize: v.u64n(d), hashAlgorithm: v.cstr(d + 8, 32), partition: s(x, nl), salt: toHex(v.sub(x + nl, sl)), digest: toHex(v.sub(x + nl + sl, dl)), flags: v.u32(d + 52) };
  }
  if (tag === 3) { const len = v.u32(d + 4); return { tag: 'kernel_cmdline', offset: at, flags: v.u32(d), cmdline: s(d + 8, Math.min(len, 8192)) }; }
  if (tag === 4) {
    const nl = v.u32(d + 4), kl = v.u32(d + 8);
    const x = d + 76;
    return { tag: 'chain_partition', offset: at, rollbackIndexLocation: v.u32(d), partition: s(x, nl), publicKeySha1: sha1(v.sub(x + nl, kl)), flags: v.u32(d + 12) };
  }
  return { tag: 'unknown', offset: at, type: String(tag), size: n };
}

/** AVB footer at the end of a partition image, with its vbmeta parsed and the image hash descriptor checked. */
export function parseAvbFooter(b: Uint8Array): { footer: AvbFooter; vbmeta: VbMeta } | null {
  if (b.length < 64) return null;
  const f = b.length - 64;
  if (latin1(b.subarray(f, f + 4)) !== 'AVBf') return null;
  const v = new View(b, false);
  const footer: AvbFooter = { offset: f, version: `${v.u32(f + 4)}.${v.u32(f + 8)}`, originalImageSize: v.u64n(f + 12), vbmetaOffset: v.u64n(f + 20), vbmetaSize: v.u64n(f + 28) };
  if (footer.vbmetaOffset + footer.vbmetaSize > b.length) throw new ParseError('AVB footer points past the image', f);
  const vbmeta = parseVbmeta(b, footer.vbmetaOffset, footer.vbmetaOffset + footer.vbmetaSize);
  for (const d of vbmeta.descriptors) {
    if (d.tag !== 'hash') continue;
    if (d.imageSize > b.length || d.imageSize > footer.vbmetaOffset) { d.matches = null; continue; }
    const salt = d.salt.match(/../g)?.map((x) => parseInt(x, 16)) ?? [];
    const data = new Uint8Array(salt.length + d.imageSize);
    data.set(salt); data.set(b.subarray(0, d.imageSize), salt.length);
    d.matches = d.hashAlgorithm === 'sha256' ? sha256(data) === d.digest : d.hashAlgorithm === 'sha512' ? sha512(data) === d.digest : null;
  }
  return { footer, vbmeta };
}

// ---------------- tree ----------------
function vbmetaNode(m: VbMeta, label: string): FwNode {
  const sig = m.signatureValid === true ? 'signature ok' : m.signatureValid === false ? 'signature BAD' : m.algorithm === 'NONE' ? 'unsigned' : 'signature not checked';
  return {
    label, kind: 'avb.vbmeta', offset: m.offset, size: m.size,
    detail: `${m.algorithm}, ${sig}${m.testKey ? `, signed with the ${m.testKey}` : ''}${m.flagNames.length ? `, flags ${m.flagNames.join('|')}` : ''}, rollback ${m.rollbackIndex}`,
    status: m.signatureValid === false || m.hashMatches === false ? 'bad' : m.signatureValid ? 'ok' : 'unknown',
    props: { release: m.releaseString, publicKeySha1: m.publicKeySha1 ?? null, publicKeyBits: m.publicKeyBits ?? null, libavb: m.libavbVersion },
    children: m.descriptors.map((d): FwNode => {
      switch (d.tag) {
        case 'property': return { label: `property ${d.key}`, kind: 'avb.property', offset: d.offset, detail: d.value };
        case 'hash': return { label: `hash ${d.partition}`, kind: 'avb.hash', offset: d.offset, detail: `${d.hashAlgorithm} ${d.digest.slice(0, 16)}..., image size ${d.imageSize}`, status: d.matches === true ? 'ok' : d.matches === false ? 'bad' : undefined, props: { digest: d.digest, salt: d.salt } };
        case 'hashtree': return { label: `hashtree ${d.partition}`, kind: 'avb.hashtree', offset: d.offset, detail: `${d.hashAlgorithm}, root ${d.rootDigest.slice(0, 16)}..., ${d.imageSize} bytes, FEC roots ${d.fecRoots}` };
        case 'kernel_cmdline': return { label: 'kernel cmdline', kind: 'avb.cmdline', offset: d.offset, detail: d.cmdline.slice(0, 300) };
        case 'chain_partition': return { label: `chain ${d.partition}`, kind: 'avb.chain', offset: d.offset, detail: `rollback location ${d.rollbackIndexLocation}, key sha1 ${d.publicKeySha1}${AVB_TEST_KEYS[d.publicKeySha1] ? ` (${AVB_TEST_KEYS[d.publicKeySha1]})` : ''}` };
        default: return { label: `descriptor ${d.type}`, kind: 'avb.unknown', offset: d.offset, size: d.size };
      }
    }),
  };
}

async function ramdiskNode(b: Uint8Array, r: Region, label: string, maxEntries: number): Promise<FwNode> {
  const node: FwNode = { label, kind: 'android.ramdisk', offset: r.offset, size: r.size };
  if (!r.size || r.offset + r.size > b.length) return node;
  try {
    const u = await unpackRamdisk(b.subarray(r.offset, r.offset + r.size));
    const c = parseCpio(u.bytes, 0, 100000);
    node.detail = `${u.compression}${u.compression !== 'none' ? `, ${u.bytes.length} bytes unpacked` : ''}, cpio ${c.format || '?'} with ${c.entries.length} entries`;
    node.children = c.entries.slice(0, maxEntries).map((e) => ({ label: e.name, kind: `cpio.${e.type}`, size: e.size, inner: u.compression === 'none' ? undefined : { offset: e.offset, container: r.offset }, offset: u.compression === 'none' ? r.offset + e.offset : undefined, detail: e.target ? `-> ${e.target}` : `mode ${e.mode}` }));
    if (c.entries.length > maxEntries) node.children.push({ label: `... ${c.entries.length - maxEntries} more entries`, kind: 'more' });
  } catch (e) { node.detail = `could not unpack: ${(e as Error).message}`; }
  return node;
}

function dtbsNode(b: Uint8Array, r: Region, label: string): FwNode {
  const list = concatenatedDtbs(b, r.offset, r.size);
  return { label, kind: 'android.dtb', offset: r.offset, size: r.size, detail: `${list.length} device tree(s)`, children: list.map((d, i) => ({ label: `dtb ${i}${d.model ? `: ${d.model}` : ''}`, kind: 'fdt', offset: d.offset, size: d.size, detail: d.error ?? d.compatible?.join(', ') })) };
}

export async function androidBootTree(b: Uint8Array, opts: { maxEntries?: number } = {}): Promise<FwNode> {
  const maxEntries = opts.maxEntries ?? 500;
  const r = parseAndroidBoot(b);
  const kids: FwNode[] = [{ label: 'header', kind: 'android.header', offset: 0, size: r.headerSize, detail: `v${r.headerVersion}, page ${r.pageSize}${r.osVersion ? `, Android ${r.osVersion}, SPL ${r.osPatchLevel}` : ''}`, props: { cmdline: r.cmdline || null, name: r.name ?? null } }];
  kids.push({ label: 'kernel', kind: 'android.kernel', offset: r.kernel.offset, size: r.kernel.size, detail: r.kernel.format, props: { address: r.kernel.address !== undefined ? hx(r.kernel.address) : null } });
  kids.push(await ramdiskNode(b, r.ramdisk, 'ramdisk', maxEntries));
  if (r.second?.size) kids.push({ label: 'second stage', kind: 'android.second', offset: r.second.offset, size: r.second.size });
  if (r.recoveryDtbo?.size) {
    const n: FwNode = { label: 'recovery dtbo', kind: 'android.recovery-dtbo', offset: r.recoveryDtbo.offset, size: r.recoveryDtbo.size };
    try { n.children = dtTableTree(b, r.recoveryDtbo.offset).children; } catch { /* raw acpio or dtbo */ }
    kids.push(n);
  }
  if (r.dtb?.size) kids.push(dtbsNode(b, r.dtb, 'dtb'));
  if (r.bootSignature) {
    const n: FwNode = { label: 'boot signature', kind: 'android.boot-signature', offset: r.bootSignature.offset, size: r.bootSignature.size };
    try { if (r.bootSignature.offset + 4 <= b.length && latin1(b.subarray(r.bootSignature.offset, r.bootSignature.offset + 4)) === 'AVB0') Object.assign(n, vbmetaNode(parseVbmeta(b, r.bootSignature.offset, r.bootSignature.offset + r.bootSignature.size), 'boot signature (GKI)')); } catch { /* not vbmeta */ }
    kids.push(n);
  }
  const avb = parseAvbFooter(b);
  if (avb) kids.push({ label: 'AVB footer', kind: 'avb.footer', offset: avb.footer.offset, size: 64, detail: `AVB ${avb.footer.version}, image ${avb.footer.originalImageSize} bytes`, children: [vbmetaNode(avb.vbmeta, 'vbmeta')] });
  return {
    label: `Android boot image v${r.headerVersion}`, kind: 'android.boot', offset: 0, size: r.imageEnd,
    detail: `${r.kernel.format ?? 'no kernel'}, ramdisk ${r.ramdisk.size} bytes${r.truncated ? ', TRUNCATED' : ''}`,
    status: r.id?.matches === false ? 'bad' : r.id?.matches ? 'ok' : undefined,
    props: { id: r.id?.stored ?? null, idAlgorithm: r.id?.algorithm ?? null, idMatches: r.id?.matches ?? null, note: r.note ?? null },
    children: kids,
  };
}

export async function vendorBootTree(b: Uint8Array, opts: { maxEntries?: number } = {}): Promise<FwNode> {
  const maxEntries = opts.maxEntries ?? 500;
  const r = parseVendorBoot(b);
  const kids: FwNode[] = [{ label: 'header', kind: 'android.header', offset: 0, size: r.headerSize, detail: `v${r.headerVersion}, page ${r.pageSize}, name "${r.name}"`, props: { cmdline: r.cmdline || null, kernelAddress: hx(r.kernelAddress), ramdiskAddress: hx(r.ramdiskAddress) } }];
  if (r.ramdiskTable?.entries.length) {
    const vr: FwNode = { label: 'vendor ramdisks', kind: 'android.vendor-ramdisks', offset: r.vendorRamdisk.offset, size: r.vendorRamdisk.size, children: [] };
    for (const e of r.ramdiskTable.entries) { const n = await ramdiskNode(b, e, `${e.name || '(unnamed)'} [${e.type}]`, maxEntries); vr.children!.push(n); }
    kids.push(vr);
  } else kids.push(await ramdiskNode(b, r.vendorRamdisk, 'vendor ramdisk', maxEntries));
  if (r.dtb) kids.push(dtbsNode(b, r.dtb, 'dtb'));
  if (r.ramdiskTable) kids.push({ label: 'ramdisk table', kind: 'android.ramdisk-table', offset: r.ramdiskTable.offset, size: r.ramdiskTable.size, detail: `${r.ramdiskTable.entries.length} entries` });
  if (r.bootconfig) kids.push({ label: 'bootconfig', kind: 'android.bootconfig', offset: r.bootconfig.offset, size: r.bootconfig.size, detail: r.bootconfig.text.replace(/\s+/g, ' ').slice(0, 300) });
  const avb = parseAvbFooter(b);
  if (avb) kids.push({ label: 'AVB footer', kind: 'avb.footer', offset: avb.footer.offset, size: 64, detail: `AVB ${avb.footer.version}, image ${avb.footer.originalImageSize} bytes`, children: [vbmetaNode(avb.vbmeta, 'vbmeta')] });
  return { label: `Android vendor_boot v${r.headerVersion}`, kind: 'android.vendor-boot', offset: 0, size: r.imageEnd, detail: `${r.ramdiskTable?.entries.length ?? 1} ramdisk(s)${r.dtb ? ', dtb' : ''}${r.truncated ? ', TRUNCATED' : ''}`, children: kids };
}

export function dtTableTree(b: Uint8Array, off = 0): FwNode {
  const t = parseDtTable(b, off);
  return {
    label: `DT table v${t.version}`, kind: 'android.dt-table', offset: off, size: t.totalSize, detail: `${t.count} entries, page ${t.pageSize}`,
    children: t.entries.map((e) => ({
      label: `entry ${e.index}${e.model ? `: ${e.model}` : ''}`, kind: e.fragments ? 'fdt.overlay' : 'fdt', offset: e.offset, size: e.size,
      detail: e.error ?? [e.compatible?.join(', '), e.fragments ? `${e.fragments} fragments -> ${e.targets?.slice(0, 4).join(', ')}` : '', `id ${hx(e.id)} rev ${hx(e.rev)}`, e.compression && e.compression !== 'none' ? e.compression : ''].filter(Boolean).join('; '),
    })),
  };
}

export function vbmetaTree(b: Uint8Array): FwNode { const m = parseVbmeta(b, 0); return vbmetaNode(m, 'vbmeta image'); }

/** Drops trailing zero bytes from a hex digest (a loop, not a regex, so input length never matters). */
function trimZeroBytes(hex: string): string {
  let e = hex.length - (hex.length % 2);
  while (e >= 2 && hex[e - 1] === '0' && hex[e - 2] === '0') e -= 2;
  return hex.slice(0, e);
}

/** Board id words without the trailing zero words (keeps the first word). */
function trimZeroIds(ids: string[]): string {
  let e = ids.length;
  while (e > 1 && ids[e - 1] === '0') e--;
  return ids.slice(0, e).join(',');
}
