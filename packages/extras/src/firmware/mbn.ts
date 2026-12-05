// Qualcomm signed ELF images (MBN: modem, TrustZone, GPU zap shaders, DSP firmware). The
// program headers carry segment type bits in p_flags; the HASH segment holds an MBN header
// (v3, v5, v6 or v7), optional metadata, a table with one digest per program header, the
// signature and the certificate chain. Every digest is recomputed and compared, and the
// certificate chain is listed with Qualcomm's OU attestation fields (SW_ID, HW_ID, ...).

import { ParseError, View, toHex } from '../util.js';
import { sha1, sha256 } from '@revlens/core';
import { sha384 } from './sha512.js';
import { derAt, parseCertificate } from '../asn1.js';
import type { FwNode } from './fwtypes.js';
import { hx } from './fwtypes.js';

const SEG_TYPES = ['L4', 'AMSS', 'HASH', 'BOOT', 'L4BSP', 'SWAPPED', 'SWAP_POOL', 'PHDR'];
const MACHINES: Record<number, string> = { 40: 'ARM', 183: 'AArch64', 164: 'Hexagon', 243: 'RISC-V', 62: 'x86-64' };

export interface MbnSegment { index: number; type: number; offset: number; fileSize: number; vaddr: number; memSize: number; flags: number; segType: string; perms: string; digest?: string; digestOk?: boolean | null }
export interface MbnInfo {
  elfClass: 32 | 64; machine: string; entry: string; phoff: number; phnum: number; hashSegment: number;
  header: { version: number; offset: number; size: number; imageSize: number; codeSize: number; signatureSize: number; certChainSize: number; qtiSignatureSize?: number; qtiCertChainSize?: number; metadataQtiSize?: number; metadataSize?: number; imageId?: number };
  hashAlgorithm: string; segments: MbnSegment[]; verified: number; mismatched: number;
  signature?: { offset: number; size: number };
  certificates: { offset: number; subject: string; issuer: string; serial: string; signatureAlgorithm: string; notBefore: string | null; notAfter: string | null; sha256: string; attestation: Record<string, string> }[];
}

/** Find the hash segment of a Qualcomm ELF without throwing; null when it is a plain ELF. */
export function isQcomElf(b: Uint8Array): boolean {
  try { return parseMbn(b, { verify: false }) !== null; } catch { return false; }
}

export function parseMbn(b: Uint8Array, opts: { verify?: boolean } = {}): MbnInfo | null {
  const v = new View(b, true);
  if (b.length < 52 || v.u32(0, false) !== 0x7f454c46) throw new ParseError('not an ELF file');
  if (b[5] !== 1) throw new ParseError('big endian ELF is not a Qualcomm image');
  const is64 = b[4] === 2;
  const phoff = is64 ? v.u64n(0x20) : v.u32(0x1c);
  const phentsize = v.u16(is64 ? 0x36 : 0x2a), phnum = v.u16(is64 ? 0x38 : 0x2c);
  if (phnum === 0 || phnum > 4096 || phentsize < (is64 ? 56 : 32)) return null;
  v.need(phoff, phnum * phentsize);
  const segs: MbnSegment[] = [];
  for (let i = 0; i < phnum; i++) {
    const p = phoff + i * phentsize;
    const s = is64
      ? { type: v.u32(p), flags: v.u32(p + 4), offset: v.u64n(p + 8), vaddr: v.u64n(p + 16), fileSize: v.u64n(p + 32), memSize: v.u64n(p + 40) }
      : { type: v.u32(p), offset: v.u32(p + 4), vaddr: v.u32(p + 8), fileSize: v.u32(p + 16), memSize: v.u32(p + 20), flags: v.u32(p + 24) };
    const st = (s.flags >>> 24) & 7;
    segs.push({ index: i, ...s, segType: SEG_TYPES[st] ?? String(st), perms: `${s.flags & 4 ? 'r' : '-'}${s.flags & 2 ? 'w' : '-'}${s.flags & 1 ? 'x' : '-'}` });
  }
  const hi = segs.findIndex((s) => s.segType === 'HASH' && s.type === 0 && s.fileSize >= 40);
  if (hi < 0) return null;
  const hs = segs[hi]!;
  if (!v.has(hs.offset, hs.fileSize)) throw new ParseError('hash segment runs past the file', hs.offset);
  const h = hs.offset;
  const version = v.u32(h + 4);
  if (![3, 5, 6, 7, 8].includes(version)) throw new ParseError(`unknown MBN header version ${version}`, h + 4);
  const header: MbnInfo['header'] = { version, offset: h, size: version >= 6 ? 48 : 40, imageSize: v.u32(h + 16), codeSize: v.u32(h + 20), signatureSize: v.u32(h + 28), certChainSize: v.u32(h + 36) };
  if (version === 3) header.imageId = v.u32(h);
  else { header.qtiSignatureSize = v.u32(h + 8); header.qtiCertChainSize = v.u32(h + 12); }
  let tableOff = h + header.size;
  if (version >= 6) { header.metadataQtiSize = v.u32(h + 40); header.metadataSize = v.u32(h + 44); tableOff += header.metadataQtiSize + header.metadataSize; }
  const hl = header.codeSize / phnum;
  const alg = hl === 48 ? 'sha384' : hl === 32 ? 'sha256' : hl === 20 ? 'sha1' : '';
  const info: MbnInfo = { elfClass: is64 ? 64 : 32, machine: MACHINES[v.u16(0x12)] ?? String(v.u16(0x12)), entry: hx(is64 ? v.u64(0x18) : v.u32(0x18)), phoff, phnum, hashSegment: hi, header, hashAlgorithm: alg || `unknown (${header.codeSize} bytes for ${phnum} headers)`, segments: segs, verified: 0, mismatched: 0, certificates: [] };
  if (alg && tableOff + header.codeSize <= h + hs.fileSize) {
    const H = alg === 'sha384' ? sha384 : alg === 'sha256' ? sha256 : sha1;
    const zero = '0'.repeat(hl * 2);
    for (const s of segs) {
      const d = toHex(v.sub(tableOff + s.index * hl, hl));
      s.digest = d;
      if (opts.verify === false) continue;
      let data: Uint8Array | null;
      if (s.index === hi) { s.digestOk = d === zero ? true : null; continue; }
      if (s.segType === 'PHDR' || s.index === 0 && s.type === 0 && s.offset === 0) data = b.subarray(0, phoff + phnum * phentsize);
      else data = v.has(s.offset, s.fileSize) ? b.subarray(s.offset, s.offset + s.fileSize) : null;
      if (!data) { s.digestOk = null; continue; }
      s.digestOk = data.length === 0 ? d === zero || d === H(data) : d === H(data) || (d === zero && s.fileSize === 0);
      if (s.digestOk) info.verified++; else info.mismatched++;
    }
    let p = tableOff + header.codeSize;
    if (header.signatureSize && p + header.signatureSize <= h + hs.fileSize) { info.signature = { offset: p, size: header.signatureSize }; p += header.signatureSize; }
    const certEnd = Math.min(h + hs.fileSize, p + header.certChainSize);
    while (p + 4 < certEnd && info.certificates.length < 8) {
      if (b[p] !== 0x30) break;
      try {
        const d = derAt(b, p, certEnd);
        const c = parseCertificate(d);
        const ou = c.subjectFields.OU ?? '';
        const attestation: Record<string, string> = {};
        for (const part of ou.split(/,\s*/)) { const m = /^(\d\d) ([0-9A-Fa-f]+) (\S+)$/.exec(part.trim()); if (m) attestation[m[3]!] = m[2]!; }
        info.certificates.push({ offset: p, subject: c.subject, issuer: c.issuer, serial: c.serial, signatureAlgorithm: c.signatureAlgorithm, notBefore: c.notBefore, notAfter: c.notAfter, sha256: c.sha256, attestation });
        p = d.end;
      } catch { break; }
    }
  }
  return info;
}

export function mbnTree(m: MbnInfo): FwNode {
  const leaf = m.certificates[0];
  return {
    label: `Qualcomm signed ELF (MBN v${m.header.version})`, kind: 'mbn', offset: 0,
    detail: `${m.machine} ELF${m.elfClass}, ${m.phnum} segments, ${m.hashAlgorithm} hash table: ${m.verified} ok, ${m.mismatched} mismatched${leaf ? `, signed by ${leaf.subject}` : ', unsigned'}`,
    status: m.mismatched ? 'bad' : m.verified ? 'ok' : 'unknown',
    props: { entry: m.entry, swId: leaf?.attestation.SW_ID ?? null, hwId: leaf?.attestation.HW_ID ?? null, debug: leaf?.attestation.DEBUG ?? null, oemId: leaf?.attestation.OEM_ID ?? null },
    children: [
      { label: 'hash segment header', kind: 'mbn.header', offset: m.header.offset, size: m.header.size, detail: `v${m.header.version}, image ${m.header.imageSize} bytes, table ${m.header.codeSize}, signature ${m.header.signatureSize}, cert chain ${m.header.certChainSize}${m.header.metadataSize ? `, metadata ${m.header.metadataSize}` : ''}` },
      ...m.segments.map((s): FwNode => ({
        label: `segment ${s.index} ${s.segType}`, kind: 'mbn.segment', offset: s.offset, size: s.fileSize,
        detail: `type ${s.type}, ${s.perms}, vaddr ${hx(s.vaddr)}, mem ${s.memSize}${s.digest ? `, digest ${s.digest.slice(0, 16)}...` : ''}`,
        status: s.digestOk === true ? 'ok' : s.digestOk === false ? 'bad' : undefined,
      })),
      ...(m.signature ? [{ label: 'signature', kind: 'mbn.signature', offset: m.signature.offset, size: m.signature.size } as FwNode] : []),
      ...m.certificates.map((c): FwNode => ({ label: `certificate ${c.subject}`, kind: 'x509', offset: c.offset, detail: `issuer ${c.issuer}, ${c.signatureAlgorithm}${Object.keys(c.attestation).length ? `, ${Object.entries(c.attestation).map(([k, v]) => `${k}=${v}`).join(' ')}` : ''}` })),
    ],
  };
}
