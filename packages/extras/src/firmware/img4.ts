// Apple Image4 containers: IMG4, IM4P (payload with type, description, keybags and
// compression info, LZSS "complzss" payloads unpacked and checked with Adler-32), IM4M (the
// signed manifest: properties, per image digests, certificate chain, RSA signature check) and
// IM4R (restore info / boot nonce). When an IMG4 carries both a payload and a manifest, the
// manifest digest for the payload type is checked against the payload's own DER bytes.

import { ParseError, toHex, latin1 } from '../util.js';
import { sha1 } from '@revlens/core';
import { sha384 } from './sha512.js';
import { derAt, children as derChildren, parseCertificate, type Certificate } from '../asn1.js';
import type { FwNode } from './fwtypes.js';

interface D { tag: number; cls: number; constructed: boolean; start: number; hdr: number; end: number; len: number }

/** DER element reader that also accepts Image4's 4 character private tags (five tag bytes). */
function der(b: Uint8Array, off: number, limit: number): D {
  if (off + 2 > limit) throw new ParseError('DER header out of range', off);
  const t = b[off] as number;
  let p = off + 1;
  let tag = t & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    for (let i = 0; ; i++) {
      if (i >= 5 || p >= limit) throw new ParseError('DER tag too long', off);
      const c = b[p++] as number;
      tag = tag * 128 + (c & 0x7f);
      if (!(c & 0x80)) break;
    }
  }
  if (p >= limit) throw new ParseError('DER length out of range', off);
  const l0 = b[p++] as number;
  let len = 0;
  if (l0 < 0x80) len = l0;
  else {
    const n = l0 & 0x7f;
    if (n === 0 || n > 4) throw new ParseError('unsupported DER length', off);
    for (let i = 0; i < n; i++) { if (p >= limit) throw new ParseError('DER length out of range', off); len = len * 256 + (b[p++] as number); }
  }
  if (p + len > limit) throw new ParseError('DER content out of range', off);
  return { tag, cls: t >> 6, constructed: (t & 0x20) !== 0, start: off, hdr: p, len, end: p + len };
}
function kids(b: Uint8Array, d: D, max = 4096): D[] {
  const out: D[] = [];
  for (let p = d.hdr; p < d.end;) { const c = der(b, p, d.end); out.push(c); p = c.end; if (out.length > max) throw new ParseError('too many DER children', p); }
  return out;
}
const ia5 = (b: Uint8Array, d: D): string => latin1(b.subarray(d.hdr, d.end));
function intOf(b: Uint8Array, d: D): number | string {
  const c = b.subarray(d.hdr, d.end);
  if (c.length <= 6) { let v = 0; for (const x of c) v = v * 256 + x; return v; }
  return '0x' + toHex(c);
}

export type Img4Value = string | number | boolean;
export interface Im4p {
  offset: number; size: number; type: string; description: string; sha1: string; sha384: string;
  payload: { offset: number; size: number; compression: string; encrypted: boolean; kind: string; unpackedSize?: number; adler32Ok?: boolean | null };
  keybags: { type: number | string; iv: string; key: string }[]; compressionInfo?: { algorithm: number | string; size: number | string };
}
export interface Im4mImage { tag: string; digest?: string; props: Record<string, Img4Value> }
export interface Im4m {
  offset: number; size: number; version: number | string; properties: Record<string, Img4Value>; images: Im4mImage[];
  signature: { offset: number; size: number; valid: boolean | null; algorithm?: string };
  certificates: (Pick<Certificate, 'subject' | 'issuer' | 'serial' | 'notBefore' | 'notAfter' | 'signatureAlgorithm' | 'publicKeyAlgorithm' | 'sha256'> & { offset: number })[];
}
export interface Img4 { kind: 'IMG4' | 'IM4P' | 'IM4M' | 'IM4R'; offset: number; size: number; im4p?: Im4p; im4m?: Im4m; im4r?: { offset: number; props: Record<string, Img4Value> }; payloadDigest?: { tag: string; algorithm: string; matches: boolean } }

function propValue(b: Uint8Array, d: D): Img4Value {
  if (d.cls === 0 && d.tag === 2) return intOf(b, d);
  if (d.cls === 0 && d.tag === 1) return b[d.hdr] !== 0;
  if (d.cls === 0 && (d.tag === 22 || d.tag === 12)) return ia5(b, d);
  return toHex(b.subarray(d.hdr, Math.min(d.end, d.hdr + 64))) + (d.len > 64 ? '...' : '');
}

/** A SET of private tagged entries, each SEQUENCE { IA5String name, value }. Nested SETs recurse one level. */
function propSet(b: Uint8Array, set: D): { name: string; value?: Img4Value; nested?: Record<string, Img4Value>; raw?: D }[] {
  const out: { name: string; value?: Img4Value; nested?: Record<string, Img4Value>; raw?: D }[] = [];
  for (const e of kids(b, set)) {
    const inner = e.constructed ? kids(b, e)[0] : undefined;
    if (!inner || inner.tag !== 16) continue;
    const [n, v] = kids(b, inner);
    if (!n || !v) continue;
    const name = ia5(b, n);
    if (v.tag === 17 && v.constructed) {
      const nested: Record<string, Img4Value> = {};
      for (const x of propSet(b, v)) if (x.value !== undefined) nested[x.name] = x.value;
      out.push({ name, nested, raw: v });
    } else out.push({ name, value: propValue(b, v), raw: v });
  }
  return out;
}

const DIGEST_INFO: Record<string, string> = { sha1: '3021300906052b0e03021a05000414', sha384: '3041300d060960864801650304020205000430' };
function modPow(base: bigint, exp: bigint, mod: bigint): bigint { let r = 1n; base %= mod; while (exp > 0n) { if (exp & 1n) r = (r * base) % mod; base = (base * base) % mod; exp >>= 1n; } return r; }
function rsaKey(spki: Uint8Array): { n: bigint; e: bigint; bytes: number } | null {
  try {
    const top = derAt(spki, 0);
    const [, bits] = derChildren(top);
    if (!bits || bits.tag !== 3) return null;
    const seq = derAt(spki, bits.hdr + 1, bits.end);
    const [n, e] = derChildren(seq);
    if (!n || !e) return null;
    let nb = spki.subarray(n.hdr, n.end);
    while (nb.length > 1 && nb[0] === 0) nb = nb.subarray(1);
    return { n: BigInt('0x' + toHex(nb)), e: BigInt('0x' + toHex(spki.subarray(e.hdr, e.end))), bytes: nb.length };
  } catch { return null; }
}

function adler32(b: Uint8Array): number { let a = 1, s = 0; for (let i = 0; i < b.length; i++) { a = (a + (b[i] as number)) % 65521; s = (s + a) % 65521; } return ((s << 16) | a) >>> 0; }

/** Apple's LZSS (4 KiB window, 18 byte matches, ring buffer primed with spaces), as used by complzss kernelcaches. */
export function lzssDecode(src: Uint8Array, outSize: number): Uint8Array {
  const N = 4096, F = 18, T = 2;
  const ring = new Uint8Array(N).fill(0x20);
  let r = N - F, flags = 0, i = 0, o = 0;
  const out = new Uint8Array(outSize);
  while (o < outSize) {
    if (((flags >>>= 1) & 0x100) === 0) { if (i >= src.length) break; flags = (src[i++] as number) | 0xff00; }
    if (flags & 1) {
      if (i >= src.length) break;
      const c = src[i++] as number;
      out[o++] = c; ring[r] = c; r = (r + 1) & (N - 1);
    } else {
      if (i + 1 >= src.length) break;
      const a = src[i++] as number, b2 = src[i++] as number;
      const pos = a | ((b2 & 0xf0) << 4), len = (b2 & 0x0f) + T;
      for (let k = 0; k <= len && o < outSize; k++) { const c = ring[(pos + k) & (N - 1)] as number; out[o++] = c; ring[r] = c; r = (r + 1) & (N - 1); }
    }
  }
  return out.subarray(0, o);
}

function sniffPayload(b: Uint8Array): string {
  const m = b.length >= 4 ? ((b[0] as number) | ((b[1] as number) << 8) | ((b[2] as number) << 16) | ((b[3] as number) << 24)) >>> 0 : 0;
  if (m === 0xfeedfacf) return 'Mach-O 64-bit';
  if (m === 0xfeedface) return 'Mach-O 32-bit';
  if (m === 0xbebafeca) return 'Mach-O fat';
  const s = latin1(b.subarray(0, 0x300));
  if (/iBoot|iBEC|iBSS|LLB/.test(s)) return 'iBoot family';
  if (b[0] === 0x30) return 'DER';
  return 'raw';
}

function parseIm4p(b: Uint8Array, d: D, maxUnpack: number): Im4p {
  const k = kids(b, d, 16);
  if (k.length < 4 || ia5(b, k[0]!) !== 'IM4P') throw new ParseError('not an IM4P', d.start);
  const data = k[3]!;
  const raw = b.subarray(d.start, d.end);
  const pb = b.subarray(data.hdr, data.end);
  const p: Im4p = {
    offset: d.start, size: d.end - d.start, type: ia5(b, k[1]!), description: ia5(b, k[2]!), sha1: sha1(raw), sha384: sha384(raw),
    payload: { offset: data.hdr, size: data.len, compression: 'none', encrypted: false, kind: 'raw' }, keybags: [],
  };
  for (const extra of k.slice(4)) {
    if (extra.tag === 4) {
      // keybags: OCTET STRING wrapping SEQUENCE OF SEQUENCE { INTEGER type, OCTET iv, OCTET key }
      try {
        const seq = der(b, extra.hdr, extra.end);
        for (const kb of kids(b, seq, 16)) {
          const [t, iv, key] = kids(b, kb);
          if (t && iv && key) p.keybags.push({ type: intOf(b, t), iv: toHex(b.subarray(iv.hdr, iv.end)), key: toHex(b.subarray(key.hdr, key.end)) });
        }
      } catch { /* malformed keybag */ }
    } else if (extra.tag === 16) {
      const [alg, size] = kids(b, extra);
      if (alg && size) p.compressionInfo = { algorithm: intOf(b, alg), size: intOf(b, size) };
    }
  }
  p.payload.encrypted = p.keybags.length > 0;
  const magic = latin1(pb.subarray(0, 8));
  if (magic === 'complzss' && pb.length >= 0x180) {
    p.payload.compression = 'lzss';
    const dv = new DataView(pb.buffer, pb.byteOffset, 20);
    const adler = dv.getUint32(8), usize = dv.getUint32(12), csize = dv.getUint32(16);
    p.payload.unpackedSize = usize;
    if (usize <= maxUnpack && 0x180 + csize <= pb.length) {
      const out = lzssDecode(pb.subarray(0x180, 0x180 + csize), usize);
      p.payload.adler32Ok = out.length === usize ? adler32(out) === adler : false;
      p.payload.kind = sniffPayload(out);
    } else p.payload.adler32Ok = null;
  } else if (/^bvx[12n-]/.test(magic.slice(0, 4))) { p.payload.compression = 'lzfse'; p.payload.kind = 'not unpacked (LZFSE)'; }
  else if (p.payload.encrypted) p.payload.kind = 'encrypted';
  else p.payload.kind = sniffPayload(pb);
  if (p.compressionInfo && p.payload.compression === 'none') p.payload.compression = p.compressionInfo.algorithm === 1 ? 'lzfse (declared)' : `algorithm ${p.compressionInfo.algorithm}`;
  return p;
}

function parseIm4m(b: Uint8Array, d: D): Im4m {
  const k = kids(b, d, 16);
  if (k.length < 4 || ia5(b, k[0]!) !== 'IM4M') throw new ParseError('not an IM4M', d.start);
  const body = k[2]!, sig = k[3]!, certs = k[4];
  const m: Im4m = { offset: d.start, size: d.end - d.start, version: intOf(b, k[1]!), properties: {}, images: [], signature: { offset: sig.hdr, size: sig.len, valid: null }, certificates: [] };
  // body: SET { [MANB] SEQUENCE { "MANB", SET { [MANP] ..., [krnl] ..., ... } } }
  for (const entry of propSet(b, body)) {
    if (entry.name !== 'MANB' || !entry.raw) continue;
    for (const x of propSet(b, entry.raw)) {
      if (x.name === 'MANP') Object.assign(m.properties, x.nested ?? {});
      else if (x.nested) { const { DGST, ...rest } = x.nested; m.images.push({ tag: x.name, digest: typeof DGST === 'string' ? DGST.replace(/\.\.\.$/, '') : undefined, props: rest }); }
    }
  }
  const leafs: Certificate[] = [];
  if (certs) {
    let list = certs;
    if (certs.tag === 4) { try { list = der(b, certs.hdr, certs.end); } catch { /* not wrapped */ } }
    for (const c of kids(b, list, 16)) {
      try {
        const cd = derAt(b, c.start, c.end);
        const pc = parseCertificate(cd);
        leafs.push(pc);
        m.certificates.push({ subject: pc.subject, issuer: pc.issuer, serial: pc.serial, notBefore: pc.notBefore, notAfter: pc.notAfter, signatureAlgorithm: pc.signatureAlgorithm, publicKeyAlgorithm: pc.publicKeyAlgorithm, sha256: pc.sha256, offset: c.start });
      } catch { /* not a certificate */ }
    }
  }
  // the manifest signature covers the DER of the body SET; the signing key is the last certificate
  const leaf = leafs[leafs.length - 1];
  const key = leaf?.publicKeyAlgorithm === 'rsaEncryption' && leaf.spki ? rsaKey(leaf.spki) : null;
  if (key && sig.len === key.bytes && key.bytes >= 128 && key.bytes <= 1024) {
    const signed = b.subarray(body.start, body.end);
    const m2 = modPow(BigInt('0x' + toHex(b.subarray(sig.hdr, sig.end))), key.e, key.n).toString(16).padStart(key.bytes * 2, '0');
    m.signature.valid = false;
    for (const [alg, digest] of [['sha384', sha384(signed)], ['sha1', sha1(signed)]] as const) {
      const t = DIGEST_INFO[alg] + digest;
      if (m2 === '0001' + 'f'.repeat(key.bytes * 2 - 6 - t.length) + '00' + t) { m.signature.valid = true; m.signature.algorithm = `RSA-${key.bytes * 8} ${alg.toUpperCase()}`; break; }
    }
  }
  return m;
}

export function looksImg4(b: Uint8Array): boolean {
  if (b[0] !== 0x30 || b.length < 16) return false;
  try {
    const top = der(b, 0, b.length);
    const first = der(b, top.hdr, top.end);
    if (first.tag !== 22 || first.len !== 4) return false;
    return ['IMG4', 'IM4P', 'IM4M', 'IM4R'].includes(ia5(b, first));
  } catch { return false; }
}

export function parseImg4(b: Uint8Array, opts: { maxUnpack?: number } = {}): Img4 {
  const maxUnpack = opts.maxUnpack ?? 64 << 20;
  const top = der(b, 0, b.length);
  if (top.tag !== 16) throw new ParseError('Image4 must start with a SEQUENCE', 0);
  const first = der(b, top.hdr, top.end);
  const kind = ia5(b, first);
  const out: Img4 = { kind: kind as Img4['kind'], offset: 0, size: top.end };
  if (kind === 'IM4P') out.im4p = parseIm4p(b, top, maxUnpack);
  else if (kind === 'IM4M') out.im4m = parseIm4m(b, top);
  else if (kind === 'IM4R') out.im4r = parseIm4r(b, top);
  else if (kind === 'IMG4') {
    const k = kids(b, top, 8);
    if (k[1]?.tag === 16) out.im4p = parseIm4p(b, k[1], maxUnpack);
    for (const x of k.slice(2)) {
      if (x.cls !== 2 || !x.constructed) continue;
      const inner = der(b, x.hdr, x.end);
      if (x.tag === 0) out.im4m = parseIm4m(b, inner);
      if (x.tag === 1) out.im4r = parseIm4r(b, inner);
    }
    if (out.im4p && out.im4m) {
      const img = out.im4m.images.find((i) => i.tag === out.im4p!.type);
      if (img?.digest) out.payloadDigest = { tag: img.tag, algorithm: img.digest.length === 40 ? 'sha1' : 'sha384', matches: img.digest === (img.digest.length === 40 ? out.im4p.sha1 : out.im4p.sha384) };
    }
  } else throw new ParseError(`unknown Image4 kind ${kind}`, first.start);
  return out;
}

function parseIm4r(b: Uint8Array, d: D): { offset: number; props: Record<string, Img4Value> } {
  const k = kids(b, d, 8);
  const props: Record<string, Img4Value> = {};
  if (k[1]) for (const x of propSet(b, k[1])) if (x.value !== undefined) props[x.name] = x.value;
  return { offset: d.start, props };
}

export function img4Tree(r: Img4): FwNode {
  const kids2: FwNode[] = [];
  if (r.im4p) {
    const p = r.im4p;
    kids2.push({
      label: `IM4P ${p.type}`, kind: 'img4.im4p', offset: p.offset, size: p.size, detail: `"${p.description}", ${p.payload.kind}, ${p.payload.compression}${p.payload.encrypted ? ', encrypted' : ''}`,
      status: p.payload.adler32Ok === false ? 'bad' : p.payload.adler32Ok ? 'ok' : undefined,
      props: { sha384: p.sha384, sha1: p.sha1, unpackedSize: p.payload.unpackedSize ?? null },
      children: [
        { label: 'payload', kind: 'img4.payload', offset: p.payload.offset, size: p.payload.size, detail: p.payload.adler32Ok === undefined ? p.payload.kind : `${p.payload.kind}, Adler-32 ${p.payload.adler32Ok ? 'ok' : p.payload.adler32Ok === null ? 'not checked' : 'BAD'}` },
        ...p.keybags.map((k): FwNode => ({ label: `keybag type ${k.type}`, kind: 'img4.keybag', detail: `iv ${k.iv.slice(0, 32)}, key ${k.key.slice(0, 16)}...` })),
      ],
    });
  }
  if (r.im4m) {
    const m = r.im4m;
    kids2.push({
      label: 'IM4M manifest', kind: 'img4.im4m', offset: m.offset, size: m.size,
      detail: `${m.images.length} image digests, ${m.certificates.length} certificate(s), signature ${m.signature.valid === true ? `ok (${m.signature.algorithm})` : m.signature.valid === false ? 'BAD' : 'not checked'}`,
      status: m.signature.valid === true ? 'ok' : m.signature.valid === false ? 'bad' : undefined,
      props: Object.fromEntries(Object.entries(m.properties).slice(0, 40).map(([k, v]) => [k, v])),
      children: [
        ...m.images.map((i): FwNode => ({ label: i.tag, kind: 'img4.image-digest', detail: i.digest ? `digest ${i.digest}` : 'no digest', props: Object.fromEntries(Object.entries(i.props).slice(0, 20)), status: r.payloadDigest?.tag === i.tag ? (r.payloadDigest.matches ? 'ok' : 'bad') : undefined })),
        ...m.certificates.map((c): FwNode => ({ label: `certificate ${c.subject}`, kind: 'x509', offset: c.offset, detail: `issuer ${c.issuer}, ${c.signatureAlgorithm}, valid ${c.notBefore ?? '?'} to ${c.notAfter ?? '?'}` })),
        { label: 'signature', kind: 'img4.signature', offset: m.signature.offset, size: m.signature.size },
      ],
    });
  }
  if (r.im4r) kids2.push({ label: 'IM4R restore info', kind: 'img4.im4r', offset: r.im4r.offset, props: r.im4r.props, detail: Object.entries(r.im4r.props).map(([k, v]) => `${k}=${v}`).join(', ') });
  return {
    label: r.kind, kind: 'img4', offset: 0, size: r.size,
    detail: [r.im4p ? `payload ${r.im4p.type}` : '', r.im4m ? `manifest${r.im4m.properties.ECID !== undefined ? ` ECID ${r.im4m.properties.ECID}` : ''}` : '', r.payloadDigest ? `payload digest ${r.payloadDigest.matches ? 'matches' : 'DOES NOT MATCH'} the manifest` : ''].filter(Boolean).join(', '),
    status: r.payloadDigest ? (r.payloadDigest.matches ? 'ok' : 'bad') : undefined, children: kids2,
  };
}
