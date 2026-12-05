// Android A/B OTA payload.bin ("CrAU"): header, DeltaArchiveManifest (protobuf, field numbers
// from AOSP update_engine's update_metadata.proto), partitions, install operations, dynamic
// partition groups and signature blobs. Accepts a bare payload.bin or a full OTA zip that
// stores it. Operation data hashes are checked on request, within a byte budget.

import { ParseError, View, latin1, toHex } from '../util.js';
import { sha256 } from '@revlens/core';
import { PbMsg } from './protobuf.js';
import type { FwNode } from './fwtypes.js';
import { hx } from './fwtypes.js';

export const OP_TYPES: Record<number, string> = {
  0: 'REPLACE', 1: 'REPLACE_BZ', 2: 'MOVE', 3: 'BSDIFF', 4: 'SOURCE_COPY', 5: 'SOURCE_BSDIFF', 6: 'ZERO', 7: 'DISCARD', 8: 'REPLACE_XZ',
  9: 'PUFFDIFF', 10: 'BROTLI_BSDIFF', 11: 'ZUCCHINI', 12: 'LZ4DIFF_BSDIFF', 13: 'LZ4DIFF_PUFFDIFF',
};
const SOURCE_OPS = new Set([2, 3, 4, 5, 9, 10, 11, 12, 13]);

export interface Extent { start: number; blocks: number }
export interface PayloadOp {
  index: number; type: string; dataOffset?: number; dataLength?: number;
  /** absolute file offset of this operation's data blob */
  fileOffset?: number;
  dst: Extent[]; src: Extent[]; dataSha256?: string; srcSha256?: string;
  /** result of hashing the data blob, when verification ran */
  dataSha256Ok?: boolean;
}
export interface PayloadPartition {
  name: string; newSize?: number; newHash?: string; oldSize?: number; oldHash?: string; version?: string; filesystemType?: string;
  runPostinstall?: boolean; postinstallPath?: string; hashTreeAlgorithm?: string; fecRoots?: number; estimateCowSize?: number;
  operations: number; opTypes: Record<string, number>; dataBytes: number; dstBlocks: number; mergeOperations: number;
  ops?: PayloadOp[];
}
export interface OtaPayload {
  offset: number; version: number; manifestOffset: number; manifestSize: number; metadataSignatureOffset: number; metadataSignatureSize: number;
  dataOffset: number; blockSize: number; minorVersion: number; kind: 'full' | 'delta'; partialUpdate: boolean; maxTimestamp?: string;
  securityPatchLevel?: string; signatures?: { offset: number; size: number; count: number; sizes: number[] };
  metadataSignatures?: number; partitions: PayloadPartition[];
  dynamicPartitions?: { groups: { name: string; size?: number; partitions: string[] }[]; snapshotEnabled?: boolean; vabcEnabled?: boolean; vabcCompression?: string; cowVersion?: number };
  apex: { name?: string; version?: number; compressed?: boolean; decompressedSize?: number }[];
  /** end of the last data blob the manifest references, relative to the file */
  dataEnd: number; truncated: boolean;
  verification?: { checked: number; ok: number; bad: { partition: string; op: number; offset?: number }[]; skippedBytes: number };
  zip?: { member: string; offset: number; size: number; properties?: Record<string, string>; fileHashOk?: boolean | null; metadataHashOk?: boolean | null };
}

/** Locate a stored (uncompressed) member in a zip by name, reading only the central directory. */
export function findStoredZipMember(b: Uint8Array, name: string): { offset: number; size: number; method: number } | null {
  const v = new View(b, true);
  let eocd = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (v.u32(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) return null;
  const n = v.u16(eocd + 10);
  let p = v.u32(eocd + 16);
  for (let k = 0; k < n && k < 100000; k++) {
    if (!v.has(p, 46) || v.u32(p) !== 0x02014b50) return null;
    const method = v.u16(p + 10), csize = v.u32(p + 20);
    const nl = v.u16(p + 28), el = v.u16(p + 30), cl = v.u16(p + 32);
    const lho = v.u32(p + 42);
    if (latin1(v.sub(p + 46, nl)) === name) {
      if (!v.has(lho, 30) || v.u32(lho) !== 0x04034b50) return null;
      const data = lho + 30 + v.u16(lho + 26) + v.u16(lho + 28);
      if (!v.has(data, csize)) return null;
      return { offset: data, size: csize, method };
    }
    p += 46 + nl + el + cl;
  }
  return null;
}

function b64(hex: string): string {
  let s = '';
  for (let i = 0; i < hex.length; i += 2) s += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
  return btoa(s);
}

const extents = (ms: PbMsg[]): Extent[] => ms.map((m) => ({ start: m.num(1) ?? 0, blocks: m.num(2) ?? 0 }));

export interface PayloadOptions {
  /** hash operation data blobs against data_sha256_hash */
  verify?: boolean;
  /** stop hashing after this many bytes (default 256 MiB) */
  verifyBudget?: number;
  /** include per operation detail for these partitions (or all when true), capped by maxOps */
  ops?: boolean | string[];
  maxOps?: number;
}

export function parsePayload(input: Uint8Array, opts: PayloadOptions = {}): OtaPayload {
  let b = input;
  let base = 0;
  let zip: OtaPayload['zip'];
  if (latin1(b.subarray(0, 4)) !== 'CrAU') {
    const m = b[0] === 0x50 && b[1] === 0x4b ? findStoredZipMember(b, 'payload.bin') : null;
    if (!m) throw new ParseError('not an OTA payload (no CrAU magic and no stored payload.bin)');
    if (m.method !== 0) throw new ParseError('payload.bin in this zip is compressed; OTA zips store it uncompressed');
    base = m.offset;
    zip = { member: 'payload.bin', offset: m.offset, size: m.size };
    const props = findStoredZipMember(input, 'payload_properties.txt');
    if (props && props.method === 0 && props.size < 4096) {
      const text = latin1(input.subarray(props.offset, props.offset + props.size));
      zip.properties = Object.fromEntries(text.split(/\r?\n/).filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
    }
    b = input.subarray(m.offset, m.offset + m.size);
  }
  const v = new View(b, false);
  const version = v.u64n(4);
  if (version !== 1 && version !== 2) throw new ParseError(`unsupported payload version ${version}`, base + 4);
  const manifestSize = v.u64n(12);
  const sigSize = version === 2 ? v.u32(20) : 0;
  const manifestOffset = version === 2 ? 24 : 20;
  if (manifestSize > 64 << 20) throw new ParseError(`manifest of ${manifestSize} bytes is over the 64 MiB cap`, base + 12);
  v.need(manifestOffset, manifestSize);
  const dataOffset = manifestOffset + manifestSize + sigSize;
  const man = PbMsg.parse(b.subarray(manifestOffset, manifestOffset + manifestSize), base + manifestOffset, 5_000_000);
  const blockSize = man.num(3) ?? 4096;
  const maxOps = opts.maxOps ?? 5000;
  let opBudget = maxOps;
  const wantOps = (n: string): boolean => opts.ops === true || (Array.isArray(opts.ops) && opts.ops.includes(n));
  let verifyBudget = opts.verify ? opts.verifyBudget ?? 256 << 20 : 0;
  const verification = opts.verify ? { checked: 0, ok: 0, bad: [] as { partition: string; op: number; offset?: number }[], skippedBytes: 0 } : undefined;
  let dataEnd = dataOffset;
  let delta = false;
  const partitions: PayloadPartition[] = man.msgs(13, 10000).map((pm) => {
    const name = pm.str(1) ?? '?';
    const oldInfo = pm.msg(6), newInfo = pm.msg(7);
    const p: PayloadPartition = {
      name, operations: 0, opTypes: {}, dataBytes: 0, dstBlocks: 0, mergeOperations: pm.all(18).length,
      newSize: newInfo?.num(1), newHash: newInfo?.bytes(2) ? toHex(newInfo.bytes(2)!) : undefined,
      oldSize: oldInfo?.num(1), oldHash: oldInfo?.bytes(2) ? toHex(oldInfo.bytes(2)!) : undefined,
      version: pm.str(17), filesystemType: pm.str(4), runPostinstall: pm.bool(2), postinstallPath: pm.str(3),
      hashTreeAlgorithm: pm.str(12), fecRoots: pm.first(14) ? pm.num(16) ?? 2 : undefined, estimateCowSize: pm.num(19),
    };
    if (oldInfo) delta = true;
    const keep = wantOps(name);
    if (keep) p.ops = [];
    pm.all(8).forEach((f, index) => {
      if (!f.bytes) return;
      const om = PbMsg.parse(f.bytes, f.offset);
      const t = om.num(1) ?? 0;
      const type = OP_TYPES[t] ?? `TYPE_${t}`;
      if (SOURCE_OPS.has(t)) delta = true;
      p.operations++;
      p.opTypes[type] = (p.opTypes[type] ?? 0) + 1;
      const dOff = om.num(2), dLen = om.num(3);
      const dst = extents(om.msgs(6, 100000));
      for (const e of dst) p.dstBlocks += e.blocks;
      if (dLen) { p.dataBytes += dLen; if (dOff !== undefined) dataEnd = Math.max(dataEnd, dataOffset + dOff + dLen); }
      const hash = om.bytes(8);
      const op: PayloadOp = { index, type, dataOffset: dOff, dataLength: dLen, fileOffset: dOff !== undefined && dLen ? base + dataOffset + dOff : undefined, dst, src: extents(om.msgs(4, 100000)), dataSha256: hash ? toHex(hash) : undefined, srcSha256: om.bytes(9) ? toHex(om.bytes(9)!) : undefined };
      if (verification && hash && dOff !== undefined && dLen) {
        const s = dataOffset + dOff;
        if (s + dLen > b.length || dLen > verifyBudget) verification.skippedBytes += dLen;
        else {
          verifyBudget -= dLen;
          verification.checked++;
          op.dataSha256Ok = sha256(b.subarray(s, s + dLen)) === op.dataSha256;
          if (op.dataSha256Ok) verification.ok++;
          else if (verification.bad.length < 200) verification.bad.push({ partition: name, op: index, offset: op.fileOffset });
        }
      }
      if (keep && opBudget > 0) { p.ops!.push(op); opBudget--; }
    });
    return p;
  });
  const out: OtaPayload = {
    offset: base, version, manifestOffset: base + manifestOffset, manifestSize, metadataSignatureOffset: base + manifestOffset + manifestSize, metadataSignatureSize: sigSize,
    dataOffset: base + dataOffset, blockSize, minorVersion: man.num(12) ?? 0, kind: delta ? 'delta' : 'full', partialUpdate: man.bool(16) ?? false,
    securityPatchLevel: man.str(18), partitions, apex: man.msgs(17, 5000).map((a) => ({ name: a.str(1), version: a.num(2), compressed: a.bool(3), decompressedSize: a.num(4) })),
    dataEnd: base + dataEnd, truncated: dataEnd > b.length, verification,
  };
  const ts = man.first(14)?.big;
  if (ts !== undefined) { const n = Number(BigInt.asIntN(64, ts)); out.maxTimestamp = n > 0 && n < 8.64e12 ? new Date(n * 1000).toISOString() : String(n); }
  if (sigSize && v.has(manifestOffset + manifestSize, sigSize)) {
    try { out.metadataSignatures = PbMsg.parse(b.subarray(manifestOffset + manifestSize, manifestOffset + manifestSize + sigSize), base + manifestOffset + manifestSize).all(1).length; } catch { /* malformed blob */ }
  }
  const so = man.num(4), ss = man.num(5);
  if (so !== undefined && ss) {
    const at = dataOffset + so;
    const sig = { offset: base + at, size: ss, count: 0, sizes: [] as number[] };
    if (v.has(at, ss)) {
      try { const sm = PbMsg.parse(b.subarray(at, at + ss), base + at); for (const s of sm.msgs(1, 64)) { sig.count++; sig.sizes.push(s.bytes(2)?.length ?? 0); } } catch { /* malformed blob */ }
    }
    out.signatures = sig;
    dataEnd = Math.max(dataEnd, at + ss);
    out.dataEnd = base + dataEnd;
    out.truncated = dataEnd > b.length;
  }
  const dpm = man.msg(15);
  if (dpm) out.dynamicPartitions = { groups: dpm.msgs(1, 1000).map((g) => ({ name: g.str(1) ?? '?', size: g.num(2), partitions: g.strs(3) })), snapshotEnabled: dpm.bool(2), vabcEnabled: dpm.bool(3), vabcCompression: dpm.str(4), cowVersion: dpm.num(5) };
  if (zip) {
    out.zip = zip;
    const pr = zip.properties;
    if (pr) {
      zip.fileHashOk = pr.FILE_HASH && b.length <= 512 << 20 ? b64(sha256(b)) === pr.FILE_HASH : null;
      const metaLen = Number(pr.METADATA_SIZE);
      zip.metadataHashOk = pr.METADATA_HASH && Number.isInteger(metaLen) && metaLen > 0 && metaLen <= b.length ? b64(sha256(b.subarray(0, metaLen))) === pr.METADATA_HASH : null;
    }
  }
  return out;
}

export function payloadTree(p: OtaPayload): FwNode {
  const kids: FwNode[] = [
    { label: 'header', kind: 'ota.header', offset: p.offset, size: p.manifestOffset - p.offset, detail: `CrAU v${p.version}, block size ${p.blockSize}, minor version ${p.minorVersion}` },
    { label: 'manifest', kind: 'ota.manifest', offset: p.manifestOffset, size: p.manifestSize, detail: `${p.partitions.length} partitions, ${p.kind} update${p.partialUpdate ? ', partial' : ''}` },
  ];
  if (p.metadataSignatureSize) kids.push({ label: 'metadata signature', kind: 'ota.metadata-signature', offset: p.metadataSignatureOffset, size: p.metadataSignatureSize, detail: `${p.metadataSignatures ?? '?'} signature(s)`, status: p.zip?.metadataHashOk === true ? 'ok' : p.zip?.metadataHashOk === false ? 'bad' : undefined });
  for (const part of p.partitions) {
    const children: FwNode[] = Object.entries(part.opTypes).map(([t, n]) => ({ label: `${t} x${n}`, kind: 'ota.op-type' }));
    const bad = p.verification?.bad.filter((x) => x.partition === part.name).length ?? 0;
    kids.push({
      label: part.name, kind: 'ota.partition', detail: `${part.operations} ops, ${part.dataBytes} data bytes${part.newSize !== undefined ? `, new size ${part.newSize}` : ''}`,
      status: p.verification ? (bad ? 'bad' : 'ok') : undefined,
      props: { newSize: part.newSize ?? null, newHash: part.newHash ?? null, oldSize: part.oldSize ?? null, version: part.version ?? null, filesystemType: part.filesystemType ?? null, dstBlocks: part.dstBlocks },
      children,
    });
  }
  if (p.dynamicPartitions) kids.push({ label: 'dynamic partitions', kind: 'ota.dynamic', detail: `VABC ${p.dynamicPartitions.vabcEnabled ? `on (${p.dynamicPartitions.vabcCompression ?? 'default'})` : 'off'}, snapshots ${p.dynamicPartitions.snapshotEnabled ? 'on' : 'off'}`, children: p.dynamicPartitions.groups.map((g) => ({ label: g.name, kind: 'ota.group', detail: `${g.partitions.join(', ')}${g.size !== undefined ? `, max ${g.size} bytes` : ''}` })) });
  if (p.signatures) kids.push({ label: 'payload signature', kind: 'ota.signature', offset: p.signatures.offset, size: p.signatures.size, detail: `${p.signatures.count} signature(s) of ${p.signatures.sizes.join(', ')} bytes` });
  return {
    label: `OTA payload (${p.kind})`, kind: 'ota.payload', offset: p.offset, size: p.dataEnd - p.offset,
    detail: `${p.partitions.length} partitions${p.securityPatchLevel ? `, SPL ${p.securityPatchLevel}` : ''}${p.zip ? ', inside an OTA zip' : ''}`,
    status: p.zip?.fileHashOk === true ? 'ok' : p.zip?.fileHashOk === false ? 'bad' : undefined,
    props: { maxTimestamp: p.maxTimestamp ?? null, dataOffset: hx(p.dataOffset) }, children: kids,
  };
}
