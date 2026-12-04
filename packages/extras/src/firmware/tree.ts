// One entry point for the firmware pack: detect the container, parse it, and return a tree of
// nodes with offsets and check results plus a list of problems worth a finding.

import { latin1 } from '../util.js';
import type { FwNode, FwTree } from './fwtypes.js';
import { countNodes } from './fwtypes.js';
import { androidBootTree, vendorBootTree, dtTableTree, vbmetaTree, parseAvbFooter, parseAndroidBoot } from './android.js';
import { parsePayload, payloadTree, findStoredZipMember, type PayloadOptions } from './payload.js';
import { uefiTree, looksUefi } from './uefi.js';
import { parseImg4, img4Tree, looksImg4 } from './img4.js';
import { parseMbn, mbnTree } from './mbn.js';
import { parseUbi, ubiTree, ubifsTree } from './ubi.js';

export const FIRMWARE_PACK_FORMATS = ['android-boot', 'android-vendor-boot', 'android-dtbo', 'android-vbmeta', 'avb-footer', 'ota-payload', 'uefi', 'img4', 'qcom-mbn', 'ubi', 'ubifs'] as const;
export type FirmwarePackFormat = (typeof FIRMWARE_PACK_FORMATS)[number];

/** Cheap magic check, no parsing beyond a header. */
export function detectFirmwarePack(b: Uint8Array): FirmwarePackFormat | null {
  if (b.length < 16) return null;
  const m4 = latin1(b.subarray(0, 4)), m8 = latin1(b.subarray(0, 8));
  if (m8 === 'ANDROID!') return 'android-boot';
  if (m8 === 'VNDRBOOT') return 'android-vendor-boot';
  if (b[0] === 0xd7 && b[1] === 0xb7 && b[2] === 0xab && b[3] === 0x1e) return 'android-dtbo';
  if (m4 === 'AVB0') return 'android-vbmeta';
  if (m4 === 'CrAU') return 'ota-payload';
  if (m4 === 'UBI#') return 'ubi';
  if (b[0] === 0x31 && b[1] === 0x18 && b[2] === 0x10 && b[3] === 0x06 && b[20] === 6) return 'ubifs';
  if (m4 === '\x7fELF') { try { return parseMbn(b, { verify: false }) ? 'qcom-mbn' : null; } catch { return null; } }
  if (b[0] === 0x30 && looksImg4(b)) return 'img4';
  if (m4 === 'PK\x03\x04' && b.length < 2 ** 32) { try { if (findStoredZipMember(b, 'payload.bin')) return 'ota-payload'; } catch { /* not a usable zip */ } }
  if (looksUefi(b)) return 'uefi';
  if (b.length >= 64 && latin1(b.subarray(b.length - 64, b.length - 60)) === 'AVBf') return 'avb-footer';
  return null;
}

export interface FirmwarePackOptions { maxNodes?: number; maxEntries?: number; payload?: PayloadOptions; decompressBudget?: number }

type Problem = FwTree['problems'][number];

function avbProblems(n: FwNode, out: Problem[]): void {
  if (n.kind === 'avb.vbmeta') {
    if (n.status === 'bad') out.push({ message: `vbmeta signature or hash does not verify (${n.detail})`, offset: n.offset, severity: 'high' });
    if (/signed with the AOSP test/.test(n.detail ?? '')) out.push({ message: 'Verified boot metadata is signed with a public AOSP test key: anyone can re-sign this image', offset: n.offset, severity: 'medium' });
    if (/VERIFICATION_DISABLED|HASHTREE_DISABLED/.test(n.detail ?? '')) out.push({ message: `vbmeta flags disable verification (${(n.detail ?? '').match(/flags ([A-Z_|]+)/)?.[1]})`, offset: n.offset, severity: 'high' });
  }
  if (n.kind === 'avb.hash' && n.status === 'bad') out.push({ message: `AVB hash descriptor for ${n.label.replace(/^hash /, '')} does not match the image`, offset: n.offset, severity: 'high' });
  for (const c of n.children ?? []) avbProblems(c, out);
}

/** Parse any firmware pack format and return its tree. Returns null for other files. */
export async function firmwarePack(b: Uint8Array, opts: FirmwarePackOptions = {}): Promise<FwTree | null> {
  const format = detectFirmwarePack(b);
  if (!format) return null;
  const problems: Problem[] = [];
  let root: FwNode;
  let truncated = false;
  switch (format) {
    case 'android-boot': {
      root = await androidBootTree(b, { maxEntries: opts.maxEntries });
      const r = parseAndroidBoot(b);
      if (r.id?.matches === false) problems.push({ message: 'Boot image id digest does not match its sections (edited after mkbootimg)', offset: 576, severity: 'low' });
      if (r.truncated) problems.push({ message: `Boot image is truncated: sections end at ${r.imageEnd}, file is ${b.length} bytes`, severity: 'low' });
      break;
    }
    case 'android-vendor-boot': root = await vendorBootTree(b, { maxEntries: opts.maxEntries }); break;
    case 'android-dtbo': root = dtTableTree(b); break;
    case 'android-vbmeta': root = vbmetaTree(b); break;
    case 'avb-footer': {
      const a = parseAvbFooter(b)!;
      root = { label: 'Partition image with an AVB footer', kind: 'avb.image', offset: 0, size: b.length, detail: `image ${a.footer.originalImageSize} bytes`, children: [{ label: 'AVB footer', kind: 'avb.footer', offset: a.footer.offset, size: 64, children: [vbmetaTree(b.subarray(0, a.footer.vbmetaOffset + a.footer.vbmetaSize).subarray(a.footer.vbmetaOffset))] }] };
      // descriptors live at offsets relative to the vbmeta blob; rebase them onto the file
      const shift = (n: FwNode): void => { if (n.offset !== undefined) n.offset += a.footer.vbmetaOffset; n.children?.forEach(shift); };
      root.children![0]!.children!.forEach(shift);
      const hash = a.vbmeta.descriptors.find((d) => d.tag === 'hash');
      if (hash && hash.tag === 'hash' && hash.matches !== undefined) root.status = hash.matches ? 'ok' : hash.matches === false ? 'bad' : undefined;
      break;
    }
    case 'ota-payload': {
      const p = parsePayload(b, { verify: true, ...opts.payload });
      root = payloadTree(p);
      truncated = p.truncated;
      if (p.verification?.bad.length) problems.push({ message: `${p.verification.bad.length} OTA operation data blob(s) do not match their SHA-256 in the manifest`, offset: p.verification.bad[0]?.offset, severity: 'high' });
      if (p.zip?.fileHashOk === false) problems.push({ message: 'payload.bin does not match FILE_HASH in payload_properties.txt', offset: p.offset, severity: 'high' });
      if (p.zip?.metadataHashOk === false) problems.push({ message: 'Payload metadata does not match METADATA_HASH in payload_properties.txt', offset: p.offset, severity: 'high' });
      if (p.truncated) problems.push({ message: `Payload is truncated: data runs to ${p.dataEnd}, file is ${b.length} bytes`, severity: 'low' });
      if (!p.signatures?.count) problems.push({ message: 'OTA payload carries no payload signature', severity: 'medium' });
      break;
    }
    case 'uefi': {
      const t = uefiTree(b, { maxNodes: opts.maxNodes, decompressBudget: opts.decompressBudget });
      return { ...t, nodes: countNodes(t.root) };
    }
    case 'img4': {
      const r = parseImg4(b);
      root = img4Tree(r);
      if (r.payloadDigest && !r.payloadDigest.matches) problems.push({ message: `IM4P ${r.payloadDigest.tag} does not match its digest in the IM4M manifest`, offset: r.im4p?.offset, severity: 'high' });
      if (r.im4m?.signature.valid === false) problems.push({ message: 'IM4M manifest signature does not verify against its own certificate', offset: r.im4m.signature.offset, severity: 'high' });
      if (r.im4p?.payload.adler32Ok === false) problems.push({ message: 'LZSS payload Adler-32 does not match', offset: r.im4p.payload.offset, severity: 'medium' });
      break;
    }
    case 'qcom-mbn': {
      const m = parseMbn(b)!;
      root = mbnTree(m);
      if (m.mismatched) problems.push({ message: `${m.mismatched} segment(s) do not match the signed hash table`, offset: m.segments.find((s) => s.digestOk === false)?.offset, severity: 'high' });
      if (!m.certificates.length) problems.push({ message: 'Qualcomm image has no certificate chain (unsigned)', offset: m.header.offset, severity: 'medium' });
      else if (m.certificates.some((c) => /test/i.test(`${c.subject} ${c.issuer}`))) problems.push({ message: 'Qualcomm image is signed with a test certificate chain', offset: m.certificates[0]?.offset, severity: 'medium' });
      break;
    }
    case 'ubi': {
      const u = parseUbi(b);
      root = ubiTree(u);
      if (u.badEcHeaders.length || u.badVidHeaders.length) problems.push({ message: `UBI headers with bad CRCs: ${u.badEcHeaders.length} EC, ${u.badVidHeaders.length} VID`, offset: (u.badEcHeaders[0] ?? u.badVidHeaders[0] ?? 0) * u.pebSize, severity: 'medium' });
      for (const v of u.volumes) {
        if (v.updateMarker) problems.push({ message: `UBI volume "${v.name}" has an interrupted update`, severity: 'medium' });
        const bad = v.lebs.find((l) => l.dataCrcOk === false);
        if (bad) problems.push({ message: `Static UBI volume "${v.name}" LEB ${bad.lnum} data CRC mismatch`, offset: bad.peb * u.pebSize, severity: 'medium' });
      }
      break;
    }
    case 'ubifs': root = ubifsTree(b); break;
  }
  avbProblems(root, problems);
  if (format !== 'avb-footer' && format !== 'android-vbmeta' && format !== 'android-boot' && format !== 'android-vendor-boot') {
    // other images can still carry an AVB footer at the very end (system, vendor, dtbo partitions)
    try {
      const a = b.length >= 64 && latin1(b.subarray(b.length - 64, b.length - 60)) === 'AVBf' ? parseAvbFooter(b) : null;
      if (a) root.children = [...(root.children ?? []), { label: 'AVB footer', kind: 'avb.footer', offset: a.footer.offset, size: 64, detail: `image ${a.footer.originalImageSize} bytes` }];
    } catch { /* footer did not parse */ }
  }
  const nodes = countNodes(root);
  return { format, summary: `${root.label}: ${root.detail ?? ''}`.trim(), root, nodes, problems, truncated };
}

/** Flatten a tree to rows for paging in agent tools. */
export function flattenTree(n: FwNode, depth = 0, out: (Omit<FwNode, 'children'> & { depth: number; children: number })[] = [], max = 100000): typeof out {
  if (out.length >= max) return out;
  const { children, ...rest } = n;
  out.push({ ...rest, depth, children: children?.length ?? 0 });
  for (const c of children ?? []) flattenTree(c, depth + 1, out, max);
  return out;
}
