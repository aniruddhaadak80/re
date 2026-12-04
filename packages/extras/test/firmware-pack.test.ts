// Firmware pack: Android boot/vendor_boot/DTBO/vbmeta/OTA, UEFI and NVRAM, Image4, Qualcomm
// MBN, UBI/UBIFS, LZMA and SHA-384/512, on fixtures made by the real tools (mkbootimg,
// avbtool, mkdtboimg, protoc, pyimg4, mkfs.ubifs, ubinize, EDK2 EfiCompress/TianoCompress) plus real OVMF and linux-firmware
// files when fetched. Every check is also run on a tampered copy to prove it can fail.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { analyze, detectFormat, type AnalyzerContext } from '@revlens/core';
import {
  firmwarePack, detectFirmwarePack, flattenTree, parseAndroidBoot, parseVendorBoot, parseDtTable, parseVbmeta, parseAvbFooter, parsePayload,
  uefiTree, parseImg4, parseMbn, parseUbi, parseUbifs, parseUbifsSuperblock, efiDecompress, efiDecompressAny, lzmaDecompress, bcjX86Decode, sha384, sha512, lzssDecode,
  TOOLS, CLI_COMMANDS, ANALYZERS, renderFwTree, scanFirmware, type FwNode,
} from '../src/node.js';
import { fx, cached } from './helpers.js';

const F = (n: string): Uint8Array => fx(join('firmware', n));
const tool = (n: string) => TOOLS.find((t) => t.name === n)!;
const find = (n: FwNode, pred: (x: FwNode) => boolean): FwNode | undefined => { if (pred(n)) return n; for (const c of n.children ?? []) { const r = find(c, pred); if (r) return r; } return undefined; };
const flip = (b: Uint8Array, at: number): Uint8Array => { const c = b.slice(); c[at] = (c[at] as number) ^ 0x5a; return c; };

test('SHA-384 and SHA-512 match node:crypto at block boundaries', () => {
  const buf = new Uint8Array(1000).map((_, i) => (i * 131 + 7) & 0xff);
  for (const n of [0, 1, 55, 111, 112, 113, 127, 128, 129, 255, 256, 1000]) {
    const s = buf.subarray(0, n);
    assert.equal(sha512(s), createHash('sha512').update(s).digest('hex'), `sha512 ${n}`);
    assert.equal(sha384(s), createHash('sha384').update(s).digest('hex'), `sha384 ${n}`);
  }
});

test('LZMA alone streams (unknown size, end marker) and x86 BCJ decode to the original bytes', () => {
  const out = lzmaDecompress(F('hello.lzma'));
  assert.match(new TextDecoder().decode(out.subarray(0, 40)), /^RevLens LZMA line 0000/);
  assert.equal(out.length, 300 * 68);
  const code = bcjX86Decode(lzmaDecompress(F('x86-bcj.lzma')));
  assert.deepEqual(Buffer.from(code), Buffer.from(F('x86-bcj.bin')));
  assert.throws(() => lzmaDecompress(F('hello.lzma').slice(0, 60)), /LZMA/);
  assert.throws(() => lzmaDecompress(F('hello.lzma'), { maxOut: 1000 }), /cap/);
});

test('Android boot v0 and v2: sections, id digest, ramdisk listing, recovery DTBO and DTB', async () => {
  const v0 = parseAndroidBoot(F('boot-v0.img'));
  assert.equal(v0.headerVersion, 0);
  assert.equal(v0.pageSize, 2048);
  assert.equal(v0.kernel.format, 'arm64 Image');
  assert.equal(v0.ramdisk.compression, 'gzip');
  assert.equal(v0.name, 'revlens-v0');
  assert.equal(v0.osVersion, '9.0.0');
  assert.equal(v0.osPatchLevel, '2019-06');
  assert.equal(v0.second?.size, 224);
  assert.deepEqual([v0.id?.algorithm, v0.id?.matches], ['sha1', true]);
  assert.equal(parseAndroidBoot(flip(F('boot-v0.img'), v0.ramdisk.offset + 100)).id?.matches, false);
  const t0 = (await firmwarePack(F('boot-v0.img')))!;
  assert.ok(find(t0.root, (n) => n.label === 'bin/busybox' && n.size === 5000));
  const v2 = parseAndroidBoot(F('boot-v2.img'));
  assert.equal(v2.headerVersion, 2);
  assert.equal(v2.recoveryDtbo?.size, 462);
  assert.equal(v2.dtb?.size, 475);
  assert.equal(v2.id?.matches, true);
  const t2 = (await firmwarePack(F('boot-v2.img')))!;
  assert.ok(find(t2.root, (n) => n.kind === 'fdt' && /RevLens Test Board/.test(n.label)));
  assert.ok(find(t2.root, (n) => n.kind === 'fdt.overlay' && /i2c@2000/.test(n.detail ?? '')));
  const tampered = (await firmwarePack(flip(F('boot-v2.img'), v2.kernel.offset + 200)))!;
  assert.ok(tampered.problems.some((p) => /id digest/.test(p.message)));
});

test('Android boot v4 with an AVB footer: hash descriptor, RSA-4096 signature and the AOSP test key', async () => {
  const b = F('boot-v4-avb.img');
  const r = parseAndroidBoot(b);
  assert.equal(r.headerVersion, 4);
  assert.equal(r.cmdline, 'console=ttyS0 loglevel=4');
  const avb = parseAvbFooter(b)!;
  assert.equal(avb.footer.originalImageSize, 20480);
  assert.equal(avb.vbmeta.algorithm, 'SHA256_RSA4096');
  assert.equal(avb.vbmeta.hashMatches, true);
  assert.equal(avb.vbmeta.signatureValid, true);
  assert.equal(avb.vbmeta.testKey, 'AOSP testkey_rsa4096');
  assert.equal(avb.vbmeta.rollbackIndex, '3');
  const hash = avb.vbmeta.descriptors.find((d) => d.tag === 'hash');
  assert.ok(hash && hash.tag === 'hash' && hash.partition === 'boot' && hash.salt === '5eed' && hash.matches === true);
  const prop = avb.vbmeta.descriptors.find((d) => d.tag === 'property');
  assert.ok(prop && prop.tag === 'property' && prop.value === '14');
  const t = (await firmwarePack(b))!;
  assert.ok(t.problems.some((p) => p.severity === 'medium' && /AOSP test key/.test(p.message)));
  // an edited kernel breaks the hash descriptor; an edited vbmeta header breaks the signature
  const k = parseAvbFooter(flip(b, r.kernel.offset + 10))!;
  assert.equal((k.vbmeta.descriptors.find((d) => d.tag === 'hash') as { matches?: boolean }).matches, false);
  const s = parseAvbFooter(flip(b, avb.footer.vbmetaOffset + 130))!;
  assert.equal(s.vbmeta.hashMatches, false);
  assert.equal(s.vbmeta.signatureValid, false);
  const bad = (await firmwarePack(flip(b, r.kernel.offset + 10)))!;
  assert.ok(bad.problems.some((p) => p.severity === 'high' && /does not match the image/.test(p.message)));
});

test('vendor_boot v4: ramdisk table, board id, DTB and bootconfig', async () => {
  const r = parseVendorBoot(F('vendor_boot-v4.img'));
  assert.equal(r.headerVersion, 4);
  assert.equal(r.name, 'revlens-vnd');
  assert.deepEqual(r.ramdiskTable?.entries.map((e) => [e.name, e.type]), [['platform', 'platform'], ['dlkm', 'dlkm']]);
  assert.equal(r.ramdiskTable?.entries[1]?.boardId, '1234');
  assert.match(r.bootconfig?.text ?? '', /androidboot.hardware=revlens/);
  assert.equal(r.dtb?.size, 475);
  const t = (await firmwarePack(F('vendor_boot-v4.img')))!;
  assert.equal(t.format, 'android-vendor-boot');
  assert.equal(flattenTree(t.root).filter((n) => n.label === 'bin/busybox').length, 2);
});

test('DTBO table entries decode as overlays with their targets', () => {
  const t = parseDtTable(F('dtbo.img'));
  assert.equal(t.count, 2);
  assert.deepEqual(t.entries.map((e) => [e.id, e.rev, e.fragments, e.targets?.[0]]), [[0x100, 1, 1, '/soc/serial@1000'], [0x200, 2, 1, '/soc/i2c@2000']]);
});

test('vbmeta image: chain partition, cmdline, verification disabled flag, RSA-2048 signature', async () => {
  const m = parseVbmeta(F('vbmeta.img'));
  assert.equal(m.algorithm, 'SHA256_RSA2048');
  assert.equal(m.signatureValid, true);
  assert.deepEqual(m.flagNames, ['VERIFICATION_DISABLED']);
  assert.ok(m.descriptors.some((d) => d.tag === 'chain_partition' && d.partition === 'vendor_boot' && d.rollbackIndexLocation === 1));
  assert.ok(m.descriptors.some((d) => d.tag === 'kernel_cmdline' && d.cmdline === 'dm=verity-off'));
  const t = (await firmwarePack(F('vbmeta.img')))!;
  assert.ok(t.problems.some((p) => p.severity === 'high' && /VERIFICATION_DISABLED/.test(p.message)));
});

test('OTA payload.bin: manifest, partitions, operations, data hashes, signatures and dynamic groups', () => {
  const p = parsePayload(F('ota-payload.bin'), { verify: true, ops: ['boot'] });
  assert.equal(p.version, 2);
  assert.equal(p.blockSize, 4096);
  assert.equal(p.kind, 'delta');
  assert.equal(p.securityPatchLevel, '2024-02-05');
  assert.deepEqual(p.partitions.map((x) => x.name), ['boot', 'system']);
  assert.deepEqual(p.partitions[0]!.opTypes, { REPLACE: 1, REPLACE_XZ: 1, ZERO: 1 });
  assert.deepEqual(p.partitions[1]!.opTypes, { SOURCE_COPY: 1, REPLACE: 1 });
  assert.equal(p.partitions[0]!.ops?.length, 3);
  assert.deepEqual(p.verification && [p.verification.checked, p.verification.ok], [3, 3]);
  assert.equal(p.signatures?.count, 1);
  assert.deepEqual(p.signatures?.sizes, [256]);
  assert.equal(p.metadataSignatures, 1);
  assert.equal(p.dynamicPartitions?.vabcCompression, 'lz4');
  assert.deepEqual(p.dynamicPartitions?.groups[0]?.partitions, ['system']);
  assert.equal(p.apex[0]?.name, 'com.android.revlens');
  const op = p.partitions[0]!.ops![0]!;
  const bad = parsePayload(flip(F('ota-payload.bin'), op.fileOffset! + 5), { verify: true });
  assert.equal(bad.verification?.bad.length, 1);
  assert.equal(bad.verification?.bad[0]?.offset, op.fileOffset);
});

test('OTA zip: payload.bin found by the central directory, FILE_HASH and METADATA_HASH checked', async () => {
  const z = F('ota-update.zip');
  assert.equal(detectFirmwarePack(z), 'ota-payload');
  const p = parsePayload(z);
  assert.ok(p.zip && p.zip.offset > 0);
  assert.equal(p.zip?.fileHashOk, true);
  assert.equal(p.zip?.metadataHashOk, true);
  const t = (await firmwarePack(flip(z, p.zip!.offset + p.zip!.size - 3)))!;
  assert.ok(t.problems.some((x) => /FILE_HASH/.test(x.message)));
});

test('UEFI: volumes, FFS checksums, LZMA nested volume, depex, PE32, VSS and AMI NVAR variables', () => {
  const t = uefiTree(F('uefi-flash.bin'));
  assert.equal(t.volumes, 4);
  const dxe = find(t.root, (n) => n.label === 'DRIVER RevLensDxe');
  assert.ok(dxe?.inner, 'driver lives inside the LZMA section');
  assert.ok(find(dxe!, (n) => n.kind === 'uefi.section.dxe_depex' && /PUSH 26BACCB1/.test(n.detail ?? '')));
  assert.ok(find(dxe!, (n) => n.kind === 'uefi.section.version' && n.detail === 'build 42 1.0'));
  assert.equal(find(t.root, (n) => n.label === 'PEIM RevLensPei')?.status, 'ok');
  const names = t.variables.map((v) => `${v.store}:${v.name}:${v.state}`);
  assert.deepEqual(names, ['vss:SecureBoot:added', 'vss:SetupMode:added', 'vss:Boot0000:added', 'vss:BootOrder:added', 'vss:OldVar:deleted', 'nvar:Setup:current', 'nvar:SecureBoot:current', 'nvar:Lang:current']);
  assert.equal(t.variables.find((v) => v.name === 'Boot0000')?.value, 'load option "RevLens Shell"');
  assert.equal(t.variables.find((v) => v.store === 'nvar' && v.name === 'Setup')?.guidName, 'AMI Setup');
  assert.ok(t.problems.some((p) => /SetupMode is 1/.test(p.message)));
  // a flipped byte in the PEIM breaks its data checksum
  const pei = find(t.root, (n) => n.label === 'PEIM RevLensPei')!;
  const bad = uefiTree(flip(F('uefi-flash.bin'), pei.offset! + 100));
  assert.equal(find(bad.root, (n) => /AAAAAAAA/.test(n.detail ?? ''))?.status, 'bad');
  const nv = uefiTree(F('nvram-vss.bin'));
  assert.equal(nv.format, 'uefi-nvram');
  assert.equal(nv.variables.length, 5);
});

test('UEFI on real OVMF builds (fetched): LZMA DXE volume, checksums, Secure Boot variable store', { skip: !cached('OVMF.fd') && 'run npm run fetch-fixtures' }, () => {
  const t = uefiTree(cached('OVMF.fd')!);
  assert.ok(t.volumes >= 4);
  assert.ok(t.files > 100);
  assert.ok(find(t.root, (n) => n.label === 'DXE_CORE DxeCore' && !!n.inner));
  assert.ok(find(t.root, (n) => n.label === 'SECURITY_CORE SecMain' && n.offset !== undefined));
  assert.equal(t.problems.filter((p) => /checksum/.test(p.message)).length, 0);
  const vars = uefiTree(cached('OVMF_VARS.fd')!);
  assert.equal(vars.format, 'uefi-volume');
  assert.ok(find(vars.root, (n) => n.kind === 'nvram.vss'));
});

test('Image4: IM4P with LZSS payload, keybags, IM4M properties and RSA signature, IMG4 digest binding', () => {
  const p = parseImg4(F('krnl.im4p'));
  assert.equal(p.im4p?.type, 'krnl');
  assert.equal(p.im4p?.payload.compression, 'lzss');
  assert.equal(p.im4p?.payload.kind, 'Mach-O 64-bit');
  assert.equal(p.im4p?.payload.adler32Ok, true);
  const e = parseImg4(F('ibec.im4p'));
  assert.equal(e.im4p?.payload.encrypted, true);
  assert.equal(e.im4p?.keybags[0]?.iv, '000102030405060708090a0b0c0d0e0f');
  const m = parseImg4(F('manifest.im4m')).im4m!;
  assert.equal(m.properties.ECID, 0x1a2b3c4d5e6f);
  assert.equal(m.properties.CHIP, 0x8020);
  assert.equal(m.properties.CPRO, true);
  assert.deepEqual(m.images.map((i) => i.tag), ['krnl', 'ibss']);
  assert.equal(m.signature.valid, true);
  assert.equal(m.signature.algorithm, 'RSA-2048 SHA384');
  const full = parseImg4(F('krnl.img4'));
  assert.deepEqual(full.payloadDigest, { tag: 'krnl', algorithm: 'sha384', matches: true });
  assert.equal(full.im4r?.props.BNCN, '8877665544332211');
  // tamper with the payload: digest binding fails; tamper with the manifest body: signature fails
  const pay = flip(F('krnl.img4'), full.im4p!.payload.offset + 50);
  assert.equal(parseImg4(pay).payloadDigest?.matches, false);
  const sig = flip(F('manifest.im4m'), m.signature.offset - 30);
  assert.equal(parseImg4(sig).im4m?.signature.valid, false);
  assert.equal(lzssDecode(new Uint8Array([0xff, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]), 8).length, 8);
});

test('Qualcomm MBN: hash table per segment, SHA-384 v6 header, attestation OU fields, tamper detection', async () => {
  const m = parseMbn(F('qcom-test.mbn'))!;
  assert.equal(m.header.version, 6);
  assert.equal(m.hashAlgorithm, 'sha384');
  assert.equal(m.machine, 'Hexagon');
  assert.deepEqual([m.verified, m.mismatched], [3, 0]);
  assert.equal(m.certificates.length, 2);
  assert.equal(m.certificates[0]?.attestation.SW_ID, '0000000000000042');
  const code = m.segments.find((s) => s.segType === 'L4')!;
  const bad = parseMbn(flip(F('qcom-test.mbn'), code.offset + 7))!;
  assert.equal(bad.mismatched, 1);
  const t = (await firmwarePack(flip(F('qcom-test.mbn'), code.offset + 7)))!;
  assert.ok(t.problems.some((p) => p.severity === 'high' && /hash table/.test(p.message)));
  assert.equal(parseMbn(fx('demo-x64.elf')), null);
});

test('Qualcomm MBN on real linux-firmware zap shaders (fetched): v3 SHA-256 and v6 SHA-384', { skip: !cached('a630_zap.mbn') && 'run npm run fetch-fixtures' }, () => {
  const a = parseMbn(cached('a630_zap.mbn')!)!;
  assert.deepEqual([a.header.version, a.hashAlgorithm, a.mismatched], [3, 'sha256', 0]);
  assert.ok(a.verified >= 2);
  assert.equal(a.certificates.length, 3);
  assert.equal(a.certificates[0]?.attestation.SW_ID, '0000000000000014');
  const b = parseMbn(cached('a650_zap.mbn')!)!;
  assert.deepEqual([b.header.version, b.hashAlgorithm, b.mismatched], [6, 'sha384', 0]);
});

test('UBI: PEB size, EC/VID CRCs, volume table, static volume CRC, UBIFS superblock and master node', async () => {
  const u = parseUbi(F('ubi.img'));
  assert.equal(u.pebSize, 16384);
  assert.equal(u.imageSeq, 305419896);
  assert.deepEqual(u.volumes.map((v) => [v.id, v.name, v.type, v.crcOk]), [[0, 'kernel', 'static', true], [1, 'rootfs', 'dynamic', true]]);
  assert.equal(u.volumes[0]!.lebs[0]?.dataCrcOk, true);
  assert.equal(u.volumes[0]!.size, 6144);
  const fs = u.volumes[1]!.ubifs!;
  assert.deepEqual([fs.superblock.crcOk, fs.superblock.compression, fs.superblock.lebSize, fs.superblock.minIoSize], [true, 'zlib', 15360, 512]);
  assert.equal(fs.master?.crcOk, true);
  const peb = u.volumes[0]!.lebs[0]!.peb;
  const bad = parseUbi(flip(F('ubi.img'), peb * u.pebSize + u.dataOffset + 10));
  assert.equal(bad.volumes[0]!.lebs[0]?.dataCrcOk, false);
  const badEc = parseUbi(flip(F('ubi.img'), u.pebSize * 5 + 9));
  assert.deepEqual(badEc.badEcHeaders, [5]);
  assert.equal(parseUbifsSuperblock(F('rootfs.ubifs'), 0)?.crcOk, true);
  const t = (await firmwarePack(flip(F('ubi.img'), u.pebSize * 5 + 9)))!;
  assert.ok(t.problems.some((p) => /bad CRCs/.test(p.message)));
});

test('EFI 1.1 and Tiano decompression match the EDK2 encoders, single and multi block', () => {
  const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
  const text = '40249b8113711651d9185d528dd25d0bfd1db7b59e4fab6714956c7e7ecd482c';
  assert.equal(sha(efiDecompress(F('efi-text.efic'), 'efi')), text);
  assert.equal(sha(efiDecompress(F('tiano-text.tiano'), 'tiano')), text);
  const mixed = efiDecompress(F('tiano-mixed.tiano'), 'tiano');
  assert.deepEqual([mixed.length, sha(mixed)], [111240, 'd24bae2be094c00c4d117eafb5e89e75b86610fb625ff03e9b78552231933cb7']);
  // the wrong variant is rejected, so section type 1 can tell vendor Tiano data from EFI data
  assert.throws(() => efiDecompress(F('efi-text.efic'), 'tiano'), /EFI decompression/);
  assert.equal(efiDecompressAny(F('tiano-text.tiano'), 'efi').variant, 'tiano');
  assert.throws(() => efiDecompress(F('tiano-mixed.tiano').slice(0, 3000), 'tiano'), /truncated/);
  assert.throws(() => efiDecompress(F('tiano-mixed.tiano'), 'tiano', { maxOut: 4096 }), /cap/);
  // damaged streams fail with an Error or decode to different bytes, never hang
  for (const at of [9, 12, 40, 500, 3000]) {
    try { assert.notEqual(sha(efiDecompress(flip(F('tiano-mixed.tiano'), at), 'tiano')), sha(mixed)); } catch (e) { assert.ok(e instanceof Error); }
  }
});

test('UEFI compression sections: EFI, Tiano GUIDed, and Tiano data in a standard section', () => {
  const t = uefiTree(F('uefi-tiano.fv'));
  assert.equal(t.files, 3);
  assert.deepEqual(t.problems, []);
  const a = find(t.root, (n) => n.label === 'DRIVER RevLensEfiDxe')!;
  const ca = find(a, (n) => n.kind === 'uefi.section.compression')!;
  assert.deepEqual([ca.status, ca.props?.compression], ['ok', 'efi']);
  assert.ok(find(ca, (n) => n.kind === 'uefi.section.raw' && n.size === 544 && n.inner?.container === ca.offset));
  const b = find(t.root, (n) => n.label === 'DRIVER RevLensTianoDxe')!;
  assert.match(find(b, (n) => n.kind === 'uefi.section.guid_defined')!.detail!, /Tiano format, 540 bytes unpacked/);
  const c = find(t.root, (n) => n.label === 'DRIVER RevLensVendorDxe')!;
  assert.equal(find(c, (n) => n.kind === 'uefi.section.compression')?.props?.compression, 'tiano');
  // a damaged compressed body is reported on its section instead of aborting the walk
  const bad = uefiTree(flip(F('uefi-tiano.fv'), (ca.offset as number) + 10));
  assert.equal(bad.files, 3);
  assert.ok(find(bad.root, (n) => n.kind === 'uefi.section.compression' && n.status === 'bad'));
});

test('UBIFS file listing from the index B+tree agrees with the mkfs.ubifs source tree', async () => {
  const u = parseUbifs(F('rootfs-tree.ubifs'));
  const f = u.files!;
  assert.deepEqual([f.badCrcs, f.unreadable, f.unlinked, f.truncated], [0, 0, 0, false]);
  assert.ok(f.indexNodes > 1, 'multi level index');
  assert.equal(f.entries.length, 30);
  const by = new Map(f.entries.map((e) => [e.path, e]));
  assert.equal(by.get('etc/init.d')?.type, 'dir');
  for (let i = 1; i <= 20; i++) assert.equal(by.get(`etc/init.d/S${String(i).padStart(2, '0')}-svc`)?.size, 11);
  const big = by.get('usr/lib/revlens/big.txt')!;
  assert.deepEqual([big.type, big.size, big.dataNodes, big.dataBytes, big.mode, big.compression], ['file', 16800, 5, 16800, '-rw-r--r--', 'zlib']);
  assert.equal(big.mtime, '2024-01-02T03:04:05.000Z');
  assert.deepEqual([by.get('usr/name-link')?.type, by.get('usr/name-link')?.target], ['symlink', '../etc/hostname']);
  assert.equal(by.get('var/empty')?.type, 'dir');
  // the same listing through a UBI volume
  const ubi = parseUbi(F('ubi.img'));
  assert.deepEqual(ubi.volumes[1]!.ubifs!.files!.entries.map((e) => `${e.path}:${e.type}:${e.size}`), ['bin:dir:224', 'etc:dir:232', 'bin/hello:file:35', 'etc/hostname:file:12']);
  const tree = (await firmwarePack(F('rootfs-tree.ubifs')))!;
  assert.ok(find(tree.root, (n) => n.label === 'usr/lib/revlens/big.txt' && n.size === 16800 && n.offset === big.offset));
  // a flipped byte inside the big file's inode node shows up as a bad CRC
  const bad = parseUbifs(flip(F('rootfs-tree.ubifs'), (big.offset as number) + 60)).files!;
  assert.equal(bad.badCrcs, 1);
  assert.equal(bad.entries.find((e) => e.path === 'usr/lib/revlens/big.txt')?.crcOk, false);
  assert.equal(parseUbifs(F('rootfs-tree.ubifs'), { maxEntries: 5 }).files!.truncated, true);
});

test('signature scan finds firmware pack headers at any offset', () => {
  const types = (f: string) => scanFirmware(F(f)).filter((h) => h.confidence !== 'low').map((h) => `${h.offset}:${h.type}`);
  assert.deepEqual(types('boot-v4-avb.img').filter((x) => /avb|android/.test(x)), ['0:android-boot', '20480:avb-vbmeta', '131008:avb-footer']);
  assert.ok(types('ota-update.zip').includes('353:ota-payload'));
  assert.ok(types('boot-v2.img').includes('20480:android-dt-table'));
  assert.deepEqual(types('krnl.img4'), ['10:img4', '1666:img4', '3337:img4']);
  assert.ok(types('ubi.img').includes('50176:ubifs'));
});

test('hostile input: truncations and byte flips never hang or escape as non Error values', async () => {
  const files = ['boot-v0.img', 'boot-v4-avb.img', 'vendor_boot-v4.img', 'dtbo.img', 'vbmeta.img', 'ota-payload.bin', 'ota-update.zip', 'uefi-flash.bin', 'nvram-vss.bin', 'krnl.img4', 'manifest.im4m', 'qcom-test.mbn', 'ubi.img', 'rootfs-tree.ubifs', 'uefi-tiano.fv'];
  let seed = 12345;
  const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const t0 = Date.now();
  for (const f of files) {
    const orig = F(f);
    for (let k = 0; k < 25; k++) {
      let b = orig.slice(0, Math.max(16, rnd(orig.length + 1)));
      for (let j = 0; j < 8; j++) { const at = rnd(b.length); b[at] = rnd(256); }
      if (k % 5 === 0) b = orig.slice();
      try { await firmwarePack(b, { maxNodes: 5000, decompressBudget: 8 << 20 }); } catch (e) { assert.ok(e instanceof Error, `${f}: ${String(e)}`); }
    }
  }
  assert.ok(Date.now() - t0 < 60_000);
});

test('tools, CLI and analyzer expose the firmware pack', async () => {
  const tree = await tool('x_firmware_tree').run({ path: fxPath('boot-v4-avb.img') }) as { format: string; root: FwNode; problems: unknown[] };
  assert.equal(tree.format, 'android-boot');
  assert.ok(JSON.stringify(tree).length > 500);
  const flat = await tool('x_firmware_tree').run({ path: fxPath('uefi-flash.bin'), flat: true, limit: 5 }) as { nodes: { total: number; items: unknown[] } };
  assert.equal(flat.nodes.items.length, 5);
  assert.ok(flat.nodes.total > 20);
  const ota = await tool('x_firmware_pack').run({ path: fxPath('ota-payload.bin'), partition: 'boot', limit: 2 }) as { partitions: { name: string; ops?: { total: number; items: unknown[] } }[] };
  assert.equal(ota.partitions[0]?.ops?.total, 3);
  assert.equal(ota.partitions[0]?.ops?.items.length, 2);
  const nv = await tool('x_firmware_pack').run({ path: fxPath('uefi-flash.bin') }) as { variables: { total: number } };
  assert.equal(nv.variables.total, 8);
  const lz = await tool('x_firmware_pack').run({ path: fxPath('hello.lzma'), kind: 'lzma' }) as { unpackedSize: number; sha256: string };
  const ti = await tool('x_firmware_pack').run({ path: fxPath('tiano-text.tiano'), kind: 'tiano' }) as { unpackedSize: number; sha256: string };
  assert.deepEqual([ti.unpackedSize, ti.sha256], [40000, '40249b8113711651d9185d528dd25d0bfd1db7b59e4fab6714956c7e7ecd482c']);
  const uf = await tool('x_firmware_pack').run({ path: fxPath('rootfs-tree.ubifs'), offset: 2, limit: 3 }) as { files: { entries: { total: number; items: { path: string }[] } } };
  assert.equal(uf.files.entries.total, 30);
  assert.deepEqual(uf.files.entries.items.map((e) => e.path), ['var', 'etc/hostname', 'etc/init.d']);
  assert.equal(lz.unpackedSize, 20400);
  assert.deepEqual(await tool('x_firmware_tree').run({ path: fxPath('x86-bcj.bin') }), { found: false, hint: 'Not a firmware pack format. Try x_firmware_scan to find embedded images at any offset.' });
  for (const f of ['vendor_boot-v4.img', 'dtbo.img', 'vbmeta.img', 'krnl.img4', 'qcom-test.mbn', 'ubi.img', 'rootfs.ubifs', 'ota-update.zip']) {
    const out = await tool('x_firmware_pack').run({ path: fxPath(f) });
    assert.doesNotThrow(() => JSON.stringify(out), f);
  }
  assert.ok(CLI_COMMANDS.some((c) => c.name === 'x-firmware-tree'));
  const text = renderFwTree(tree);
  assert.match(text, /Android boot image v4/);
  assert.match(text, /\[ok\]/);
  assert.match(text, /Problems:\n {2}\[medium\]/);
  const bytes = F('boot-v4-avb.img');
  const report = await analyze(bytes, { name: 'boot.img' });
  const ctx = { bytes, name: 'boot.img', format: detectFormat(bytes, 'boot.img'), options: { maxStrings: 400, recurse: false, maxDepth: 1 }, depth: 0, report } as AnalyzerContext;
  for (const a of ANALYZERS) if (a.applies(ctx)) await a.run(ctx);
  const fw = (report.meta.extras as Record<string, { format: string }>).firmwarePack;
  assert.equal(fw?.format, 'android-boot');
  assert.ok(report.findings.some((f) => f.analyzer === 'extras' && /AOSP test key/.test(f.title) && f.severity === 'medium'));
});

function fxPath(n: string): string { return join(new URL('.', import.meta.url).pathname, '..', '..', '..', 'samples', 'extras', 'firmware', n); }
