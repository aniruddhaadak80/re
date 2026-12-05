---
title: Firmware pack
description: Android boot, vendor_boot, DTBO, vbmeta and OTA payloads, UEFI images with NVRAM, Apple Image4, Qualcomm signed ELF and UBI/UBIFS, unpacked and checked in pure TypeScript in the browser and in Node, with no binwalk or unblob to install.
order: 24.55
---

# Firmware pack

RevLens opens the firmware formats people actually meet on phones, laptops and routers, and checks every digest, CRC and signature it can. It is pure TypeScript: the same code runs in the web app's worker, in the CLI and behind the MCP server, with no `binwalk`, `unblob`, `mkbootimg` or Python to install. Inputs are treated as hostile: every read is bounds checked, nested containers have a depth limit, decompression has a byte budget and trees have a node cap.

| Format | What you get | Checks |
| --- | --- | --- |
| Android boot.img v0 to v4 | header fields, kernel format, ramdisk (gzip, LZ4 legacy or plain cpio) with its file list, second stage, recovery DTBO, DTB, v4 boot signature | the `id` digest over every section (v0 to v2), the AVB footer below |
| Android vendor_boot v3 and v4 | vendor ramdisk table (names, types, board ids) with each ramdisk listed, DTB, bootconfig | AVB footer |
| DTB / DTBO tables (`dtbo.img`, `dtb.img`) | every entry with id, revision, model, compatible, overlay fragments and their targets | |
| Android Verified Boot (vbmeta images and footers on any partition image) | algorithm, rollback index, flags, release, hash, hashtree, property, kernel cmdline and chain partition descriptors | the vbmeta hash, the RSA signature (PKCS#1 v1.5, 2048 to 8192 bit), the hash descriptor digest over the image itself, AOSP test keys, `VERIFICATION_DISABLED` and `HASHTREE_DISABLED` |
| Android OTA `payload.bin`, or an OTA zip that stores one | manifest (decoded with the field numbers of AOSP's `update_metadata.proto`), partitions with old and new sizes and hashes, install operations by type, dynamic partition groups, VABC settings, APEX info, signature blobs | the SHA-256 of every operation's data blob, `FILE_HASH` and `METADATA_HASH` from `payload_properties.txt` |
| UEFI images, capsules and firmware volumes | Intel flash descriptor regions, volumes (FFS v1 to v3, extended headers, block maps), FFS files, sections with recursion into LZMA, LZMA + x86 BCJ, EFI 1.1 and Tiano compression (both variants told apart automatically, also when a vendor puts Tiano data in a standard compression section), CRC32 and uncompressed encapsulation, nested volumes, PE32 and TE images with machine and SHA-256, UI and version strings, dependency expressions, Intel microcode | volume header checksums, FFS header and data checksums, CRC32 sections, microcode checksums |
| UEFI NVRAM | VSS stores (plain and authenticated) and AMI NVAR entries with their GUID store; Boot#### load options, BootOrder, SecureBoot, SetupMode and signature databases decoded | stored `SecureBoot = 0` and `SetupMode = 1` are reported |
| Apple Image4 (IMG4, IM4P, IM4M, IM4R) | payload type, description, keybags, compression info; LZSS `complzss` payloads unpacked and sniffed (Mach-O, iBoot); manifest properties (ECID, CHIP, BORD, nonces), per image digests and the certificate chain; restore info nonce | Adler-32 of LZSS payloads, the IM4M RSA signature against its own leaf certificate, the IM4P digest inside the IM4M |
| Qualcomm signed ELF (MBN: modem, TrustZone, DSP, GPU zap shaders) | segment types and permissions from `p_flags`, the hash segment header (v3, v5, v6, v7), metadata sizes, signature and certificate chain with Qualcomm's OU attestation fields (SW_ID, HW_ID, OEM_ID, DEBUG) | every segment against the signed SHA-256 or SHA-384 hash table, test certificate chains |
| UBI and UBIFS | eraseblock size, erase counters, image sequence, volume table (names, types, reserved blocks, autoresize), LEB to PEB maps, UBIFS superblock and master node, and a UBIFS file listing (paths, types, sizes, modes, owners, mtimes, symlink targets, data node counts) read from the committed index B+tree, inside UBI or from a bare UBIFS image | EC and VID header CRCs, volume table record CRCs, static volume data CRCs, UBIFS node CRCs, interrupted updates |

Formats RevLens already read before this pack still apply: the binwalk style signature scan (`x_firmware_scan`), uImage, FIT and device trees, Intel HEX, SREC, UF2, DfuSe, ESP32, SquashFS, cpio and TRX (`x_firmware_parse`).

## Web app

Open a file on the [Analyze](https://aniruddhaadak80.github.io/re/analyze) page and pick the **Firmware** tab. The tree shows every structure with its offset (click it to jump to the hex view), its size, a one line summary and a green or red mark for each check. Nodes inside decompressed data show their offset in the unpacked stream and the file offset of the compressed container. The **Checks** panel lists what failed, and the same items appear as findings. Try the "Android boot.img (AVB)" sample: its verified boot metadata is signed with a public AOSP test key, which RevLens flags.

## CLI

```sh
revlens extras x-firmware-tree boot.img
revlens extras x-firmware-tree OVMF.fd --flat --limit 50
revlens extras x-firmware-pack update.zip --partition system --limit 20
revlens extras x-firmware-pack bios.bin --kind uefi --json   # NVRAM variables, paged
revlens extras x-firmware-pack blob.bin --kind lzma --at 0x1234
```

`x-firmware-tree` prints an indented tree with `[ok]` and `[BAD]` marks and the problems at the end. Add `--json` for the raw result.

## MCP tools

- `x_firmware_tree`: detect the format and return the tree (`maxDepth`, or `flat` with paging) plus `problems`.
- `x_firmware_pack`: structured detail for one format, with paging for OTA operations, NVRAM variables, MBN segments, UBI LEB maps and UBIFS file listings. `verify` hashes OTA operation data; `kind: efi` or `kind: tiano` with `at` unpacks an EFI 1.1 or Tiano stream.

## Library

```ts
import { firmwarePack, parseAndroidBoot, parseAvbFooter, parsePayload, uefiTree, parseImg4, parseMbn, parseUbi, parseUbifs, lzmaDecompress, efiDecompress } from '@revlens/extras';

const tree = await firmwarePack(bytes);        // null when the file is none of these formats
console.log(tree?.summary, tree?.problems);
```

## How it was checked

The fixtures in `samples/extras/firmware` were made with the real tools: AOSP `mkbootimg.py`, `mkdtboimg.py` and `avbtool.py` (with the public AOSP test keys), a payload encoded by the protobuf runtime from AOSP's `update_metadata.proto`, `pyimg4` for Image4 payloads, mtd-utils `mkfs.ubifs` and `ubinize`, and EDK2's `EfiCompress` and `TianoCompress` (through the MIT licensed `uefi_firmware` Python wheel) for the EFI and Tiano streams; the decoder itself is written from the UEFI specification. The build scripts are in `samples/extras/src`. `npm run fetch-fixtures` adds real OVMF builds from the TianoCore EDK2 nightly project and two Qualcomm zap shader images from linux-firmware; the tests parse them when present. Every check is also run on a copy with one byte changed, to show that it fails when it should.

## Not covered yet

- Brotli compressed UEFI sections are listed but not unpacked.
- LZFSE Image4 payloads are listed but not unpacked; Image4 ECDSA signatures are not checked.
- UBIFS file contents (lzo, zlib, zstd data nodes are counted but not extracted), journal replay for uncleanly unmounted UBIFS, JFFS2 and YAFFS2.
- Qualcomm MBN signature verification (the hash table, certificate chain and attestation fields are checked and shown) and legacy non ELF MBN headers.
- OTA delta application (operations are listed and their data hashes checked, nothing is patched).
