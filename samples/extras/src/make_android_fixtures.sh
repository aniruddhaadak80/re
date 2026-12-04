#!/usr/bin/env bash
# Builds the Android firmware fixtures in samples/extras/firmware with the real AOSP tools
# (Apache-2.0): mkbootimg.py, mkdtboimg.py and avbtool.py, fetched from android.googlesource.com.
# The AVB keys are the public AOSP test keys from external/avb/test/data, so the parser's
# "signed with a test key" finding fires on purpose. Needs python3 and the PyPI "fdt" package.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=firmware
T=$(mktemp -d)
g() { curl -sf "https://android.googlesource.com/$1?format=TEXT" | base64 -d > "$T/$2"; }
g platform/system/tools/mkbootimg/+/refs/heads/main/mkbootimg.py mkbootimg.py
mkdir -p "$T/gki" && touch "$T/gki/__init__.py"
g platform/system/tools/mkbootimg/+/refs/heads/main/gki/generate_gki_certificate.py gki/generate_gki_certificate.py
g platform/system/libufdt/+/refs/heads/main/utils/src/mkdtboimg.py mkdtboimg.py
g platform/external/avb/+/refs/heads/main/avbtool.py avbtool.py
g platform/external/avb/+/refs/heads/main/test/data/testkey_rsa2048.pem testkey_rsa2048.pem
g platform/external/avb/+/refs/heads/main/test/data/testkey_rsa4096.pem testkey_rsa4096.pem
python3 - "$T" <<'PY'
import sys, gzip, struct, fdt
t = sys.argv[1]
# arm64 Image header: code0/1, text_offset, image_size, flags, res, magic "ARM\x64" at 56
img = struct.pack('<IIQQQQQQ4sI', 0x91005a4d, 0x14000000, 0x80000, 0x2000, 0xa, 0, 0, 0, b'ARM\x64', 0) + bytes(range(256)) * 31
open(f'{t}/Image', 'wb').write(img)
open(f'{t}/ramdisk.gz', 'wb').write(gzip.compress(open('rootfs.cpio', 'rb').read(), mtime=0))
open(f'{t}/second.bin', 'wb').write(b'RevLens second stage loader\n' * 8)
for i, (target, prop) in enumerate([('/soc/serial@1000', 'okay'), ('/soc/i2c@2000', 'disabled')]):
    root = fdt.Node('/')
    frag = fdt.Node(f'fragment@{i}'); frag.append(fdt.PropStrings('target-path', target))
    ov = fdt.Node('__overlay__'); ov.append(fdt.PropStrings('status', prop)); frag.append(ov)
    root.append(frag)
    tree = fdt.FDT(); tree.root = root
    open(f'{t}/overlay{i}.dtbo', 'wb').write(tree.to_dtb(version=17))
open(f'{t}/bootconfig.txt', 'w').write('androidboot.hardware=revlens\nandroidboot.serialno=0123456789\n')
PY
cd "$T"
python3 mkdtboimg.py create dtbo.img --page_size=4096 overlay0.dtbo --id=0x100 --rev=0x1 overlay1.dtbo --id=0x200 --rev=0x2
cp dtbo.img "$OLDPWD/$OUT/dtbo.img"
python3 mkbootimg.py --header_version 0 --kernel Image --ramdisk ramdisk.gz --second second.bin --pagesize 2048 --base 0x80000000 --board revlens-v0 --cmdline "console=ttyMSM0,115200n8 androidboot.hardware=revlens" --os_version 9.0.0 --os_patch_level 2019-06 -o "$OLDPWD/$OUT/boot-v0.img"
python3 mkbootimg.py --header_version 2 --kernel Image --ramdisk ramdisk.gz --dtb "$OLDPWD/board.dtb" --recovery_dtbo dtbo.img --pagesize 4096 --board revlens-v2 --cmdline "console=ttyS0" --os_version 11.0.0 --os_patch_level 2021-03 -o "$OLDPWD/$OUT/boot-v2.img"
python3 mkbootimg.py --header_version 4 --kernel Image --ramdisk ramdisk.gz --cmdline "console=ttyS0 loglevel=4" --os_version 14.0.0 --os_patch_level 2024-02 -o boot-v4.img
python3 avbtool.py add_hash_footer --image boot-v4.img --partition_name boot --partition_size 131072 --algorithm SHA256_RSA4096 --key testkey_rsa4096.pem --salt 5eed --prop com.android.build.boot.os_version:14 --rollback_index 3
cp boot-v4.img "$OLDPWD/$OUT/boot-v4-avb.img"
python3 mkbootimg.py --header_version 4 --vendor_boot "$OLDPWD/$OUT/vendor_boot-v4.img" --vendor_cmdline "androidboot.console=ttyS0" --board revlens-vnd --pagesize 4096 --dtb "$OLDPWD/board.dtb" --vendor_bootconfig bootconfig.txt \
  --ramdisk_type platform --ramdisk_name platform --vendor_ramdisk_fragment ramdisk.gz \
  --ramdisk_type dlkm --ramdisk_name dlkm --board_id0 0x1234 --vendor_ramdisk_fragment ramdisk.gz
python3 avbtool.py extract_public_key --key testkey_rsa2048.pem --output vb.avbpubkey
python3 avbtool.py make_vbmeta_image --output "$OLDPWD/$OUT/vbmeta.img" --algorithm SHA256_RSA2048 --key testkey_rsa2048.pem --include_descriptors_from_image boot-v4.img --chain_partition vendor_boot:1:vb.avbpubkey --flags 2 --rollback_index 7 --kernel_cmdline "dm=verity-off"
cd "$OLDPWD" && rm -rf "$T" && ls -la "$OUT"
