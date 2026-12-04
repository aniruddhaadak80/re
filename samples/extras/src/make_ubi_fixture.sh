#!/usr/bin/env bash
# Builds samples/extras/firmware/ubi.img with the real mtd-utils 2.3.1 tools (GPL-2.0, run
# as programs only, nothing linked): mkfs.ubifs makes a UBIFS volume from a small tree and
# ubinize lays it out on 16 KiB eraseblocks with 512 byte pages, next to a static "kernel"
# volume. Usage: MTD_BIN=<dir with mkfs.ubifs and ubinize> bash src/make_ubi_fixture.sh
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d)
mkdir -p "$T/root/etc" "$T/root/bin"
printf 'revlens-ubi\n' > "$T/root/etc/hostname"
printf '#!/bin/sh\necho RevLens UBI fixture\n' > "$T/root/bin/hello"
python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256)) * 24)" > "$T/kernel.bin"
"$MTD_BIN/mkfs.ubifs" -r "$T/root" -m 512 -e 15360 -c 64 -x zlib -U -o "$T/rootfs.ubifs"
cat > "$T/ubi.ini" <<INI
[kernel]
mode=ubi
image=$T/kernel.bin
vol_id=0
vol_type=static
vol_name=kernel

[rootfs]
mode=ubi
image=$T/rootfs.ubifs
vol_id=1
vol_type=dynamic
vol_name=rootfs
vol_size=640KiB
vol_flags=autoresize
INI
"$MTD_BIN/ubinize" -o firmware/ubi.img -p 16KiB -m 512 -s 512 -Q 305419896 "$T/ubi.ini"
cp "$T/rootfs.ubifs" firmware/rootfs.ubifs
rm -rf "$T"; ls -la firmware/ubi.img firmware/rootfs.ubifs
