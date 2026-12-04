#!/bin/sh
# Builds the triage fixtures with zig cc 0.17.1 (pip install ziglang==0.17.1).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-zig}
$ZIG cc -target x86_64-windows-gnu -O1 -g0 -s -fno-inline-functions capdemo-win.c -o ../capdemo-x64.exe -ladvapi32 -lws2_32
$ZIG cc -target x86_64-linux-gnu -O1 -g0 -fno-inline-functions capdemo-linux.c -o ../capdemo-x64.elf
$ZIG cc -target aarch64-linux-gnu -O1 -g0 -fno-inline-functions capdemo-linux.c -o ../capdemo-arm64.elf
rm -f ../*.pdb ../*.lib
