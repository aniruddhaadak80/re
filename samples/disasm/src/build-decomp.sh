#!/bin/sh
# Rebuilds the structured decompiler fixtures with zig cc 0.17.1 (run from samples/disasm).
set -e
ZIG=${ZIG:-zig}
$ZIG cc -target x86_64-linux-gnu -O2 -g0 -fPIE -pie -o decomp-x64.elf src/decomp.c
$ZIG cc -target aarch64-linux-gnu -O2 -g0 -o decomp-arm64.elf src/decomp.c
