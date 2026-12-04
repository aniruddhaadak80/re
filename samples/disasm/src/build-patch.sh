#!/bin/sh
# Rebuilds the patch diff fixtures (src/patchsrv.c, a vulnerable v1 and a fixed v2) with zig cc 0.17.1.
# Usage: ZIG=/path/to/zig sh src/build-patch.sh  (run from samples/disasm), then
#        python3 src/make-patch-reference.py  (pyelftools, macholib and pefile)
set -e
ZIG=${ZIG:-zig}
SRC=src/patchsrv.c
B="-O1 -g0 -fno-inline-functions"
V1="$B -fno-stack-protector"
V2="$B -DPATCHED -fstack-protector-strong -D_FORTIFY_SOURCE=2"
# Linux: v1 without canary, RELRO or BIND_NOW; v2 with canary, FORTIFY and full RELRO
$ZIG cc -target x86_64-linux-gnu $V1 -Wl,-z,norelro -Wl,-z,lazy -o patchsrv-v1-x64.elf $SRC
$ZIG cc -target x86_64-linux-gnu $V2 -Wl,-z,relro -Wl,-z,now -o patchsrv-v2-x64.elf $SRC
$ZIG cc -target aarch64-linux-gnu $V1 -Wl,-z,norelro -Wl,-z,lazy -o patchsrv-v1-arm64.elf $SRC
$ZIG cc -target aarch64-linux-gnu $V2 -Wl,-z,relro -Wl,-z,now -o patchsrv-v2-arm64.elf $SRC
# Windows (MinGW-w64, no symbols, memcpy linked in): only the code changes
$ZIG cc -target x86_64-windows-gnu $B -fno-stack-protector -o patchsrv-v1-x64.exe $SRC
$ZIG cc -target x86_64-windows-gnu $B -DPATCHED -o patchsrv-v2-x64.exe $SRC
# macOS arm64: v2 with a stack canary
$ZIG cc -target aarch64-macos $V1 -o patchsrv-v1-arm64.macho $SRC
$ZIG cc -target aarch64-macos $B -DPATCHED -fstack-protector-strong -o patchsrv-v2-arm64.macho $SRC
rm -f patchsrv-v1-x64.pdb patchsrv-v2-x64.pdb
