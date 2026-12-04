# samples/triage

Benign test programs for capability triage (`@revlens/disasm` triage engine). No malware is kept in
this repository: these programs only call the APIs and use the code shapes that capability rules look
for, and print what they find.

| File | Source | Target and flags |
| --- | --- | --- |
| capdemo-x64.exe | `src/capdemo-win.c` | x86_64-windows-gnu, `-O1 -g0 -s -fno-inline-functions`, linked with advapi32 and ws2_32 |
| capdemo-x64.elf | `src/capdemo-linux.c` | x86_64-linux-gnu, `-O1 -g0 -fno-inline-functions` |
| capdemo-arm64.elf | `src/capdemo-linux.c` | aarch64-linux-gnu, `-O1 -g0 -fno-inline-functions` |

Sources are written for this repo and released as public domain (CC0). Built by `src/build.sh` with
`zig cc` 0.17.1 (clang/LLVM, MIT licensed toolchain, installed from the `ziglang` PyPI wheel). The C
runtime pieces linked in come from glibc stubs, MinGW-w64 (public domain and ZPL) and compiler-rt
(Apache-2.0 with LLVM exception), as shipped by zig.

What the programs do: check for a debugger (IsDebuggerPresent, CheckRemoteDebuggerPresent, or
TracerPid and PTRACE_TRACEME), time a short sleep, read the host and user name and OS version, read a
registry value under the Run key (Windows, read only), list the current directory, read the first 256
bytes of their own file and CRC32 them, resolve GetTickCount64 and EnumProcesses at run time (Windows),
hash a name with FNV-1a, XOR-decode a greeting, and build a string on the stack. Starting a process
(`cmd.exe /c ver` or `/bin/true`) and connecting to localhost:8080 happen only with `--run` or `--net`.
