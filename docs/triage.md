---
title: Capability triage
description: capa style capability rules over disassembly in pure TypeScript, mapped to MITRE ATT&CK and MBC, with evidence addresses, a web triage card, CLI, MCP and SARIF.
order: 20.2
---

# Capability triage

Capability triage answers "what can this binary do?" with rules, the way [Mandiant capa](https://github.com/mandiant/capa) does. RevLens runs the rules over its own disassembly, in pure TypeScript, so it works in the browser, in Node and inside an agent with nothing installed.

Each capability (for example "check for debugger with API" or "inject code into another process") comes with:

- its **namespace** (`anti-analysis/anti-debugging/debugger-detection`),
- the **MITRE ATT&CK** techniques and **MBC** (Malware Behavior Catalog) behaviors it maps to,
- the **scope** it matched at (instruction, basic block, function or file),
- and the **evidence**: which feature matched, at which virtual address, and at which file offset, so you can open the bytes yourself.

A capability is not a verdict. Ordinary programs read files, start processes and open sockets. The triage card adds a **profile** (quiet, common, notable or suspicious) that counts capability kinds malware leans on, such as injection, anti-analysis, persistence, keylogging, credential access and C2, and says which ones it saw.

## Where it runs

| Where | How |
| --- | --- |
| Web app | Open an ELF, PE or Mach-O file and pick the **Triage** tab: profile, ATT&CK matrix by tactic, MBC behaviors, capabilities with evidence. Click an offset to jump to the hex view. Download JSON or SARIF, or paste your own capa rules and run them in the browser. |
| CLI | `revlens triage <file> [--rules <file.yml or folder>] [--no-builtin] [--filter text] [--budget-ms n] [--json \| --sarif] [--out path] [--fail-on-match]` |
| MCP | `disasm_triage` with `path`, optional `rules` (YAML text), `rulesPath`, `builtin`, `filter`, `format` (`json`, `sarif`, `text`), `maxMatches`, `budgetMs` |
| Library | `triage(bytes, options)`, `triageText(result)` and `triageToSarif(result)` from `@revlens/disasm` |
| Combined report | The `triage` analyzer writes the card to `report.meta.triage` and adds every capability to `report.capabilities` with `techniques`, `mbc`, `scope` and evidence offsets. A malware-like profile also adds one medium finding. |

```ts
import { readFile } from 'node:fs/promises';
import { triage, triageToSarif } from '@revlens/disasm';

const bytes = new Uint8Array(await readFile('samples/triage/capdemo-x64.exe'));
const card = await triage(bytes, { name: 'capdemo-x64.exe' });
console.log(card.summary.profile, card.attack.map((t) => t.tactic));
console.log(card.capabilities.map((c) => `${c.name} ${c.attack.map((a) => a.id).join(' ')}`));
const sarif = triageToSarif(card);
```

## How matching works

RevLens finds functions and builds their control flow graphs (see [disassembler](disassembler.md)), then extracts features bottom up:

| Scope | Features |
| --- | --- |
| instruction | `api` (calls through import stubs, IAT slots, loaded IAT pointers, and direct calls to named functions in static builds), `number` (immediates that are not addresses or stack adjustments), `offset` (structure displacements such as `[rcx+0x30]`), `mnemonic`, `string` and `substring` (referenced strings), `bytes` (the first 256 bytes at referenced data), `characteristic`: `nzxor`, `peb access`, `fs access`, `gs access`, `indirect call`, `recursive call`, `cross section flow`, `call $+5` |
| basic block | everything in its instructions, plus `tight loop` and `stack string` (8 or more printable bytes stored to the stack as immediates, directly or through a register) |
| function | everything in its blocks, plus `loop` (a back edge in the CFG) and `calls from` |
| file | `import`, `export`, `section`, every printable ASCII and UTF-16LE string in the file, `embedded pe`, plus the names of rules that matched in functions |

`os`, `arch` and `format` are true everywhere for the file being scanned (`windows`, `linux`, `macos`; `i386`, `amd64`, `aarch64`, `arm`; `pe`, `elf`, `macho`, `dotnet`).

Rules at each scope run in dependency order, and a rule that matches becomes a `match` feature for the larger scopes, by name and by every prefix of its namespace. So a function rule can say `match: host-interaction/process/create` and be true when any process creation rule matched in that function.

The function pass has a time budget (15 s by default, 6 s inside the combined report). When it runs out, `stats.complete` is false and a note says how many functions were seen. Raise `budgetMs` for a full pass on large binaries.

## Rule format

Rules use the documented [capa rule format](https://github.com/mandiant/capa-rules/blob/master/doc/format.md), so capa rules load as they are. One YAML document per rule; separate several with a line of `---`.

```yaml
rule:
  meta:
    name: check for debugger with API
    namespace: anti-analysis/anti-debugging/debugger-detection
    description: Calls a Windows API that reports whether a debugger is attached.
    scopes: {static: function}
    att&ck: ['Defense Evasion::Debugger Evasion [T1622]']
    mbc: ['Anti-Behavioral Analysis::Debugger Detection [B0001]']
  features:
    - or:
      - api: IsDebuggerPresent
      - api: CheckRemoteDebuggerPresent
      - and:
        - api: NtQueryInformationProcess
        - number: 0x7 = ProcessDebugPort
```

| Part | Supported |
| --- | --- |
| meta | `name`, `namespace`, `description`, `scopes: {static: ...}` or the older `scope`, `att&ck`, `mbc`, `references`, `lib` (library rules are usable through `match` but not reported) |
| operators | `and`, `or`, `not`, `optional`, `N or more`, `count(feature): N`, `N or more`, `N or fewer`, `(N, M)` |
| subscopes | `instruction:`, `basic block:` inside a function rule; `basic block:` and `instruction:` inside larger scopes |
| features | `api` (with or without a DLL prefix such as `kernel32.CreateFile`; `CreateFile` matches `CreateFileA` and `CreateFileW`), `import`, `export`, `string` (exact or `/regex/i`), `substring`, `bytes`, `number`, `offset`, `operand[i].number`, `operand[i].offset`, `mnemonic`, `characteristic`, `section`, `match`, `os`, `arch`, `format`; values can carry ` = description` |

Features RevLens does not extract yet (`property`, `class`, `namespace`, `com`, .NET specific ones) load as features that never match, and the rule is listed under `ruleWarnings`. A rule that cannot be parsed is listed under `ruleErrors` with the reason, and the other rules still run. Regexes are checked for catastrophic backtracking before they are compiled, YAML aliases are capped, and rule text, nesting depth and node counts have limits.

## The starter pack

79 rules written for RevLens ship in `packages/disasm/src/triage/pack.ts`. Every rule has a description, a namespace and an ATT&CK or MBC mapping, and the test suite checks that they parse, resolve their `match` references and stay quiet where they should.

| Area | Rules |
| --- | --- |
| Anti-analysis | debugger APIs, PEB `BeingDebugged` and `NtGlobalFlag`, TracerPid, ptrace, VM strings, CPUID hypervisor leaf, timing checks, delayed execution, stack strings, UPX |
| Data | XOR loops, Base64 alphabet, CRC32, FNV, MD5, SHA-1, SHA-256, AES S-box and AES-NI, RC4 key schedule shape, Windows crypto APIs, random numbers |
| Processes | create (Windows and Linux), fork, shell commands, injection, hollowing, Linux process memory writes, process enumeration (including names resolved at run time), terminate, threads, RWX memory |
| Linking and loading | runtime linking on Windows and Linux, PEB loader walks, PE header parsing, embedded PE files |
| Host | registry open, query and set, autorun keys, Run key persistence, services, scheduled tasks, cron and systemd, file listing, read, write and delete, hostname, OS version, user name, environment variables, network configuration, shutdown |
| Collection and credentials | screenshots, keylogging by polling and by hook, clipboard, SeDebugPrivilege, LSASS access, browser credential stores, SSH keys |
| Communication | Winsock, sockets, connect, send, receive, listen, DNS, HTTP clients (including a hand written request line), downloads, URLs with raw IPs, Tor onion names, reverse shells on Linux and pipe shells on Windows |
| Impact | shadow copy deletion and recovery tampering |

## Test fixtures

There is no malware in the repository. `samples/triage/` holds three small programs built from `samples/triage/src/capdemo-win.c` and `capdemo-linux.c` (CC0, built with zig cc 0.17.1 by `build.sh`): `capdemo-x64.exe`, `capdemo-x64.elf` and `capdemo-arm64.elf`. They call the APIs and use the code shapes the rules look for (debugger checks, timing, registry reads, file listing, CRC32, FNV, a XOR loop, a stack string, runtime linking, process listing) and only print what they find. The two actions with side effects, starting a process and opening a socket, run only when asked for on the command line, start `cmd.exe /c ver` or `/bin/true`, and connect to localhost. The tests also run the pack over the other real binaries in `samples/` to make sure it stays quiet where it should, for example no injection, keylogging or persistence in a hello world.

## SARIF

`--sarif` (or `format: 'sarif'`) writes SARIF 2.1.0: one rule per capability with its namespace, scope, ATT&CK and MBC ids as tags and a link to the ATT&CK page, and one result per match with the file offset as a byte region, the function as a logical location, and every evidence item as a related location. Capabilities in malware-leaning namespaces are `warning`, the rest `note`. Upload it to GitHub code scanning like any other RevLens SARIF ([SARIF and CI](sarif-and-ci.md)).

## Differences from capa

- capa has a much larger rule set (capa-rules), dynamic analysis from sandbox traces, .NET and COM features, and properties. RevLens ships 79 rules and reads capa rules, but does not bundle capa-rules.
- RevLens matches static disassembly only, from its own loaders and decoders. Function discovery and CFG recovery differ from IDA, Ghidra or vivisect, so counts and addresses can differ from capa's on the same file.
- Stack strings are found with a block level heuristic, not by emulation.
- `calls to`, `unmanaged call`, `mixed mode` and `forwarded export` are parsed but not extracted yet.
