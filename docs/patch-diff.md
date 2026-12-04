---
title: Security patch diffing
description: Diff two builds of a native program and see which changed functions look like security fixes, with side by side disassembly and pseudo code, Markdown, HTML and SARIF.
order: 8.5
---

# Security patch diffing

A vendor ships a patch with a one line advisory. Which function did they fix? Patch diffing answers that: pair the functions of the old and the new build, throw away the ones that did not change, and look first where a check, a size or an error path changed. RevLens does this for ELF, PE and Mach-O on x86, x86-64, AArch64 and ARM, in the CLI, the MCP server and the browser, with nothing to install.

```bash
npx revlens patchdiff old.so new.so                 # ranked summary
npx revlens patchdiff old.exe new.exe --md --out patch.md
npx revlens patchdiff old.elf new.elf --html --out patch.html
npx revlens patchdiff old.elf new.elf --sarif --out patch.sarif
npx revlens patchdiff old.elf new.elf --json --fail-on high
```

In the web app, open **Diff**, drop the two builds (or press the patch diff demo), and press **Run patch diff**. The analysis runs in a worker on your device.

## How it works

1. **Pair functions.** The function matcher from [function matching](function-matching-and-value-flow.md) pairs the two builds by names, identical normalized code, strings, imports and constants, CFG shape and call graph propagation, so it also works on stripped builds (`--no-names` matches by code alone).
2. **Keep what changed.** Pairs whose normalized instructions are equal are identical: addresses and branch targets are normalized, so relocation alone is not a change.
3. **Diff each changed pair.** An LCS diff of the normalized instructions gives the added and removed lines with their addresses on both sides.
4. **Score security signals.** Each signal has a weight, a direction (fix, regression or context) and evidence addresses. The score is the sum, capped at 100.
5. **Explain.** The top functions get a side by side pseudo code diff from the built in lifter.

| Signal | Weight | What it looks for |
| --- | --- | --- |
| `bounds-check-before-copy` | 40 | New compare or compare-and-branch instructions before a call to a copy routine (`memcpy`, `memmove`, `strcpy`, `strncpy`, `read`, `recv`, `fread`, `sprintf`, the `_chk` variants, ...) |
| `removed-check-before-copy` | 35, regression | A compare before a copy is gone and nothing replaced it |
| `dangerous-call-removed` | 35 | Fewer calls to `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`, `system`, `alloca`, ... and the safer replacement it found |
| `alloc-size-changed` | 30 (25 by instructions) | The size argument of `malloc`, `calloc`, `realloc`, `operator new`, `HeapAlloc`, `VirtualAlloc`, ... changed (from the value tracker), or the instructions computing it changed |
| `dangerous-call-added` | 25, regression | New calls to a dangerous routine |
| `stack-protector-removed` | 25, regression | The function no longer checks a stack canary |
| `copy-length-changed` | 20 | The length argument of a copy routine changed |
| `new-error-return` | 20 | A new negative constant moved into the return register (`mov eax, 0xfffffffe`, `mov w0, #-2`) |
| `new-compare` | 8 to 20 | More compare instructions than before |
| `allocator-changed` | 15 | For example `malloc` replaced by `calloc` |
| `new-abort-path` | 15 | New calls to `abort`, `__assert_fail`, `__fortify_fail`, `_invalid_parameter`, ... |
| `fortified-call` | 12 | A `__*_chk` variant is now used |
| `new-return-path` | 10 | More return blocks, without a new error constant |
| `stack-protector-added` | 10 | The function now checks a stack canary |
| `sink-touched` | 5, context | Any change in a function that copies or allocates |

Scores of 60 and more are **high**, 30 and more **medium**, 10 and more **low**. The verdict is "likely security fix" when the fix signals add up to 30 or more, and "possible security regression" when regression signals outweigh them.

The report also has the binary level picture: **hardening changes** from checksec (RELRO, NX, PIE, canary, FORTIFY, CET, BTI and PAC, ASLR, CFG, GS, ...) marked improved or regressed, **imports** added and removed with the dangerous and fortified ones called out, and the functions that only exist in one build.

## Output

| Format | Use |
| --- | --- |
| summary (default) | the ranked list with signals and evidence addresses in the terminal |
| `--json` | the full `revlens/patchdiff@1` report: every changed function with signals, side by side rows (`op` is `=` same, `~` changed pair, `-` only old, `+` only new, `@@` elided) and pseudo code rows |
| `--md` | a Markdown report for an issue or pull request, with the top functions as side by side text diffs |
| `--html` | a self contained HTML report with no scripts and a strict CSP, every value escaped, dark and light |
| `--sarif` | SARIF 2.1.0, one result per security relevant function (rule `patchdiff/<signal>`, logical location `name@address`, byte offset of the function in the new file), plus hardening and import results |

`--fail-on low|medium|high` exits with code 2 when a function at or above that severity is ranked, for CI gates on a vendor drop.

## For agents

The `patch_diff` MCP tool takes `path` (old) and `path2` (new). By default it answers with a compact view sized for a context window: the top 10 functions with signals, evidence and the first 60 side by side rows, then the rest by name. Ask for `format: "markdown"`, `"html"`, `"sarif"` or `"full"` for the other outputs. Follow up with `disasm_compare_functions` or `disasm_pseudocode` on one function.

## Library

```ts
import { patchDiff } from '@revlens/engine';
import { patchDiffToMarkdown, patchDiffToSARIF } from '@revlens/core';

const report = await patchDiff({ bytes: oldBytes, bytes2: newBytes, nameA: 'old.so', nameB: 'new.so' });
console.log(report.summary);
writeFileSync('patch.sarif', JSON.stringify(patchDiffToSARIF(report)));
```

`@revlens/core` holds the architecture neutral ranker (`rankPatch`), the line diff and the renderers; `@revlens/disasm` produces the input (`disasmPatchDiff`); `@revlens/engine` adds the hardening checks.

## Test fixture

`samples/disasm/src/patchsrv.c` is a small record parser in two versions: version 2 adds a bounds check before a `memcpy` into a 64 byte buffer, fixes an off by one allocation and replaces `strcpy`, adds an overflow guard and a larger element size to an array allocation, and replaces `sprintf` with `snprintf`. It is built for x86-64 and AArch64 Linux (version 2 also with stack protector, FORTIFY and full RELRO), x86-64 Windows and AArch64 macOS. `samples/disasm/patch-reference.json` holds the expected ranking, and the tests check it on every build.

## Limits

- The signals are heuristics. A high score says "review this first", not "this was a vulnerability". Compiler changes (a new canary, fortified calls) show up as low scoring changes in many functions; the weights keep real logic changes on top.
- Function pairing is only as good as the matcher. Heavily inlined or reordered code can pair functions wrongly; the `match.method` and `match.confidence` of each function say how it was paired.
- Argument values come from the bounded value tracker. When it cannot name a size (it is computed at run time), the `alloc-size-changed` signal falls back to the instructions right before the call.
- Each function diff compares at most 1500 instructions per side.

The idea of ranking changed functions follows the long tradition of binary diffing tools such as BinDiff and Diaphora. RevLens does not use their code.
