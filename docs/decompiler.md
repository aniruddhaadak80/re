# Structured C decompiler

RevLens has its own decompiler for x86-64 and AArch64. It is written in TypeScript, runs in Node,
in a browser worker and in the web app, and needs no Ghidra, Java or Python. It turns one function
into structured C with every line tied to the instruction address it came from.

```
revlens decompile app.elf check_password
revlens decompile app.elf main --evidence      # address of each line in a gutter
revlens decompile app.elf main --light         # the older light lift
revlens decompile app.elf main --json          # code, signature, params, locals, stats, notes
```

MCP tool: `disasm_decompile` (`path`, `function`, optional `maxLines`, `engine`, `evidence`).
Library: `disasmDecompile({ path | bytes, function })` or `decompileFunction(program, analyzedFunction)`
from `@revlens/disasm`. The web app's Disassembler shows it in the **Decompiled C** tab, with a
**Show addresses** toggle.

## Example

`check_password` from `samples/disasm/hello-x64.elf` (clang -O2):

```c
int32_t check_password(char *a1)
{
  int32_t v1;
  int8_t v2;

  v1 = strcmp(a1, "revlens-secret-key");
  v2 = v1 == 0;
  puts(v1 == 0 ? "access granted" : "access denied");
  return v2;
}
```

A jump table becomes a `switch` with the source's case values, even when the compiler subtracted a
bias before indexing (`switch-x64.elf`, `biased_switch`):

```c
  switch (a1) {
  case 100:
    ...
  case 111:
    ...
  default:
    hit(-1);
    return 0;
  }
```

And -O0 code reads like the source, with stack slots as typed locals (`switch-arm64-O0.elf`,
`locals_demo`):

```c
  for (local_44 = 0; local_44 < 8; local_44++) {
    ((int32_t *)&local_38)[local_44] = local_3c * local_44 + local_40;
  }
```

## How it works

1. **Lifting.** Each instruction becomes statements in a small expression IR: register and flag
   definitions, stores, calls, returns and branches. x86-64 is read from iced-x86 (Node) or
   Capstone (browser) Intel syntax, AArch64 from Capstone. Stack accesses through `rsp`/`rbp` and
   `sp`/`x29` are tracked to offsets from the stack pointer at entry, so they become named slots.
   Prologue and epilogue code (frame setup, callee saved register spills) is dropped.
2. **Calls.** Arguments come from the calling convention (SysV, Win64, AAPCS64) and the callee: a
   built in table of about 200 C library, POSIX and Win32 prototypes, the parameter count of
   functions in the same program, or the argument registers written just before the call. Return
   values come from the prototype or from whether the callee ever sets the return register.
3. **SSA-lite.** Reaching definitions over registers and flags. A definition used once is folded
   into its use when nothing in between can change its value (no redefinition of an operand, and
   no store or call between when it reads memory or is a call). Constants, addresses and copies
   are propagated, dead definitions removed, and flags folded into the conditions that read them
   (`cmp` + `jl` becomes `a < b`). Flags that cannot be folded become a boolean variable.
   Out of SSA, registers become variables by def-use webs, so one register can be several
   variables and incoming argument registers become parameters `a1..aN`.
4. **Structuring.** Natural loops (from dominators), `if`/`else` by immediate post-dominators,
   `switch` from the jump tables the CFG analysis already recovered (the range check becomes
   `default`), `&&` and `||` from chains of empty conditional blocks, and `while (c)`,
   `do { } while (c)` and `for (...)` by rewrites. Small blocks that end the function are copied
   instead of jumped to. Anything that is not structured (irreducible loops, shared tails) gets a
   label and a `goto`, so the output is always complete.
5. **Types.** Integer widths from definitions and reads; pointers from dereferences (typed
   element pointers when every access is `p[i]`, byte pointers otherwise); `char *` from string
   literals, `printf` style format strings and prototypes; copies share types.

## Evidence

`--evidence` (MCP: `evidence: true`) returns the instruction address for every line. Use it with
`disasm_function`, `disasm_at` or `verify_claim` to check a statement against the bytes.

## Limits (honest)

- Integer code only. Floating point and SIMD instructions stay as `__asm__("...")` statements, so
  vectorized loops show their scalar setup and remainder but not the vector body.
- Floating point parameters and return values (`xmm0`, `d0`) are not part of signatures yet:
  `double` arguments show as a `(void)` parameter list and are read as `xmm0` / `d0` in the body.
- AArch64 gaps: NEON loads, stores and arithmetic stay as `__asm__`; inside those statements the
  register names are the machine's (`v5.16b`, `x11`), not the C variables (`v5`), so read them as
  assembly. `ccmp`/`ccmn` chains, `csel`/`cset`/`cinc` and `fcmp` are lifted.
- 8 and 16 bit register writes are treated as full writes of the narrow value.
- `cmp`, `test`, `sub` and logic operations are exact. After `add` the carry and overflow are
  exact (`(uint32_t)(a + b) < a`), after `neg` too (`a != 0`, `a == INT_MIN`). After `inc`, `dec`
  and shifts, signed conditions use the sign of the result. Carry chains (`adc`, `sbb`) and the
  overflow of `imul` keep the instruction as `__cond_o(__flags_of("imul rax, rdx"))`.
- Flags set on several paths and read once where they join (each `case` does `test r, r`, the
  join does `cmovns`) become one boolean variable assigned on every path; flags read by several
  different conditions get one boolean per condition.
- No struct or array layout recovery: field accesses print as `*(int32_t *)(p + 8)`, stack arrays
  as `((int32_t *)&local_38)[i]`.
- Division by multiplication with a magic constant is not reversed.
- Jump tables that the CFG analysis does not resolve (for example some -O0 tables spilled through
  the stack) stay as `goto *...; // unresolved indirect jump`.
- x86 (32 bit), ARM32 and Thumb use the light lift. The output says so (`engine: "light"`).
- It is for reading. It does not try to produce code that recompiles.

For the hardest functions, the [Ghidra and r2ghidra bridges](bridges.md) are still there and work
on the same addresses.

## Tests

`packages/disasm/test/decompile.test.ts` checks facts taken from the C sources of the fixtures
(string arguments, case values, operators, parameter types) and compares 44 functions with
reviewed golden outputs in `packages/disasm/test/golden/decompile`. `decomp-x64.elf` and
`decomp-arm64.elf` (from `samples/disasm/src/decomp.c`) cover `&&`/`||` and `ccmp` chains, floating
point compares, struct field offsets, nested loops and vector loops. It also decompiles every
function of 13 fixtures and checks balanced braces, a label for every goto, no leftover flags and
evidence addresses inside the function. `decompile-props.test.ts` uses fast-check to run random
control flow graphs (reducible and not) through the structurer and an interpreter, comparing the
trace of executed blocks and conditions with the original graph, and checks that expression
simplification never changes a value.
