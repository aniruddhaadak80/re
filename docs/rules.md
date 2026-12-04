---
title: Rules (yara-lite)
description: The full yara-lite language reference, with examples that are tested against real files.
order: 5
---

# Rules (yara-lite)

RevLens includes yara-lite, a pure TypeScript engine for the common [YARA](https://github.com/VirusTotal/yara) and [YARA-X](https://github.com/VirusTotal/yara-x) rule language: text, hex and regex strings with their modifiers, the full condition language with loops, and the `pe`, `elf`, `math` and `hash` modules. It needs no native `yara` binary and no WASM build, so the same rules run in the browser, the CLI, the MCP server and CI.

If you already write YARA, you will feel at home. Most rules from public YARA and YARA-X rule sets that use strings, hex patterns, conditions and the PE or ELF module work without changes. Anything yara-lite cannot run is refused with a message that names the rule, never silently skipped. This page lists exactly what is supported, and every example on it is run against the real file named above it in our docs check.

## Where rules run

- Every analysis runs the built in starter pack (13 rules).
- Add your own with `--rules my.yar` on the CLI, `rules` in `AnalyzeOptions`, or the `scan_rules` MCP tool.
- Call the engine directly with `scanRules(bytes, ruleText)`. It returns one `RuleMatch` per rule that matched, with up to five hits per string, each with an offset, length and printable snippet.

```ts
import { scanRules } from '@revlens/core';

const matches = scanRules(bytes, `rule Has_jQuery { strings: $a = "jQuery" condition: $a }`);
// [{ rule: 'Has_jQuery', tags: [], meta: {}, strings: [{ id: '$a', offset: 4, length: 6, snippet: 'jQuery' }, ...] }]
```

A syntax error throws an `Error` whose message starts with the rule name, for example `rule Broken: empty condition`.

## Rule structure

```text
rule Name : tag1 tag2
{
  meta:
    description = "What this rule means"
    severity = "high"
    attack = "T1055"
  strings:
    $a = "text"
    $b = { 4D 5A }
    $c = /regex/
  condition:
    $a and ($b or $c)
}
```

- **Name** is letters, digits and underscores.
- **Tags** after a colon are optional and end up in `RuleMatch.tags` and in the finding's tags.
- **meta** is optional. Values can be quoted strings or bare words. RevLens reads three keys: `description` becomes the finding detail, `severity` (`info`, `low`, `medium`, `high`, `critical`) becomes the finding severity, and `attack` becomes its ATT&CK id. A rule without a valid severity is reported as `medium`.
- **strings** is optional. A rule with only a condition can still test `filesize` or bytes at an offset.
- **condition** defaults to `any of them` when it is missing.
- `//` line comments and `/* */` block comments are allowed anywhere.
- `private rule` is evaluated (so other rules can use it) but not reported. When a `global rule` does not match, no other rule in the text matches.
- A rule can use any rule defined above it as a boolean, for example `condition: Is_PE and $a`.
- `import "pe"`, `"elf"`, `"math"`, `"hash"`, `"console"` and `"time"` are accepted. Any other module, and `include`, is refused with a clear error.

## Text strings

```text
$a = "exact text"
$b = "Kernel32.DLL" nocase
$c = "esbuild" wide
$d = "esbuild" wide ascii
$e = "ajax" fullword
```

| Modifier | Meaning |
| --- | --- |
| `nocase` | Match ASCII letters in any case. |
| `wide` | Match UTF-16LE (each character followed by a zero byte). On its own it means wide only. |
| `ascii` | Match the plain form too. This is the default, and you only need it next to `wide`. |
| `fullword` | The match must not touch a letter, digit or underscore on either side. |
| `xor` | Also match the string XORed with every single byte key 0x00 to 0xFF. `xor(0x01-0xff)` or `xor(0x5a)` limits the keys. The snippet says which key matched. |
| `base64`, `base64wide` | Match the string inside Base64 text (all three alignments), plain or UTF-16LE. `base64("...64 chars...")` sets a custom alphabet. |
| `private` | Match as usual but leave the string out of the results. |

Escapes inside text strings: `\"`, `\\`, `\n`, `\t` and `\xNN`.

**Target:** `samples/jquery.min.js`, **result:** match.

```yara
rule Ajax_Fullword
{
  strings:
    $a = "ajax" fullword
  condition:
    $a
}
```

## Hex strings

```text
$mz   = { 4D 5A 90 00 }
$wild = { 7F 45 4C 46 ?? ?? 01 }
$jump = { 7F 45 4C 46 02 01 [10] 03 00 }
$range = { 7F 45 4C 46 02 01 [8-12] 03 00 }
```

- Bytes are two hex digits. Spaces are optional.
- `??` matches any byte.
- `[n]` skips exactly `n` bytes. `[n-m]` skips between `n` and `m`. `[n-]` means up to 4096.
- Nibble wildcards such as `4?` or `?A` match only the other half of the byte.
- `~41` matches any byte except `0x41`, and `~?1` any byte whose low nibble is not 1.
- Alternatives such as `( 4D 5A | 50 4B )` match either sequence, can nest, and can hold wildcards. Jumps inside alternatives are not supported yet and are refused with an error. One hex string expands to at most 256 alternatives.

**Target:** `samples/ls-linux.elf`, **result:** match. A 64 bit little endian ELF whose `e_type`, 10 bytes after the class and data bytes, is `ET_DYN`:

```yara
rule ELF_64_LE_PIE : format
{
  meta:
    description = "64 bit little endian ELF with type ET_DYN"
    severity = "info"
  strings:
    $h = { 7F 45 4C 46 02 01 [10] 03 00 }
  condition:
    $h at 0
}
```

## Regex strings

```text
$v = /go1\.[0-9]{2}\.[0-9]+/
$p = /powershell.{0,40}-enc/i
```

Regexes use JavaScript syntax and run over the file decoded as Latin-1, so offsets equal byte offsets. The `i` and `s` flags are supported, and so are the `nocase`, `wide`, `ascii`, `fullword` and `private` modifiers (`wide` runs the regex over the UTF-16LE text and reports byte offsets). For speed, regex search covers the first 16 MB of a file.

**Target:** `esbuild.wasm` from `esbuild-wasm@0.24.0`, **result:** match.

```yara
rule Go_WASM : lang
{
  strings:
    $magic = { 00 61 73 6D 01 00 00 00 }
    $goos = /GOOS=js/
  condition:
    $magic at 0 and $goos
}
```

## Conditions

| Expression | True when |
| --- | --- |
| `$a` | `$a` matched at least once. |
| `not $a` | `$a` did not match. |
| `$a and $b`, `$a or $b` | Boolean logic. `and` binds tighter than `or`. Use parentheses to be clear. |
| `any of them` | At least one string matched. |
| `all of them` | Every string matched. |
| `2 of them` | At least two strings matched. |
| `1 of ($a, $b)` | At least one in the set matched. |
| `all of ($net*)` | Every string whose name starts with `$net` matched. |
| `#a > 5` | `$a` matched more than five times (counts stop at 1000). |
| `@a[1] == 0` | The first match of `$a` is at offset 0. `@a` alone means `@a[1]`. |
| `$a at 0` | `$a` has a match at exactly that offset. |
| `$a in (0..64)` | `$a` has a match starting between those offsets, inclusive. |
| `filesize < 200KB` | Compares the file size. `KB` and `MB` suffixes work, and so does hex like `0x400`. |
| `uint16(18) == 0xB7` | Reads a little endian integer at an offset. `uint8`, `uint16`, `uint32` (and `int` forms) are supported. |
| `uint32be(0) == 0x7F454C46` | The same, big endian. |
| `uint32(uint32(0x3C))` | Reads can nest, and the result can be used as an offset. |
| `filesize \ 1024` | Arithmetic: `+`, `-`, `*`, `\` (integer division), `%`, `&`, `\|`, `^`, `<<`, `>>`, unary `-` and `~`, with YARA precedence. |
| `true`, `false` | Constants. |
| `none of them` | No string matched. |
| `50% of them` | At least half of the strings matched. |
| `any of ($a*) in (0..1024)`, `all of them at 0` | Set quantifiers with a range or an offset. |
| `#a in (0..4096) > 2` | Counts only matches inside a range. |
| `!a[1] == 4` | Length of a match (useful with regexes and jumps). |
| `for all of ($a, $b) : ( @ < 100 )` | A loop over strings, using `$`, `#`, `@` and `!` for the current one. |
| `for any i in (1..#a) : ( uint8(@a[i] + 4) == 0 )` | A loop over a range, a list `(1, 2, 3)` or a module array such as `pe.sections`. |
| `defined pe.entry_point` | True when the value is defined. Reads past the end of the file and missing fields are undefined, and comparisons with undefined are false. |
| `entrypoint` | File offset of the PE or ELF entry point (YARA 3 style; prefer `pe.entry_point`). |
| `"abc" icontains "B"` | `contains`, `icontains`, `startswith`, `istartswith`, `endswith`, `iendswith`, `iequals` and `matches /re/` work on strings from modules. |

Comparison operators are `==`, `!=`, `<`, `<=`, `>` and `>=`.

**Target:** `esbuild.exe` from `@esbuild/win32-x64@0.24.0`, **result:** match. A real PE check: `MZ` at the start and the `PE\0\0` signature where `e_lfanew` points.

```yara
rule Is_PE : format
{
  meta:
    description = "MZ header with a PE signature at e_lfanew"
    severity = "info"
  strings:
    $mz = { 4D 5A }
  condition:
    $mz at 0 and uint32(uint32(0x3C)) == 0x00004550
}
```

**Target:** `samples/ls-linux.elf`, **result:** match. No strings at all, only integer reads. `0xB7` is `EM_AARCH64`.

```yara
rule ELF_AArch64
{
  condition:
    uint32be(0) == 0x7F454C46 and uint16(18) == 0xB7
}
```

**Target:** `samples/jquery.min.js`, **result:** match. Counts, offsets, size and sets together:

```yara
rule jQuery_Build : library
{
  meta:
    description = "A minified jQuery build with its banner at the start"
    severity = "info"
  strings:
    $banner = "/*! jQuery v"
    $name = "jQuery"
    $net1 = "XMLHttpRequest"
    $net2 = "onreadystatechange"
    $dom = "querySelectorAll"
  condition:
    $banner at 0 and #name > 5 and @name[2] < 1000
    and all of ($net*) and $dom
    and filesize > 80KB and filesize < 1MB
}
```

**Target:** `samples/jquery.min.js`, **result:** match. `N of (...)` with one string that is not there:

```yara
rule Two_Of_Three
{
  strings:
    $a = "XMLHttpRequest"
    $b = "getElementsByTagName"
    $c = "this_string_is_not_in_jquery"
  condition:
    2 of ($a, $b, $c)
}
```

**Target:** `samples/jquery.min.js`, **result:** no match. A rule that should not fire on a clean library:

```yara
rule Packed_With_UPX
{
  strings:
    $a = "UPX0"
    $b = "UPX1"
    $c = "UPX!"
  condition:
    2 of them
}
```

## A complete rule for a real binary

**Target:** `esbuild.exe` from `@esbuild/win32-x64@0.24.0`, **result:** match, with `$magic` at offset 9913344 and `$rt` at offset 7446911.

```yara
rule Go_Binary : lang
{
  meta:
    description = "Go build info and runtime strings"
    severity = "info"
  strings:
    $magic = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
    $rt = "runtime.gopanic"
    $ver = /go1\.[0-9]{2}\.[0-9]+/
  condition:
    $magic and ($rt or $ver)
}
```

## The starter pack

These rules ship with RevLens and run on every file. You can read them in `packages/core/src/rules/starter.ts`.

| Rule | Tag | Severity | Looks for |
| --- | --- | --- | --- |
| `UPX_Packed` | packer | medium | two of `UPX0`, `UPX1`, `UPX!` |
| `Embedded_PE_Payload` | dropper | medium | a second DOS stub or MZ header inside the file |
| `Process_Injection_APIs` | injection | high | `VirtualAllocEx` and `WriteProcessMemory` with a thread or APC API |
| `Keylogger_APIs` | collection | medium | two keyboard hook or polling APIs |
| `Anti_Debug_Windows` | evasion | low | two debugger detection APIs |
| `Linux_Ptrace_AntiDebug` | evasion | low | `TracerPid` checks or `PTRACE_TRACEME` |
| `Reverse_Shell_Strings` | execution | high | common reverse shell command lines and encoded PowerShell |
| `Crypto_Constants` | crypto | info | the AES S-box or SHA-256 round constants |
| `Ransom_Note_Language` | impact | high | ransom note phrases |
| `Crypto_Miner` | impact | high | mining pool protocols and miner names |
| `JS_Eval_Decoded` | obfuscation | medium | `eval` or `new Function` of decoded or fetched strings |
| `NPM_Credential_Stealer` | supply_chain | high | credential file names plus `process.env` plus a network call |
| `Discord_Token_Grabber` | collection | high | Discord webhooks with token storage paths or token shapes |

## Modules

Modules are parsed from the scanned bytes on first use, with every read bounds checked. Fields of a module that does not apply (for example `pe.machine` on an ELF file) are undefined.

| Module | What you can use |
| --- | --- |
| `pe` | `is_pe`, `machine`, `number_of_sections`, `sections[i]` (`name`, `virtual_address`, `virtual_size`, `raw_data_offset`, `raw_data_size`, `characteristics`), `entry_point` (file offset), `entry_point_raw`, `image_base`, `timestamp`, `characteristics`, `subsystem`, `dll_characteristics`, `number_of_imports`, `number_of_imported_functions`, `number_of_exports`, `is_dll()`, `is_32bit()`, `is_64bit()`, `imports(dll)` (count), `imports(dll, function_or_ordinal)`, `exports(name)`, `imphash()`, and constants such as `MACHINE_AMD64`, `DLL`, `SUBSYSTEM_WINDOWS_GUI`, `SECTION_MEM_EXECUTE` |
| `elf` | `type`, `machine`, `entry_point` (file offset), `number_of_sections`, `number_of_segments`, `sections[i]` (`name`, `type`, `flags`, `address`, `offset`, `size`), `segments[i]` (`type`, `offset`, `virtual_address`, `file_size`, `memory_size`, `flags`), and constants such as `ET_DYN`, `EM_X86_64`, `EM_AARCH64`, `SHT_SYMTAB`, `PT_LOAD` |
| `math` | `entropy(offset, size)`, `mean(offset, size)`, `in_range(x, lo, hi)`, `max`, `min`, `abs`, `to_number` |
| `hash` | `md5`, `sha1`, `sha256`, `crc32`, each with `(offset, size)` or a string |
| `console` | `log(...)` is accepted and is always true, as in YARA-X |
| `time` | `now()` |

**Target:** `samples/disasm/hello-x64.exe`, **result:** match.

```yara
import "pe"

rule PE64_Console_With_Text
{
  condition:
    pe.is_pe and pe.machine == pe.MACHINE_AMD64 and pe.subsystem == pe.SUBSYSTEM_WINDOWS_CUI
    and for any s in pe.sections : ( s.name == ".text" )
    and entrypoint == pe.entry_point
}
```

## Differences from YARA and YARA-X

Not supported:

- The `dotnet`, `magic`, `cuckoo`, `lnk`, `macho` and `dex` modules, and `include`.
- Regexes as arguments to module functions (`pe.imports(/kernel32/i, /Create.*/)`); pass plain names.
- Jumps inside hex alternatives, and `base64` together with `nocase`, `xor` or `fullword` (YARA refuses those modifier combinations too).
- Floating point module values beyond `math.entropy` and `math.mean`.

Good to know:

- A string matches at most 1000 times. That cap keeps huge files fast.
- Hits are found on raw bytes, so a text string will match inside a compressed archive only if that member is stored uncompressed. RevLens analyzes archive members as child reports, and the rule pack runs on each of them too.
