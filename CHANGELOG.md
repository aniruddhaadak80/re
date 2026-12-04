# Changelog

All notable changes to RevLens are written down here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and RevLens uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0.0 a minor version could change the report shape. From 1.0.0 on, only a major version will, and we will always call that out here.

## [Unreleased]

### Added

- **Capability triage card** (`@revlens/disasm`, backlog #5). A capa style rule engine in pure TypeScript: rules match API calls, imports and exports, strings (exact, substring, regex), byte patterns at referenced data, numbers, structure offsets, mnemonics, sections and characteristics (loop, tight loop, nzxor, stack string, PEB, fs and gs access, recursive call, indirect call, cross section flow, call $+5, embedded PE) over instruction, basic block, function and file scopes, with `and`, `or`, `not`, `optional`, `N or more`, `count(...)`, subscopes and `match` between rules. Every capability maps to MITRE ATT&CK and MBC and carries evidence addresses and file offsets.
  - Rules use the capa rule format (YAML), so existing capa rules load as they are; unsupported features are reported per rule instead of failing the set.
  - A starter pack of 79 rules written for RevLens: anti-debugging, anti-VM and timing checks, stack strings, packers, XOR, Base64, CRC32, FNV, MD5, SHA-1, SHA-256, AES and RC4, process creation, injection and hollowing, runtime linking and PEB walks, registry, autorun keys and persistence, files, discovery, screenshots, keylogging, clipboard, credentials, shadow copy deletion, sockets, DNS, HTTP, reverse shells, RWX memory and embedded PE files.
  - Web app: a new **Triage** tab with the triage card (capability profile, ATT&CK matrix by tactic, MBC behaviors, capabilities with evidence links into the hex view), JSON and SARIF downloads, and a box to run your own capa rules in the browser.
  - CLI `revlens triage <file> [--rules file-or-dir] [--no-builtin] [--filter s] [--json|--sarif] [--out path] [--fail-on-match]`, MCP tool `disasm_triage`, a `triage` analyzer in the combined report (`report.meta.triage`, capabilities with `techniques`, `mbc` and `scope`), and SARIF 2.1.0 output with one result per match.
  - Real benign fixtures `samples/triage/capdemo-x64.exe`, `capdemo-x64.elf` and `capdemo-arm64.elf` built from C sources in `samples/triage/src/` (CC0) that call the APIs and use the code patterns the rules look for, so the tests run on compiled code without any malware in the repository.
- **YARA-X compatible syntax in yara-lite.** `xor`, `xor(a-b)`, `base64`, `base64wide` and `private` string modifiers; regex `nocase`, `wide` and `fullword`; true nibble wildcards, `~` byte negation and nested `( AA | BB )` alternatives in hex strings; `none of`, `N% of`, `of ... at` and `of ... in`, `for ... of` and `for ... in` loops over ranges, lists and module arrays, `#a in (..)`, `!a[i]`, `defined`, `entrypoint`, `%`, `^`, `<<`, `>>`, `~` with YARA precedence, string operators (`contains`, `icontains`, `startswith`, `endswith`, `iequals`, `matches`), rule references, and `private` and `global` rules; `import "pe"`, `"elf"`, `"math"`, `"hash"`, `"console"` and `"time"` with the common module fields (`pe.imports`, `pe.sections`, `pe.entry_point`, `pe.imphash()`, `elf.sections`, `math.entropy`, `hash.sha256` and more).

### Security

- Bump `cross-spawn` to 7.1.2 (pulled in by the MCP SDK) to fix GHSA-ghv9-86vm-4v8m and GHSA-m6qr-m48x-3xhh, Windows command and argument injection when spawning batch files. `npm audit --omit=dev` is clean again.

### Changed

- Dependency refresh: GitHub Actions group (#21), production group (#22) and development group (#23).
- yara-lite now refuses unknown string modifiers, unknown identifiers and unsupported modules with an error naming the rule, where it used to ignore them. Nibble wildcards such as `4?` now match only the free nibble instead of the whole byte. Reads past the end of the file (`uint32(filesize)`) are undefined, so comparisons with them are false, as in YARA.

## [1.0.0] - not tagged yet

RevLens grows from a triage tool into a full reverse engineering toolkit. Native code, mobile apps, managed bytecode, JavaScript and Electron, network captures, databases and external tools such as Ghidra and radare2 now all sit behind one engine, one CLI and one MCP server. Everything except the bridges still runs in a browser worker with no native install.

The report keeps the `revlens/report@1` schema. New packages write their data under `report.meta.<package>`, so readers of 0.1 reports keep working.

### Breaking

- Node 22.12 or newer is required. Node 20 is no longer supported or tested.
- The web app and the MCP server run the combined engine (`@revlens/engine`), so the same file gives more findings than in 0.1. Tools that count findings in CI should expect new ones.

### Added

#### Engine (`@revlens/engine`)

- `analyzeAll` and `analyzeAllNode`: the core pipeline plus every package analyzer on one report. 36 analyzers run in the browser build and 39 with the Node only ones.
- One registry of every agent tool, CLI command group and analyzer, used by the CLI, the MCP server, the web app and the docs generator, so the counts can never drift apart.

#### Native code (`@revlens/disasm`)

- x86, x86-64, AArch64, ARM and Thumb disassembly in TypeScript and WebAssembly, with ELF, PE and Mach-O loading.
- Function discovery, control flow graphs, cross references, call graphs, call paths and readable pseudo code with `switch`, loops, stack variables and parameters.
- Value flow (`disasm_trace_values`): what reaches each argument of a call, and where a string, constant or parameter goes.
- Indirect targets (`disasm_indirect_targets`): jump tables on x86-64, AArch64, Thumb and Go, code pointer tables, constants and Itanium C++ vtable slots, also in stripped files.
- Function matching (`disasm_match_functions`) between two builds, stripped or not, and side by side function diffs with addresses normalized (`disasm_compare_functions`).

#### Android, Java and iOS (`@revlens/mobile`)

- Binary AXML manifests, APK v1, v2 and v3 signatures, DEX parsing with baksmali style smali, javap style class file output, native library listing, IPA plists and entitlements, app framework detection and IL2CPP metadata.
- Android and iOS app graphs (`mobile_app_graph`, `mobile_ipa_graph`), JNI maps that recover `RegisterNatives` tables (`mobile_jni_map`) and member diffs between two versions (`mobile_compare_members`).

#### Managed runtimes (`@revlens/managed`)

- .NET metadata tables and CIL disassembly, Python pyc disassembly and PyInstaller archive extraction, Lua bytecode, Erlang BEAM chunks and EVM bytecode with function selectors.
- P/Invoke declarations matched to the exports of shipped ELF, PE and Mach-O libraries (`managed_pinvoke_map`) and member level diffs of two .NET assemblies (`managed_compare_members`).

#### JavaScript, Electron, network and data (`@revlens/webrt`)

- JavaScript deobfuscation and bundle unpacking into modules, source map recovery, Electron ASAR listing and a security audit of Electron settings.
- PCAP and pcapng flows with DNS, HTTP, TLS SNI and JA3, HAR summaries and read only SQLite queries.
- Scripted browser scenarios with assertions that record network, console, DOM, ARIA, screenshots, trace chunks, V8 coverage, event listeners and WebMCP tools per step, and a capture compare with endpoint, header, script and pixel diffs and a score.
- WebMCP and MCP over web discovery, DevTools target listing, Playwright trace reading and a Node inspector attach that records scripts, call counts and a CPU profile.

#### Extras (`@revlens/extras`)

- Itanium C++, Rust (legacy and v0), MSVC and Swift demanglers. Swift is a TypeScript port of swift-demangle 6.0.3 and gives identical output on 470 of 470 Swift test names and 1947 of 1947 symbols of a real macOS app (`x_swift_demangle`, `revlens x-swift-demangle`).
- Raw byte tools (read, search with wildcards, address to file offset), Go pclntab and Rust toolchain facts, deep PE inspection with resources, version info, manifest, rich header and Authenticode digest and signature checks, ELF notes, unwind ranges and kernel modules, Mach-O code signatures, one checksec for ELF, PE and Mach-O.
- Firmware containers (including squashfs, cpio and UF2), GPU code objects, V8 and Hermes headers, model files, Windows shortcuts and Apple crash reports.
- Windows registry hives, Prefetch (including Windows 10+ compressed files), Jump Lists and OLE compound files; NSKeyedArchiver archives, compiled nibs and Assets.car catalogs; WeChat wxapkg, Unity asset bundles and Node SEA, Bun and Deno single file executables.
- API contracts found inside binaries and bundles (`x_api_contracts`): protobuf descriptors rebuilt as `.proto`, OpenAPI and Swagger documents, GraphQL schemas and operations.
- An evidence ledger that binds every claim to a hashed byte range so anyone can check it again, and an agent eval harness with ground truth from repository fixtures.

#### External tools (`@revlens/bridges`)

- Bridges to radare2, rizin, Ghidra headless, jadx, apktool, ILSpy, Frida, gdb, lldb, objdump, binwalk, adb, IDA and Binary Ninja. They use `execFile` with argument arrays, timeouts and output caps, never a shell. Dynamic tools need explicit permission.
- Long lived radare2, rizin, gdb, lldb and Frida sessions with ids, idle timeouts, a session cap, command guards and clean shutdown.
- Names write-back: one `revlens/names@1` JSON moves function names, signatures, comments, labels and types into and out of Ghidra, IDA and radare2 projects.
- 22 more adb tools, and Cutter detection with its bundled rizin.
- `revlens doctor` lists which tools are installed and how to get the missing ones. `revlens setup <client>` writes MCP config for Claude Code, Codex, Cursor, VS Code and Windsurf, shows a dry run without `--write`, and backs up the old file before it writes.

#### Desktop (`@revlens/desktop`)

- Process lists and process snapshots with modules, open files and sockets, snapshot compare, installed app discovery with Electron detection, and native accessibility trees through AT-SPI, macOS System Events and Windows UIAutomation. Reading other processes needs consent.

#### CLI and MCP

- 117 CLI commands, each with human output by default and `--json`.
- 203 MCP tools, 2 prompts (`triage_file`, `explain_function`) and 2 resources (`revlens://analyzers`, `revlens://tools`).
- Streamable HTTP transport with `revlens mcp --http`. It listens on localhost by default, refuses other addresses unless `--allow-remote` and a token of at least 16 characters are given, checks Host and Origin headers, and caps body size and session count.

#### Agents

- `server.json` for the MCP registry.
- The `revlens-reverse-engineer` agent skill with a tool map generated from the live server.
- Claude Code plugin and marketplace files (`.claude-plugin`) and a Codex plugin (`.codex-plugin`).
- Example MCP client configs and a GitHub Actions workflow under `examples/`.

#### Web app

- Tool pages for the disassembler, mobile, managed runtimes, JavaScript, Electron, network captures and SQLite, all running in the analysis worker.
- The new docs pages and showcases are rendered in the site, with browser tests for each page.

#### Docs

- New pages for the disassembler, function matching and value flow, mobile, managed runtimes, JavaScript and Electron, runtime scenarios and capture compare, network and data, extras, Windows and Apple artifacts, Swift demangling, desktop apps and processes, bridges, sessions and write-back, agent skills and plugins, and a generated reference of every MCP tool.
- A comparison with REA, GhidraMCP, ida-pro-mcp, r2mcp and jadx-mcp that says plainly where each one is stronger.
- Five showcases made from real CLI runs on repository fixtures.
- The README rewritten around what RevLens covers, with translations in Bengali, Hindi, Chinese, Japanese and Spanish.
- `scripts/gen-tool-docs.mjs` keeps every tool, command and analyzer count in the README, its translations and the docs in step with the code. CI fails when they drift.

### Changed

- One `tsc -b` build for all packages. CI runs each package's tests with cached real fixtures on Ubuntu, macOS and Windows, plus Node 24 on Ubuntu.
- A separate workflow runs the bridges tests against real installed tools.
- The APK report leads with a short manifest summary.

### Known limits

- Built-in pseudo code is readable but is not a full decompiler. Full C, Java and C# decompilation goes through the Ghidra, jadx and ILSpy bridges.
- The bridges need the external tools to be installed, and their tests skip with a reason when a tool is missing.
- Swift demangling follows Swift 6.0.3; newer manglings such as the embedded `$e` prefix are not recognized.
- Desktop UI trees are read only. UI actions are not traced or replayed.
- The macOS and Windows live process and UI paths are covered by parser tests and CI runs, not by a manual run on those systems.

### Licensing

- The Swift demangler in `packages/extras/src/demangle/swift/` is ported from the Swift project and stays under the Apache License 2.0 with Runtime Library Exception. `@revlens/extras` is published as `MIT AND Apache-2.0 WITH Swift-exception`, and the root `NOTICE` lists the third party code.

## [0.1.1] - 2026-11-10

A security and supply chain release. No change to the report shape.

### Security

- Fixed a regular expression denial of service in the `entropy` analyzer. The javascript-obfuscator hex identifier fingerprint used `(?:_0x....*){40}` with the dotall flag, which backtracked exponentially on text with fewer than 40 matches. It now counts matches with a linear global search.
- Bounded the OpenAI key pattern in the `secrets` analyzer, which was quadratic on repeated `sk-` prefixes.
- The `strings` analyzer tags only the first 512 characters of each string, and the email tag no longer restarts at every dot, so huge or crafted strings stay linear.
- yara-lite now has hard limits on rule text size, rule count, string definition length, condition length, hex jumps, byte comparisons per string and condition evaluation steps (`YARA_LIMITS`). Comments are stripped in one linear pass, the rule header and string definition patterns can no longer backtrack quadratically, and regex strings with nested quantifiers or backreferences are refused with a clear message (`assertSafeRegex`).
- `toHTML` escapes every value from the report, including severity, offsets, hashes and the tool version, coerces numbers, and adds a strict Content-Security-Policy meta tag that blocks scripts.
- The web app sanitizes mermaid SVG with DOMPurify before it reaches the DOM, skips raw HTML in markdown, and only keeps http, https, mailto, anchor and relative links.
- Fixed issues raised by CodeQL: yara-lite `meta` keys such as `__proto__` can no longer reach an object prototype, the CLI and MCP server check and read a file through one descriptor so it cannot be swapped between the two steps (file system race), the SARIF rule id stem no longer uses a quadratic regex, the analysis worker validates every message and checks its origin, and heading slugs drop tags without a partial regex sanitizer.
- The theme bootstrap script moved out of `index.html` into `theme.js`, so the site runs under the Content-Security-Policy in `vercel.json` without inline scripts. `vite preview` now serves the same headers, so the browser tests run under that policy.

### Changed

- Upgraded to Vite 8 and `@vitejs/plugin-react` 6. Chunk groups use `build.rolldownOptions.output.codeSplitting`.
- Upgraded `react-router-dom` to 7, Playwright to 1.65, zod to 4 and `@modelcontextprotocol/sdk` to 1.32, which supports zod 4. `npm audit` reports 0 vulnerabilities.
- `playwright.config.ts` accepts `PW_CHROMIUM` with the path to a local Chromium, for hosts where Playwright has no browser build, such as Linux arm64.
- The RevLens self scan now scans the code this repository ships (`packages/cli/dist`, `packages/mcp/dist` and `apps/web/dist`) with `scripts/self-scan.mjs` and uploads only medium, high and critical findings. Known self matches, from the signatures RevLens ships, are listed with a reason in `.github/revlens-baseline.json`. The old demo upload of a sample package is gone.
- Every GitHub Action is pinned to a full commit SHA with a version comment, workflows default to read only tokens, and write permissions are granted per job.

### Added

- CodeQL code scanning with the `security-extended` and `security-and-quality` query suites, on push, pull request and weekly.
- OpenSSF Scorecard workflow with published results and SARIF upload.
- Dependabot for npm (weekly, grouped) and GitHub Actions (weekly).
- Hostile input tests for the analyzers, yara-lite and `toHTML`, and property based fuzz tests with fast-check (`packages/core/test/fuzz.test.ts`, `REVLENS_FUZZ_RUNS` sets the run count).

## [0.1.0] - 2026-11-10

The first public release.

### Added

#### Core (`@revlens/core`)

- `analyze(bytes, options)`: one pass over a `Uint8Array` that returns a `revlens/report@1` report. Pure TypeScript, no Node built-ins, works in the browser, Web Workers, Deno, Bun and Node.
- Format detection by magic bytes, name and content for ELF, PE, Mach-O, universal Mach-O, WebAssembly, ZIP, JAR, APK, CRX, XPI, VSIX, npm tarballs, gzip, tar, Electron ASAR, JavaScript, source maps, JSON, PDF, `.pyc`, DEX, Java class files and text.
- Hashes in pure TypeScript: MD5, SHA-1, SHA-256, a TLSH-like locality digest and a CTPH fuzzy hash.
- 15 analyzers:
  - `elf`: sections with entropy, `DT_NEEDED`, dynamic imports and exports, PIE, stripped, NX and RELRO hints.
  - `pe`: sections with entropy, imports per DLL, imphash compatible with pefile, ASLR, DEP, CFG, high entropy VA, Authenticode presence.
  - `macho`: segments with entropy, linked dylibs, code signature presence, entry point, universal binary slices.
  - `wasm`: section counts, imports by module, exports, custom sections.
  - `buildinfo`: Go toolchain version, main module, build settings and module dependencies, Rust markers.
  - `entropy`: a 64 block entropy map, high entropy findings, packer markers (UPX, ASPack, MPRESS, Themida or WinLicense, VMProtect, Enigma, PECompact, Petite) and JavaScript obfuscator fingerprints.
  - `strings`: ASCII and UTF-16LE strings with tags, interesting ones first.
  - `archive`: member listing, zip slip and decompression bomb checks, and recursive child reports for up to 60 members, two levels deep.
  - `extaudit`: browser extension permissions, all sites host access, weak CSP, Manifest V2, VS Code activation events, npm install scripts and remote script references.
  - `sbom`: npm components with versions and purl ids from banners, license comments, runtime constants and module paths, plus bundler detection.
  - `sourcemap`: external map references, inline maps and `sourcesContent` coverage.
  - `secrets`: 16 credential patterns with redaction in every output.
  - `surface`: URLs, hosts, API paths, GraphQL operations, Electron IPC channels, feature flags, storage keys and plain HTTP endpoints.
  - `capa`: 15 capabilities from imports and strings, mapped to MITRE ATT&CK.
  - `yara`: the yara-lite engine with a 13 rule starter pack.
- yara-lite: text strings with `nocase`, `wide`, `ascii` and `fullword`, hex strings with wildcards and jumps, regex strings, and conditions with boolean logic, string sets, counts, offsets, `at`, `in`, `filesize`, integer reads and arithmetic. Exposed as `scanRules`, `parseRules` and `STARTER_RULES`.
- `diff(a, b)`: a `revlens/diff@1` report of changed components, imports, exports, endpoints, tagged strings, sections, findings and capabilities, with a one line summary.
- `verifyClaim(bytes, claim, report)`: `VERIFIED`, `REFUTED` or `UNKNOWN` with evidence for seven claim kinds.
- Output formats: `toMarkdown`, `toHTML` (self contained, escaped, no scripts), `toSARIF` (SARIF 2.1.0 with security severity scores) and `toCycloneDX` (CycloneDX 1.5).
- `lookupOSV(components)`: opt in vulnerability lookup through the OSV.dev batch API. The only network call in RevLens.

#### CLI (`revlens`)

- Commands: `analyze`, `diff`, `verify`, `rules`, `sbom`, `sarif` and `serve-mcp`.
- Flags: `--json`, `--md`, `--html`, `--sarif`, `--cyclonedx`, `--osv`, `--rules <file>` and `--out <path>`.

#### MCP server (`@revlens/mcp`)

- A stdio MCP server with 12 tools: `analyze_file`, `list_findings`, `get_strings`, `get_sections`, `get_imports`, `sbom`, `check_vulns`, `scan_rules`, `diff_files`, `verify_claim`, `hexdump` and `list_analyzers`.
- Setup guides for Claude Code, Codex CLI, Cursor, Gemini CLI, VS Code and other clients.

#### Web app

- A Vite and React app on GitHub Pages that runs the core in a Web Worker. Files never leave the browser.
- Drop zone, "Try a sample" buttons, findings, entropy map, SBOM, rules and diff views.
- Docs and blog rendered from the Markdown in this repository.

#### Docs, blog and media

- 13 documentation pages, from getting started to the security model.
- Five launch blog posts with real results on esbuild, uBlock Origin, jQuery and the Red Hat YAML extension.
- A launch video, a vertical cut and six short feature previews.
- Contributing guide, security policy, code of conduct, issue forms and a pull request template.

### Known limits

- No decompilation or disassembly. RevLens hands deep native work to tools like REA, GhidraMCP, ida-pro-mcp and r2mcp.
- Signatures are detected, not validated.
- yara-lite has no modules, `for` loops or hex alternations yet.
- Go binaries can produce low severity URL noise because Go stores string literals end to end.

[Unreleased]: https://github.com/aniruddhaadak80/re/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/aniruddhaadak80/re/compare/v0.1.1...v1.0.0
[0.1.1]: https://github.com/aniruddhaadak80/re/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/aniruddhaadak80/re/releases/tag/v0.1.0
