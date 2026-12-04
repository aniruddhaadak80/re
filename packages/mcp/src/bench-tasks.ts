// RevLens agent bench tasks. Every question is about a real file in samples/, and every answer is grounded in
// the bytes: a correct answer earns full marks only when it cites a file offset where the evidence really is.
// Answers and offsets were produced independently of RevLens, with Python's standard library (struct, re,
// sqlite3) and the fixture sources, so the bench measures the agent and the tools, not RevLens agreeing
// with itself. `reference` says how each one was derived.

export type BenchAnswerType = 'exact' | 'set' | 'hex';

export interface BenchGround {
  /** The cited offset must start one of these texts (UTF-8 or UTF-16LE). Defaults to the answer itself. */
  text?: string[];
  /** Or: the cited offset must hold these bytes (hex). */
  hex?: string;
  /** With hex: the only offset that counts. */
  offset?: number;
}

export interface BenchTask {
  id: string;
  /** Path relative to the repository root. */
  file: string;
  question: string;
  answerType: BenchAnswerType;
  answer: string | string[];
  /** Other spellings that count as correct. */
  aliases?: string[];
  ground: BenchGround;
  /** An offset where the ground holds, from the independent reference. */
  refOffset: number;
  /** Tools that can answer it (base tools included). The router is scored on putting one of them in front of the agent. */
  expectTools: string[];
  /** A concrete call on an expected tool whose answer contains the expected answer, used by the reference run. */
  probe: { tool: string; args?: Record<string, unknown> };
  tags: string[];
  reference: string;
}

export const BENCH_TASKS: readonly BenchTask[] = [
  {
    id: 'elf-password', file: 'samples/disasm/hello-x64.elf', tags: ['elf', 'native', 'x86_64'],
    question: 'Which hard-coded password does the function check_password compare its argument against?',
    answerType: 'exact', answer: 'revlens-secret-key', ground: {}, refOffset: 1200,
    expectTools: ['disasm_pseudocode', 'disasm_find_references', 'disasm_function'], probe: { tool: 'disasm_pseudocode', args: { function: 'check_password' } },
    reference: 'samples/disasm/src/hello.c (strcmp(p, "revlens-secret-key")); offset from Python bytes.find',
  },
  {
    id: 'elf-interpreter', file: 'samples/ls-linux.elf', tags: ['elf', 'native', 'aarch64'],
    question: 'What is the program interpreter (dynamic loader) path of this ELF executable?',
    answerType: 'exact', answer: '/lib/ld-linux-aarch64.so.1', ground: {}, refOffset: 804,
    expectTools: ['get_strings', 'get_sections', 'x_container'], probe: { tool: 'get_strings', args: { contains: 'ld-linux' } },
    reference: 'Python struct: PT_INTERP program header p_offset 804, p_filesz 27',
  },
  {
    id: 'elf-machine', file: 'samples/ls-linux.elf', tags: ['elf', 'native', 'aarch64'],
    question: 'Which CPU architecture is this ELF executable built for?',
    answerType: 'exact', answer: 'aarch64', aliases: ['arm64', 'arm 64', 'armv8', 'arm64-v8a'], ground: { hex: 'b700', offset: 18 }, refOffset: 18,
    expectTools: ['disasm_info', 'x_container', 'x_checksec'], probe: { tool: 'x_container' },
    reference: 'Python struct: e_machine at offset 18 is 0x00b7 (EM_AARCH64)',
  },
  {
    id: 'elf-entry', file: 'samples/disasm/hello-x64.elf', tags: ['elf', 'native', 'x86_64'],
    question: 'What is the entry point virtual address of this ELF executable? Give it in hex.',
    answerType: 'hex', answer: '0x1001760', ground: { hex: '6017000100000000', offset: 24 }, refOffset: 24,
    expectTools: ['disasm_info', 'x_container'], probe: { tool: 'x_container' },
    reference: 'Python struct: e_entry (little endian u64 at offset 0x18) is 0x1001760',
  },
  {
    id: 'pe-kernel-dll', file: 'samples/disasm/hello-x64.exe', tags: ['pe', 'native', 'windows'],
    question: 'Apart from the api-ms-win-crt API set DLLs, which DLL does this Windows executable import?',
    answerType: 'exact', answer: 'KERNEL32.dll', aliases: ['kernel32'], ground: {}, refOffset: 205533,
    expectTools: ['get_imports', 'x_pe_inspect'], probe: { tool: 'get_imports' },
    reference: 'Python re over the import name table: api-ms-win-crt-*.dll and KERNEL32.dll at 205533',
  },
  {
    id: 'macho-libsystem', file: 'samples/disasm/hello-x64.macho', tags: ['macho', 'native', 'apple'],
    question: 'Which system library (full install path) does this Mach-O executable link against?',
    answerType: 'exact', answer: '/usr/lib/libSystem.B.dylib', aliases: ['libSystem.B.dylib'], ground: {}, refOffset: 1528,
    expectTools: ['x_macho_inspect', 'get_imports'], probe: { tool: 'x_macho_inspect' },
    reference: 'Python re: LC_LOAD_DYLIB name string at 1528 (LC_LOAD_DYLINKER /usr/lib/dyld is the loader, not a library)',
  },
  {
    id: 'dotnet-assembly', file: 'samples/managed/dotnet/System.IO.Compression.Brotli.dll', tags: ['dotnet', 'managed'],
    question: 'What is the assembly name of this .NET assembly?',
    answerType: 'exact', answer: 'System.IO.Compression.Brotli', ground: {}, refOffset: 41899,
    expectTools: ['managed_dotnet_info', 'managed_dotnet_types'], probe: { tool: 'managed_dotnet_info' },
    reference: 'samples/managed/dotnet/brotli.ref.json (ECMA-335 Assembly table); #Strings heap entry at 41899',
  },
  {
    id: 'beam-module', file: 'samples/managed/beam/Elixir.Version.beam', tags: ['beam', 'managed', 'elixir'],
    question: 'What is the module name stored in this BEAM file (its first atom)?',
    answerType: 'exact', answer: 'Elixir.Version', ground: {}, refOffset: 25,
    expectTools: ['managed_beam_info'], probe: { tool: 'managed_beam_info' },
    reference: 'samples/managed/beam/beam.ref.json; AtU8 chunk first atom at 25',
  },
  {
    id: 'sqlite-tables', file: 'samples/webrt/fixture.sqlite', tags: ['sqlite', 'data'],
    question: 'List the application tables in this SQLite database, leaving out SQLite internal tables such as sqlite_sequence.',
    answerType: 'set', answer: ['users', 'events', 'kv'], ground: { text: ['CREATE TABLE users', 'CREATE TABLE events', 'CREATE TABLE kv'] }, refOffset: 528,
    expectTools: ['web_sqlite_tables', 'web_sqlite_query'], probe: { tool: 'web_sqlite_tables' },
    reference: 'Python sqlite3: SELECT name FROM sqlite_master WHERE type = \'table\'; CREATE TABLE kv at 528',
  },
  {
    id: 'pcap-http-host', file: 'samples/webrt/get-gzip.pcap', tags: ['pcap', 'network'],
    question: 'Which host name does the HTTP request in this packet capture ask for (the Host header)?',
    answerType: 'exact', answer: 'httpbin.org', ground: {}, refOffset: 423,
    expectTools: ['web_pcap_flows', 'web_pcap_summary'], probe: { tool: 'web_pcap_summary' },
    reference: 'Python re: "Host: httpbin.org" in the TCP payload; value at 423',
  },
  {
    id: 'js-api-base', file: 'samples/webrt/webpack-dist/bundle.prod.js', tags: ['js', 'web', 'bundle'],
    question: 'What is the API base URL hard-coded in this webpack bundle?',
    answerType: 'exact', answer: 'https://api.revlens-fixture.example/v2', ground: {}, refOffset: 64,
    expectTools: ['web_js_endpoints', 'web_bundle_modules'], probe: { tool: 'web_js_endpoints' },
    reference: 'samples/webrt/webpack-src/api.js; string literal at 64',
  },
  {
    id: 'jquery-version', file: 'samples/jquery.min.js', tags: ['js', 'web', 'sbom'],
    question: 'Which version of jQuery is this file?',
    answerType: 'exact', answer: '3.7.1', ground: {}, refOffset: 12,
    expectTools: ['sbom'], probe: { tool: 'sbom' },
    reference: 'Banner comment "jQuery v3.7.1"; version text at 12',
  },
  {
    id: 'gguf-format', file: 'samples/extras/tiny.gguf', tags: ['model', 'extras'],
    question: 'What machine learning model file format is this file?',
    answerType: 'exact', answer: 'GGUF', ground: { hex: '47475546', offset: 0 }, refOffset: 0,
    expectTools: ['x_model_inspect'], probe: { tool: 'x_model_inspect' },
    reference: 'Magic "GGUF" at offset 0 (GGUF spec)',
  },
  {
    id: 'java-class-name', file: 'samples/mobile/java/Hello.class', tags: ['java', 'mobile'],
    question: 'What is the fully qualified name of the class defined in this Java class file?',
    answerType: 'exact', answer: 'com.revlens.demo.Hello', aliases: ['com/revlens/demo/Hello'], ground: { text: ['com/revlens/demo/Hello'] }, refOffset: 82,
    expectTools: ['mobile_java_class'], probe: { tool: 'mobile_java_class' },
    reference: 'samples/mobile/expected/Hello.javap.txt; this_class UTF8 constant at 82',
  },
  {
    id: 'dex-main-class', file: 'samples/mobile/java/hello-035.dex', tags: ['dex', 'mobile', 'android'],
    question: 'This DEX file defines one top-level class plus inner and synthetic classes. What is the fully qualified name of the top-level class?',
    answerType: 'exact', answer: 'com.revlens.demo.Hello', aliases: ['Lcom/revlens/demo/Hello;', 'com/revlens/demo/Hello'], ground: { text: ['Lcom/revlens/demo/Hello;'] }, refOffset: 2639,
    expectTools: ['mobile_dex_classes', 'mobile_dex_search'], probe: { tool: 'mobile_dex_classes' },
    reference: 'samples/mobile/expected/hello-035.baksmali.json.gz; type descriptor string at 2639',
  },
  {
    id: 'lua-global-function', file: 'samples/managed/lua/sample.5.4.luac', tags: ['lua', 'managed'],
    question: 'This Lua 5.4 bytecode defines one global function (the others are local). What is its name?',
    answerType: 'exact', answer: 'shout', ground: {}, refOffset: 181,
    expectTools: ['managed_lua_info'], probe: { tool: 'managed_lua_info' },
    reference: 'samples/managed/lua/sample.lua ("function shout"); constant string at 181',
  },
  {
    id: 'pyc-base-class', file: 'samples/managed/python/sample_mod.3.12.pyc', tags: ['python', 'managed'],
    question: 'In this CPython 3.12 module, which class does the class Widget inherit from?',
    answerType: 'exact', answer: 'OrderedDict', aliases: ['collections.OrderedDict'], ground: {}, refOffset: 263,
    expectTools: ['managed_pyc_disasm'], probe: { tool: 'managed_pyc_disasm' },
    reference: 'samples/managed/python/sample_mod.py ("class Widget(OrderedDict)"); name constant at 263',
  },
  {
    id: 'apk-package', file: 'samples/mobile/apk/org.rayg.streaktracker_12.apk', tags: ['apk', 'mobile', 'android'],
    question: 'What is the Android package name of this APK?',
    answerType: 'exact', answer: 'org.rayg.streaktracker', ground: {}, refOffset: 820,
    expectTools: ['mobile_manifest', 'mobile_apk_report'], probe: { tool: 'mobile_manifest' },
    reference: 'Python zipfile: AndroidManifest.xml is stored uncompressed at 0 (2244 bytes); its UTF-16LE package string at 820',
  },
];
