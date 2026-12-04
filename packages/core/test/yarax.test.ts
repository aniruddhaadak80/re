// YARA-X compatible syntax in yara-lite, checked against real files in samples/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { scanRules, parseRules, sha256, md5 } from '../src/index.js';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const read = (p: string) => new Uint8Array(readFileSync(root + p));
const enc = (s: string) => new TextEncoder().encode(s);
const names = (data: Uint8Array, rules: string) => scanRules(data, rules).map((m) => m.rule);

const PE = read('samples/disasm/hello-x64.exe');
const ELF = read('samples/disasm/hello-x64.elf');

test('pe module: header fields, sections, imports and the entry point match the real file', () => {
  const hits = names(PE, String.raw`
    import "pe"
    rule IsPE64 { condition: pe.is_pe and pe.machine == pe.MACHINE_AMD64 and pe.is_64bit() and not pe.is_dll() }
    rule HasText { condition: for any s in pe.sections : ( s.name == ".text" ) }
    rule TextByIndex { condition: for any i in (0..pe.number_of_sections - 1) : ( pe.sections[i].name == ".text" and pe.sections[i].raw_data_size > 0 ) }
    rule ImportsKernel32 { condition: pe.imports("KERNEL32.dll") > 0 and pe.imports("kernel32.dll", "GetModuleHandleA") or pe.imports("kernel32", "ExitProcess") }
    rule NotImportsFake { condition: not pe.imports("kernel32.dll", "DefinitelyNotAnApi") }
    rule EntryInFile { condition: pe.entry_point > 0 and pe.entry_point < filesize and entrypoint == pe.entry_point }
    rule NotElf { condition: not defined elf.entry_point }
    rule ConsoleSubsystem { condition: pe.subsystem == pe.SUBSYSTEM_WINDOWS_CUI }
  `);
  assert.deepEqual(hits, ['IsPE64', 'HasText', 'TextByIndex', 'ImportsKernel32', 'NotImportsFake', 'EntryInFile', 'NotElf', 'ConsoleSubsystem']);
});

test('elf module and hash/math modules agree with independently computed values', () => {
  const head = ELF.subarray(0, 64);
  const rules = String.raw`
    import "elf"
    import "hash"
    import "math"
    rule ElfExec { condition: uint32be(0) == 0x7F454C46 and elf.machine == elf.EM_X86_64 and (elf.type == elf.ET_EXEC or elf.type == elf.ET_DYN) }
    rule ElfText { condition: for any s in elf.sections : ( s.name == ".text" and s.size > 16 ) }
    rule ElfEntry { condition: elf.entry_point > 0 and entrypoint == elf.entry_point }
    rule HeadHash { condition: hash.sha256(0, 64) == "${sha256(head)}" and hash.md5(0, 64) == "${md5(head)}" }
    rule Entropy { condition: math.entropy(0, filesize) > 1.0 and math.entropy(0, filesize) < 8.0 }
    rule StringOps { condition: hash.md5("abc") == "900150983cd24fb0d6963f7d28e17f72" and "RevLens" icontains "lens" and "abc" startswith "ab" and "abc" matches /b+c$/ }
  `;
  assert.deepEqual(names(ELF, rules), ['ElfExec', 'ElfText', 'ElfEntry', 'HeadHash', 'Entropy', 'StringOps']);
});

test('xor, base64, base64wide and private string modifiers', () => {
  const secret = 'revlens-xor-demo';
  const xored = enc(secret).map((b) => b ^ 0x5a);
  const b64 = enc('prefix ' + Buffer.from('xx' + 'hidden payload here').toString('base64') + ' suffix');
  const b64w = new Uint8Array([...Buffer.from(Buffer.from('a hidden payload!').toString('base64'), 'utf16le')]);
  const data = new Uint8Array([...enc('head '), ...xored, ...enc(' mid '), ...b64, 0, ...b64w, ...enc(' plain revlens-xor-demo')]);
  const ms = scanRules(data, String.raw`
    rule Xor { strings: $x = "revlens-xor-demo" xor(0x01-0xff) condition: #x == 1 and @x[1] == 5 }
    rule XorWithPlain { strings: $x = "revlens-xor-demo" xor condition: #x == 2 }
    rule B64 { strings: $b = "hidden payload" base64 condition: $b }
    rule B64Wide { strings: $b = "hidden payload" base64wide condition: $b }
    rule Private { strings: $p = "plain" private $q = "head" condition: $p and $q }
  `);
  assert.deepEqual(ms.map((m) => m.rule), ['Xor', 'XorWithPlain', 'B64', 'B64Wide', 'Private']);
  assert.match(ms[0]!.strings[0]!.snippet, /xor 0x5a/);
  const priv = ms.find((m) => m.rule === 'Private')!;
  assert.deepEqual(priv.strings.map((s) => s.id), ['$q'], 'private strings are matched but not reported');
});

test('hex alternatives, nibble wildcards and ~ negation', () => {
  const data = new Uint8Array([0x00, 0x4d, 0x5a, 0x90, 0x11, 0x50, 0x4b, 0x03, 0x04, 0xa7, 0x22]);
  assert.deepEqual(names(data, String.raw`
    rule Alt { strings: $a = { ( 4D 5A | 50 4B ) ( 90 | 03 ) } condition: #a == 2 }
    rule Nibble { strings: $n = { 5? 4B 0? 04 A? } condition: $n at 5 }
    rule Not { strings: $n = { 4D 5A ~00 } condition: $n }
    rule NotFails { strings: $n = { 4D 5A ~90 } condition: $n }
    rule NestedAlt { strings: $n = { 50 ( 4B ( 03 | 05 ) | 00 ) 04 } condition: $n }
  `), ['Alt', 'Nibble', 'Not', 'NestedAlt']);
});

test('condition language: precedence, percentages, none, loops, ranges, lengths and rule references', () => {
  const data = enc('aaa bbb aaa ccc aaa');
  assert.deepEqual(names(data, String.raw`
    private rule HasA { strings: $a = "aaa" condition: $a }
    rule Prec { condition: 1 + 2 * 3 == 7 and (1 + 2) * 3 == 9 and 0x10 >> 2 == 4 and 6 & 3 == 2 and 6 | 1 == 7 and 6 ^ 3 == 5 and -2 + 5 == 3 and 7 % 4 == 3 and 9 \ 2 == 4 and ~0 == -1 }
    rule Pct { strings: $a = "aaa" $b = "bbb" $c = "zzz" condition: 66% of them and not 100% of them }
    rule NoneOf { strings: $x = "xxx" $y = "yyy" condition: none of them }
    rule ForOf { strings: $a = "aaa" $b = "bbb" condition: for all of ($a, $b) : ( # >= 1 and @ < 10 ) }
    rule ForIn { strings: $a = "aaa" condition: for all i in (1..#a) : ( @a[i] % 8 == 0 and !a[i] == 3 ) }
    rule ForList { condition: for any x in (1, 2, 3) : ( x * x == 9 ) }
    rule CountIn { strings: $a = "aaa" condition: #a in (0..10) == 2 }
    rule OfIn { strings: $a = "aaa" $c = "ccc" condition: all of them in (0..filesize) and any of ($c) at 12 }
    rule UsesPrivate { condition: HasA and not NoneOf == false }
  `), ['Prec', 'Pct', 'NoneOf', 'ForOf', 'ForIn', 'ForList', 'CountIn', 'OfIn', 'UsesPrivate']);
});

test('global rules switch other rules off when they fail', () => {
  const data = enc('hello world');
  assert.deepEqual(names(data, 'global rule G { strings: $h = "hello" condition: $h } rule R { strings: $w = "world" condition: $w }'), ['G', 'R']);
  assert.deepEqual(names(data, 'global rule G { strings: $h = "nope" condition: $h } rule R { strings: $w = "world" condition: $w }'), []);
});

test('regex strings with wide and fullword', () => {
  const data = new Uint8Array([...Buffer.from('xx Kernel32.DLL yy', 'utf16le'), ...enc(' mykernel32 kernel32 ')]);
  const ms = scanRules(data, String.raw`rule W { strings: $w = /kernel32\.dll/i wide condition: $w } rule F { strings: $f = /kernel32/ fullword condition: #f == 1 }`);
  assert.deepEqual(ms.map((m) => m.rule), ['W', 'F']);
  assert.equal(ms[0]!.strings[0]!.offset, 6, 'wide regex offsets are byte offsets');
});

test('clear errors for unsupported or wrong syntax', () => {
  assert.throws(() => parseRules('import "cuckoo"\nrule A { condition: true }'), /module "cuckoo" is not supported/);
  assert.throws(() => parseRules('include "other.yar"\nrule A { condition: true }'), /include/);
  assert.throws(() => parseRules('rule A { condition: $a }'), /rule A: condition uses \$a/);
  assert.throws(() => parseRules('rule A { condition: foo.bar }'), /unknown identifier "foo"/);
  assert.throws(() => parseRules('rule A { strings: $a = "x" bogus condition: $a }'), /unknown modifier/);
  assert.throws(() => parseRules('rule A { strings: $a = "x" xor nocase condition: $a }'), /xor cannot be combined/);
  assert.throws(() => parseRules('rule A { strings: $a = { 4D [2-4] ( 5A | [1] 00 ) } condition: $a }'), /jumps inside alternatives/);
  assert.throws(() => parseRules('rule A { condition: (((true) }'), /rule A/);
});

test('hostile conditions stay bounded', () => {
  const deep = 'rule D { condition: ' + '('.repeat(300) + 'true' + ')'.repeat(300) + ' }';
  assert.throws(() => parseRules(deep), /nested too deeply/);
  const loop = 'rule L { condition: for all i in (0..2000000) : ( i >= 0 ) }';
  assert.throws(() => scanRules(enc('x'), loop), /rule L/);
  const t0 = Date.now();
  assert.throws(() => scanRules(enc('x'), 'rule S { condition: for all i in (0..900000) : ( for all j in (0..900000) : ( true ) ) }'), /too complex/);
  assert.ok(Date.now() - t0 < 5000);
});
