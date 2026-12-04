// YARA module subset for yara-lite: pe, elf, math, hash, console and time. Values are built lazily
// from the scanned bytes with bounds checked reads, so a hostile header gives undefined fields
// rather than an exception. Module objects use a null prototype and every lookup checks own
// properties, so a rule can never reach Object.prototype through member access.
import { md5, sha1, sha256 } from '../hash.js';
import { entropy } from '../bytes.js';

/** A module value: number, string, array, nested object, or a function the rule may call. */
export type ModValue = number | string | boolean | undefined | ModValue[] | ModObject | ModFn;
export interface ModObject { [k: string]: ModValue }
export type ModFn = (...args: ModValue[]) => ModValue;

const MAX_SECTIONS = 96;
const MAX_IMPORTS = 20_000;
const MAX_EXPORTS = 20_000;

function obj(entries: Record<string, ModValue>): ModObject {
  const o = Object.create(null) as ModObject;
  for (const k of Object.keys(entries)) o[k] = entries[k];
  return o;
}

class Reader {
  readonly v: DataView;
  constructor(readonly b: Uint8Array) { this.v = new DataView(b.buffer, b.byteOffset, b.byteLength); }
  ok(o: number, n: number): boolean { return Number.isInteger(o) && o >= 0 && o + n <= this.b.length; }
  u8(o: number): number | undefined { return this.ok(o, 1) ? this.b[o] : undefined; }
  u16(o: number, le = true): number | undefined { return this.ok(o, 2) ? this.v.getUint16(o, le) : undefined; }
  u32(o: number, le = true): number | undefined { return this.ok(o, 4) ? this.v.getUint32(o, le) : undefined; }
  u64(o: number, le = true): number | undefined { return this.ok(o, 8) ? Number(this.v.getBigUint64(o, le)) : undefined; }
  cstr(o: number, max = 256): string | undefined {
    if (!this.ok(o, 1)) return undefined;
    let s = '';
    for (let i = o; i < Math.min(this.b.length, o + max); i++) { const c = this.b[i]!; if (c === 0) break; s += String.fromCharCode(c); }
    return s;
  }
}

const PE_CONSTANTS: Record<string, number> = {
  MACHINE_UNKNOWN: 0, MACHINE_I386: 0x14c, MACHINE_AMD64: 0x8664, MACHINE_ARM: 0x1c0, MACHINE_ARMNT: 0x1c4, MACHINE_ARM64: 0xaa64, MACHINE_IA64: 0x200,
  RELOCS_STRIPPED: 0x1, EXECUTABLE_IMAGE: 0x2, LARGE_ADDRESS_AWARE: 0x20, MACHINE_32BIT: 0x100, DEBUG_STRIPPED: 0x200, SYSTEM: 0x1000, DLL: 0x2000,
  SUBSYSTEM_UNKNOWN: 0, SUBSYSTEM_NATIVE: 1, SUBSYSTEM_WINDOWS_GUI: 2, SUBSYSTEM_WINDOWS_CUI: 3, SUBSYSTEM_EFI_APPLICATION: 10,
  SECTION_CNT_CODE: 0x20, SECTION_CNT_INITIALIZED_DATA: 0x40, SECTION_CNT_UNINITIALIZED_DATA: 0x80,
  SECTION_MEM_EXECUTE: 0x20000000, SECTION_MEM_READ: 0x40000000, SECTION_MEM_WRITE: 0x80000000,
  DYNAMIC_BASE: 0x40, NX_COMPAT: 0x100, GUARD_CF: 0x4000, HIGH_ENTROPY_VA: 0x20,
};

const ELF_CONSTANTS: Record<string, number> = {
  ET_NONE: 0, ET_REL: 1, ET_EXEC: 2, ET_DYN: 3, ET_CORE: 4,
  EM_NONE: 0, EM_386: 3, EM_MIPS: 8, EM_PPC: 20, EM_PPC64: 21, EM_ARM: 40, EM_X86_64: 62, EM_AARCH64: 183, EM_RISCV: 243,
  SHT_NULL: 0, SHT_PROGBITS: 1, SHT_SYMTAB: 2, SHT_STRTAB: 3, SHT_NOBITS: 8, SHT_DYNSYM: 11,
  PT_LOAD: 1, PT_DYNAMIC: 2, PT_INTERP: 3, PT_NOTE: 4,
};

interface PeImport { dll: string; fns: string[] }

function parsePE(b: Uint8Array): ModObject {
  const r = new Reader(b);
  const base: Record<string, ModValue> = { ...PE_CONSTANTS, is_pe: 0 };
  if (r.u16(0) !== 0x5a4d) return obj(base);
  const peOff = r.u32(0x3c);
  if (peOff === undefined || r.u32(peOff) !== 0x00004550) return obj(base);
  const fh = peOff + 4;
  const machine = r.u16(fh);
  const nsec = Math.min(r.u16(fh + 2) ?? 0, MAX_SECTIONS);
  const timestamp = r.u32(fh + 4);
  const optSize = r.u16(fh + 16) ?? 0;
  const characteristics = r.u16(fh + 18) ?? 0;
  const opt = fh + 20;
  const magic = r.u16(opt);
  const is64 = magic === 0x20b;
  const entryRva = r.u32(opt + 16);
  const imageBase = is64 ? r.u64(opt + 24) : r.u32(opt + 28);
  const subsystem = r.u16(opt + 68);
  const dllChars = r.u16(opt + 70);
  const ddOff = opt + (is64 ? 112 : 96);
  const nDirs = Math.min(r.u32(opt + (is64 ? 108 : 92)) ?? 0, 16);
  const dir = (i: number): [number, number] => (i < nDirs ? [r.u32(ddOff + i * 8) ?? 0, r.u32(ddOff + i * 8 + 4) ?? 0] : [0, 0]);
  const secOff = opt + optSize;
  const sections: ModObject[] = [];
  const raw: { va: number; vs: number; ro: number; rs: number }[] = [];
  for (let i = 0; i < nsec; i++) {
    const o = secOff + i * 40;
    if (!r.ok(o, 40)) break;
    let name = '';
    for (let k = 0; k < 8; k++) { const c = b[o + k]!; if (!c) break; name += String.fromCharCode(c); }
    const vs = r.u32(o + 8)!, va = r.u32(o + 12)!, rs = r.u32(o + 16)!, ro = r.u32(o + 20)!, ch = r.u32(o + 36)!;
    raw.push({ va, vs, ro, rs });
    sections.push(obj({ name, virtual_address: va, virtual_size: vs, raw_data_offset: ro, raw_data_size: rs, characteristics: ch }));
  }
  const rvaToOff = (rva: number): number | undefined => {
    for (const s of raw) if (rva >= s.va && rva < s.va + Math.max(s.vs, s.rs)) { const o = s.ro + (rva - s.va); return o < b.length ? o : undefined; }
    return rva < b.length && raw.every((s) => rva < s.va) ? rva : undefined;
  };
  const imports: PeImport[] = [];
  let importCount = 0;
  const [impRva] = dir(1);
  const impOff = impRva ? rvaToOff(impRva) : undefined;
  if (impOff !== undefined) {
    for (let d = impOff; r.ok(d, 20) && imports.length < 4096; d += 20) {
      const ilt = r.u32(d)!, nameRva = r.u32(d + 12)!, iat = r.u32(d + 16)!;
      if (!ilt && !nameRva && !iat) break;
      const nOff = rvaToOff(nameRva);
      const dll = (nOff !== undefined ? r.cstr(nOff) : undefined) ?? '';
      const fns: string[] = [];
      const tOff = rvaToOff(ilt || iat);
      const w = is64 ? 8 : 4;
      if (tOff !== undefined) for (let t = tOff; r.ok(t, w) && importCount < MAX_IMPORTS; t += w) {
        const v = is64 ? r.u64(t)! : r.u32(t)!;
        if (!v) break;
        const byOrd = is64 ? v >= 2 ** 63 : v >= 0x80000000;
        if (byOrd) fns.push(`ord${v % 0x10000}`);
        else { const hOff = rvaToOff(v % 0x80000000); const n = hOff !== undefined ? r.cstr(hOff + 2) : undefined; if (n !== undefined) fns.push(n); }
        importCount++;
      }
      imports.push({ dll, fns });
    }
  }
  const exportNames: string[] = [];
  const [expRva] = dir(0);
  const expOff = expRva ? rvaToOff(expRva) : undefined;
  if (expOff !== undefined && r.ok(expOff, 40)) {
    const nNames = Math.min(r.u32(expOff + 24)!, MAX_EXPORTS);
    const namesOff = rvaToOff(r.u32(expOff + 32)!);
    if (namesOff !== undefined) for (let i = 0; i < nNames; i++) {
      const p = r.u32(namesOff + i * 4);
      if (p === undefined) break;
      const o = rvaToOff(p);
      const n = o !== undefined ? r.cstr(o) : undefined;
      if (n !== undefined) exportNames.push(n);
    }
  }
  const lowerDll = (s: string) => s.toLowerCase();
  const sameDll = (a: string, b2: string) => { const x = lowerDll(a), y = lowerDll(b2); return x === y || x === y + '.dll' || x + '.dll' === y; };
  const importsFn: ModFn = (dll, fn) => {
    if (typeof dll !== 'string') return undefined;
    // YARA-X also accepts a regex here; yara-lite takes plain names (case insensitive DLL, exact function)
    const libs = imports.filter((i) => sameDll(i.dll, dll));
    if (fn === undefined) return libs.reduce((n, i) => n + i.fns.length, 0);
    if (typeof fn === 'number') return libs.some((i) => i.fns.includes(`ord${fn}`)) ? 1 : 0;
    return libs.some((i) => i.fns.includes(String(fn))) ? 1 : 0;
  };
  const imphash = (): string => {
    const parts: string[] = [];
    for (const i of imports) {
      const lib = i.dll.toLowerCase().replace(/\.(dll|ocx|sys)$/, '');
      for (const f of i.fns) parts.push(`${lib}.${f.toLowerCase()}`);
    }
    return md5(new TextEncoder().encode(parts.join(',')));
  };
  const entryOff = entryRva !== undefined ? rvaToOff(entryRva) : undefined;
  return obj({
    ...base, is_pe: 1, machine, number_of_sections: sections.length, timestamp, characteristics, subsystem, dll_characteristics: dllChars,
    entry_point: entryOff, entry_point_raw: entryRva, image_base: imageBase, sections, number_of_imports: imports.length,
    number_of_imported_functions: importCount, number_of_exports: exportNames.length,
    is_dll: () => ((characteristics & 0x2000) ? 1 : 0), is_32bit: () => (magic === 0x10b ? 1 : 0), is_64bit: () => (is64 ? 1 : 0),
    imports: importsFn,
    exports: (name) => (typeof name === 'string' ? (exportNames.includes(name) ? 1 : 0) : undefined),
    imphash,
  });
}

function parseELF(b: Uint8Array): ModObject {
  const r = new Reader(b);
  const base: Record<string, ModValue> = { ...ELF_CONSTANTS };
  if (r.u32(0, false) !== 0x7f454c46) return obj(base);
  const is64 = b[4] === 2;
  const le = b[5] !== 2;
  const type = r.u16(16, le);
  const machine = r.u16(18, le);
  const entry = is64 ? r.u64(24, le) : r.u32(24, le);
  const phoff = is64 ? r.u64(32, le) : r.u32(28, le);
  const shoff = is64 ? r.u64(40, le) : r.u32(32, le);
  const phentsize = r.u16(is64 ? 54 : 42, le) ?? 0;
  const phnum = Math.min(r.u16(is64 ? 56 : 44, le) ?? 0, 256);
  const shentsize = r.u16(is64 ? 58 : 46, le) ?? 0;
  const shnum = Math.min(r.u16(is64 ? 60 : 48, le) ?? 0, 1024);
  const shstrndx = r.u16(is64 ? 62 : 50, le) ?? 0;
  const segments: ModObject[] = [];
  const loads: { va: number; off: number; fsz: number }[] = [];
  if (phoff !== undefined) for (let i = 0; i < phnum; i++) {
    const o = phoff + i * phentsize;
    if (!r.ok(o, is64 ? 56 : 32)) break;
    const ptype = r.u32(o, le)!;
    const off = (is64 ? r.u64(o + 8, le) : r.u32(o + 4, le))!;
    const va = (is64 ? r.u64(o + 16, le) : r.u32(o + 8, le))!;
    const fsz = (is64 ? r.u64(o + 32, le) : r.u32(o + 16, le))!;
    const msz = (is64 ? r.u64(o + 40, le) : r.u32(o + 20, le))!;
    const flags = (is64 ? r.u32(o + 4, le) : r.u32(o + 24, le))!;
    segments.push(obj({ type: ptype, offset: off, virtual_address: va, file_size: fsz, memory_size: msz, flags }));
    if (ptype === 1) loads.push({ va, off, fsz });
  }
  const sections: ModObject[] = [];
  if (shoff !== undefined && shoff > 0) {
    const hdr = (i: number) => shoff + i * shentsize;
    const strOff = shstrndx < shnum ? (is64 ? r.u64(hdr(shstrndx) + 24, le) : r.u32(hdr(shstrndx) + 16, le)) : undefined;
    for (let i = 0; i < shnum; i++) {
      const o = hdr(i);
      if (!r.ok(o, is64 ? 64 : 40)) break;
      const nameIdx = r.u32(o, le)!;
      sections.push(obj({
        name: strOff !== undefined ? r.cstr(strOff + nameIdx) ?? '' : '', type: r.u32(o + 4, le),
        flags: is64 ? r.u64(o + 8, le) : r.u32(o + 8, le), address: is64 ? r.u64(o + 16, le) : r.u32(o + 12, le),
        offset: is64 ? r.u64(o + 24, le) : r.u32(o + 16, le), size: is64 ? r.u64(o + 32, le) : r.u32(o + 20, le),
      }));
    }
  }
  let entryOff: number | undefined;
  if (entry !== undefined) for (const l of loads) if (entry >= l.va && entry < l.va + l.fsz) { entryOff = l.off + (entry - l.va); break; }
  return obj({ ...base, type, machine, entry_point: entryOff, number_of_sections: sections.length, number_of_segments: segments.length, sections, segments });
}

function crc32(b: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < b.length; i++) {
    c ^= b[i]!;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** Builds the module namespace for one scan. Modules are parsed only when a rule touches them. */
export function buildModules(data: Uint8Array): ModObject {
  const range = (off: ModValue, size: ModValue): Uint8Array | undefined => {
    if (typeof off === 'string') return new TextEncoder().encode(off);
    if (typeof off !== 'number' || typeof size !== 'number' || off < 0 || size < 0 || off > data.length) return undefined;
    return data.subarray(off, Math.min(data.length, off + size));
  };
  let pe: ModObject | undefined;
  let elf: ModObject | undefined;
  const lazy = Object.create(null) as ModObject;
  Object.defineProperty(lazy, 'pe', { enumerable: true, get: () => (pe ??= parsePE(data)) });
  Object.defineProperty(lazy, 'elf', { enumerable: true, get: () => (elf ??= parseELF(data)) });
  lazy.math = obj({
    entropy: (o, s) => { const b = range(o, s); return b ? entropy(b) : undefined; },
    mean: (o, s) => { const b = range(o, s); if (!b || !b.length) return undefined; let t = 0; for (const x of b) t += x; return t / b.length; },
    in_range: (x, lo, hi) => (typeof x === 'number' && typeof lo === 'number' && typeof hi === 'number' ? (x >= lo && x <= hi ? 1 : 0) : undefined),
    max: (a, c) => (typeof a === 'number' && typeof c === 'number' ? Math.max(a, c) : undefined),
    min: (a, c) => (typeof a === 'number' && typeof c === 'number' ? Math.min(a, c) : undefined),
    abs: (x) => (typeof x === 'number' ? Math.abs(x) : undefined),
    to_number: (x) => (x ? 1 : 0),
  });
  lazy.hash = obj({
    md5: (o, s) => { const b = range(o, s); return b ? md5(b) : undefined; },
    sha1: (o, s) => { const b = range(o, s); return b ? sha1(b) : undefined; },
    sha256: (o, s) => { const b = range(o, s); return b ? sha256(b) : undefined; },
    crc32: (o, s) => { const b = range(o, s); return b ? crc32(b) : undefined; },
  });
  // YARA-X console.log always evaluates to true; output is not shown.
  lazy.console = obj({ log: () => 1, hex: () => 1 });
  lazy.time = obj({ now: () => Math.floor(Date.now() / 1000) });
  return lazy;
}

/** Module names yara-lite understands in an import statement. */
export const SUPPORTED_MODULES = new Set(['pe', 'elf', 'math', 'hash', 'console', 'time']);
