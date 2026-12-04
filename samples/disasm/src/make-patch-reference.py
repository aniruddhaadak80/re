#!/usr/bin/env python3
"""Writes samples/disasm/patch-reference.json for the patch diff tests.

Two kinds of ground truth:
  - "symbols": function addresses read with independent tools (pyelftools 0.33 for ELF, macholib
    1.16.4 for Mach-O, pefile 2024.8.26 plus the COFF symbol table for PE), so the tests can check
    that RevLens pairs and reports the right functions at the right addresses.
  - "expected": what the patch in src/patchsrv.c changes, written from the source (see the comment
    at the top of patchsrv.c). The tests check the ranking against it.
Run from samples/disasm:  python3 src/make-patch-reference.py
"""
import hashlib
import json
import struct

FUNCS = ['parse_record', 'dup_name', 'alloc_table', 'format_greeting', 'checksum', 'banner', 'main']
TARGETS = ['x64.elf', 'arm64.elf', 'x64.exe', 'arm64.macho']


def elf_syms(path):
    from elftools.elf.elffile import ELFFile
    with open(path, 'rb') as f:
        e = ELFFile(f)
        st = e.get_section_by_name('.symtab')
        out = {}
        for s in st.iter_symbols():
            if s.name in FUNCS and s['st_info']['type'] == 'STT_FUNC':
                out[s.name] = s['st_value']
        return out


def macho_syms(path):
    from macholib.MachO import MachO
    from macholib.SymbolTable import SymbolTable
    m = MachO(path)
    out = {}
    for h in m.headers:
        st = SymbolTable(m, h)
        for n, name in st.nlists:
            nm = name.decode() if isinstance(name, bytes) else name
            if nm.startswith('_') and nm[1:] in FUNCS and n.n_value:
                out[nm[1:]] = n.n_value
    return out


def pe_syms(path):
    import pefile
    pe = pefile.PE(path)
    fh = pe.FILE_HEADER
    out = {}
    if not fh.PointerToSymbolTable:
        return out
    data = open(path, 'rb').read()
    off, n = fh.PointerToSymbolTable, fh.NumberOfSymbols
    strtab = off + n * 18
    i = 0
    while i < n:
        rec = data[off + i * 18: off + i * 18 + 18]
        name_raw, value, sect, typ, cls, aux = struct.unpack('<8sIhHBB', rec)
        if name_raw[:4] == b'\0\0\0\0':
            so = struct.unpack('<I', name_raw[4:])[0]
            end = data.index(b'\0', strtab + so)
            name = data[strtab + so:end].decode()
        else:
            name = name_raw.rstrip(b'\0').decode(errors='replace')
        if name in FUNCS and sect > 0 and (typ >> 4) == 2:
            s = pe.sections[sect - 1]
            out[name] = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + value
        i += 1 + aux
    return out


def main():
    ref = {'source': 'src/patchsrv.c', 'files': {}, 'expected': {
        # every patched function is ranked with a security signal; the parser fix is a likely fix
        'ranked': ['parse_record', 'dup_name', 'alloc_table', 'format_greeting'],
        'signals': {
            'parse_record': ['bounds-check-before-copy'],
            'dup_name': ['dangerous-call-removed'],
            'alloc_table': ['new-compare'],
            'format_greeting': ['dangerous-call-removed'],
        },
        'likelyFix': ['parse_record', 'dup_name'],
        'unchanged': ['checksum', 'banner'],
        'dangerousImportsRemoved': ['sprintf', 'strcpy'],
    }}
    for t in TARGETS:
        for v in ('v1', 'v2'):
            p = f'patchsrv-{v}-{t}'
            b = open(p, 'rb').read()
            syms = elf_syms(p) if t.endswith('.elf') else macho_syms(p) if t.endswith('.macho') else pe_syms(p)
            ref['files'][p] = {'sha256': hashlib.sha256(b).hexdigest(), 'size': len(b), 'symbols': {k: hex(v) for k, v in sorted(syms.items())}}
    with open('patch-reference.json', 'w') as f:
        json.dump(ref, f, indent=2)
        f.write('\n')


if __name__ == '__main__':
    main()
