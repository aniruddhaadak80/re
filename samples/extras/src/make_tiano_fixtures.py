#!/usr/bin/env python3
"""Builds the EFI / Tiano compression fixtures in samples/extras/firmware.

The compressed streams come from the EfiCompress / TianoCompress implementations shipped in
the uefi_firmware wheel (MIT, https://github.com/theopolis/uefi-firmware-parser), which wrap
EDK2's BaseTools compressors (BSD-2-Clause-Patent). RevLens' decoder is written separately
from the UEFI specification; these files only exist so the tests check it against a real,
independent encoder.

    python3 -m venv /tmp/uf && /tmp/uf/bin/pip install uefi_firmware
    /tmp/uf/bin/python samples/extras/src/make_tiano_fixtures.py
"""
import hashlib, os, struct, sys
from uefi_firmware import efi_compressor as c

OUT = os.path.join(os.path.dirname(__file__), '..', 'firmware')


def text_payload():
    words = b'RevLens firmware Tiano EFI decompress volume section driver PEIM DXE SMM boot variable'.split()
    seed, out = 7, bytearray()
    while len(out) < 40000:
        seed = (seed * 1103515245 + 12345) & 0x7fffffff
        out += words[seed % len(words)] + (b'\n' if seed % 11 == 0 else b' ')
    return bytes(out[:40000])


def mixed_payload():
    # a long low-redundancy run (one symbol per byte, so the encoder needs several blocks)
    # followed by highly repetitive data (long matches, far positions)
    seed, out = 99, bytearray()
    for _ in range(90000):
        seed = (seed * 1103515245 + 12345) & 0x7fffffff
        out.append(0x40 + ((seed >> 16) % 24))
    out += (b'\x00' * 3000) + bytes(range(256)) * 40 + bytes(out[1000:9000])
    return bytes(out)


def sec(t, body):
    n = 4 + len(body)
    return struct.pack('<I', n)[:3] + bytes([t]) + body


def pad4(b):
    return b + b'\x00' * ((-len(b)) % 4)


def ui(name):
    return sec(0x15, (name + '\x00').encode('utf-16-le'))


def guid_bytes(s):
    p = s.split('-')
    return struct.pack('<IHH', int(p[0], 16), int(p[1], 16), int(p[2], 16)) + bytes.fromhex(p[3] + p[4])


def ffs(name_guid, ftype, sections):
    body = b''.join(pad4(s) for s in sections)
    size = 24 + len(body)
    hdr = bytearray(guid_bytes(name_guid) + b'\x00\x00' + bytes([ftype, 0x00]) + struct.pack('<I', size)[:3] + b'\x00')
    hdr[16] = (-sum(hdr)) & 0xff
    hdr[17] = 0xaa
    hdr[23] = 0xf8  # EFI_FILE_HEADER_VALID | DATA_VALID | CONSTRUCTION, erase polarity 1
    return bytes(hdr) + body


def fv(files, size=0x2000):
    ffs2 = guid_bytes('8C8CE578-8A3D-4F1C-9935-896185C32DD3')
    hdr = bytearray(b'\x00' * 16 + ffs2 + struct.pack('<Q', size) + b'_FVH' + struct.pack('<IHHHBB', 0x0004feff, 72, 0, 0, 0, 2)
                    + struct.pack('<II', size // 0x1000, 0x1000) + b'\x00' * 8)
    s = sum(struct.unpack('<36H', bytes(hdr))) & 0xffff
    hdr[50:52] = struct.pack('<H', (-s) & 0xffff)
    body = bytearray(hdr)
    for f in files:
        body += b'\xff' * ((-len(body)) % 8)
        body += f
    body += b'\xff' * (size - len(body))
    return bytes(body)


def main():
    os.makedirs(OUT, exist_ok=True)
    t, m = text_payload(), mixed_payload()
    files = {
        'efi-text.efic': c.EfiCompress(t, len(t)),
        'tiano-text.tiano': c.TianoCompress(t, len(t)),
        'tiano-mixed.tiano': c.TianoCompress(m, len(m)),
    }
    inner_a = pad4(ui('RevLensEfiDxe')) + sec(0x19, b'EFI compressed raw section ' * 20)
    inner_b = pad4(ui('RevLensTianoDxe')) + sec(0x19, b'Tiano GUIDed raw section ' * 20)
    inner_c = pad4(ui('RevLensVendorDxe')) + sec(0x19, b'Tiano data in a standard compression section ' * 10)
    ca, cb, cc = c.EfiCompress(inner_a, len(inner_a)), c.TianoCompress(inner_b, len(inner_b)), c.TianoCompress(inner_c, len(inner_c))
    s_a = sec(0x01, struct.pack('<IB', len(inner_a), 1) + ca)
    s_b = sec(0x02, guid_bytes('A31280AD-481E-41B6-95E8-127F4C984779') + struct.pack('<HH', 24, 1) + cb)
    s_c = sec(0x01, struct.pack('<IB', len(inner_c), 1) + cc)
    files['uefi-tiano.fv'] = fv([
        ffs('5A2D3C10-0001-4E11-9A5E-52454C454E53', 0x07, [s_a]),
        ffs('5A2D3C10-0002-4E11-9A5E-52454C454E53', 0x07, [s_b]),
        ffs('5A2D3C10-0003-4E11-9A5E-52454C454E53', 0x07, [s_c]),
    ])
    for name, data in files.items():
        with open(os.path.join(OUT, name), 'wb') as fh:
            fh.write(data)
        print(name, len(data))
    print('text sha256', hashlib.sha256(t).hexdigest(), len(t))
    print('mixed sha256', hashlib.sha256(m).hexdigest(), len(m))


if __name__ == '__main__':
    sys.exit(main())
