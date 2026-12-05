"""Builds small UEFI, NVRAM, LZMA and Qualcomm MBN fixtures in samples/extras/firmware.

The layouts follow the public specifications (UEFI PI volume 3 for firmware volumes, FFS
files and sections; EDK2's VARIABLE_STORE_HEADER / AUTHENTICATED_VARIABLE_HEADER; AMI's
NVAR entry format as documented by open source UEFI tools; Qualcomm's MBN v6 hash segment
as seen in linux-firmware images). Checksums and digests are computed here, independently
of the TypeScript parser. LZMA streams come from Python's liblzma bindings; certificates
from openssl. Run: python3 src/make_uefi_mbn_fixtures.py
"""
import os, struct, uuid, lzma, hashlib, subprocess, tempfile, zlib
os.chdir(os.path.join(os.path.dirname(__file__), '..', 'firmware'))

def g(s): return uuid.UUID(s).bytes_le
def align(b, n, fill=b'\x00'): return b + fill * ((-len(b)) % n)

# ---------------- LZMA ----------------
text = b''.join(b'RevLens LZMA line %04d: the quick brown fox jumps over the lazy dog\n' % i for i in range(300))
open('hello.lzma', 'wb').write(lzma.compress(text, format=lzma.FORMAT_ALONE, preset=6))
code = bytes(range(256)) * 8 + b''.join(b'\xe8' + struct.pack('<i', -i * 37) + b'\x90\x90\x90' for i in range(400))
raw = lzma.compress(code, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 16}])
open('x86-bcj.lzma', 'wb').write(bytes([0x5d]) + struct.pack('<IQ', 1 << 16, len(code)) + raw)
open('x86-bcj.bin', 'wb').write(code)

# ---------------- UEFI ----------------
def section(t, body):
    size = 4 + len(body)
    return struct.pack('<I', size)[:3] + bytes([t]) + body
def ui(name): return section(0x15, name.encode('utf-16-le') + b'\x00\x00')
def ver(build, s): return section(0x14, struct.pack('<H', build) + s.encode('utf-16-le') + b'\x00\x00')
def pe32():
    # the smallest PE32+ header that names a machine and a subsystem
    mz = bytearray(0x40); mz[0:2] = b'MZ'; struct.pack_into('<I', mz, 0x3c, 0x40)
    coff = b'PE\x00\x00' + struct.pack('<HHIIIHH', 0x8664, 0, 0, 0, 0, 0xf0, 0x22)
    opt = bytearray(0xf0); struct.pack_into('<H', opt, 0, 0x20b); struct.pack_into('<H', opt, 68, 11)
    return section(0x10, bytes(mz) + coff + bytes(opt) + b'RevLens DXE driver body' * 4)
def depex(*guids):
    out = b''
    for i, x in enumerate(guids):
        out += b'\x02' + g(x)
        if i: out += b'\x03'
    return section(0x13, out + b'\x08')
def guided(gd, body, attrs=1):
    hdr_len = 4 + 16 + 4
    size = hdr_len + len(body)
    return struct.pack('<I', size)[:3] + b'\x02' + g(gd) + struct.pack('<HH', hdr_len, attrs) + body
def ffs(name, ftype, sections, attrs=0x00):
    body = b''.join(align(s, 4) for s in sections) if isinstance(sections, list) else sections
    size = 24 + len(body)
    hdr = bytearray(g(name) + b'\x00\x00' + bytes([ftype, attrs]) + struct.pack('<I', size)[:3] + b'\x00')
    hdr[16] = (-sum(hdr)) & 0xff  # header checksum with State and file checksum zero
    hdr[17] = 0xaa
    hdr[23] = 0xf8  # EFI_FILE_HEADER_CONSTRUCTION | HEADER_VALID | DATA_VALID, inverted for erase polarity 1
    return bytes(hdr) + body
def volume(fs_guid, files, length=None, name=None):
    ext = b''
    if name:
        ext = g(name) + struct.pack('<I', 20)
    hlen = 0x48
    body = b''
    for f in ([ffs('FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', 0xf0, align(ext, 4)) ] if name else []) + files:
        body = align(body, 8, b'\xff') + f
    total = length or (hlen + len(body) + 0x200 + 0xfff) // 0x1000 * 0x1000
    hdr = bytearray(b'\x00' * 16 + g(fs_guid) + struct.pack('<Q', total) + b'_FVH' + struct.pack('<IHHHBB', 0x0004feff, hlen, 0, 0x48 + 24 if name else 0, 0, 2))
    hdr += struct.pack('<II', total // 0x1000, 0x1000) + b'\x00' * 8
    csum = (-sum(struct.unpack('<%dH' % (len(hdr) // 2), hdr))) & 0xffff
    struct.pack_into('<H', hdr, 0x32, csum)
    out = bytes(hdr) + align(body, 8, b'\xff')
    return out + b'\xff' * (total - len(out))
FFS2 = '8C8CE578-8A3D-4F1C-9935-896185C32DD3'
LZMA_GUID = 'EE4E5898-3914-4259-9D6E-DC7BD79403CF'
inner = volume(FFS2, [ffs('11111111-2222-3333-4444-555555555555', 7, [depex('26BACCB1-6F42-11D4-BCE7-0080C73C8881'), pe32(), ui('RevLensDxe'), ver(42, '1.0')])])
compressed = guided(LZMA_GUID, lzma.compress(section(0x17, inner), format=lzma.FORMAT_ALONE))
fv_main = volume(FFS2, [
    ffs('9E21FD93-9C72-4C15-8C4B-E77F1DB2D792', 0x0b, [compressed]),
    ffs('AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE', 6, [pe32(), ui('RevLensPei')], attrs=0x40),
], name='C3B2A1D0-0000-4000-8000-0000DEADBEEF')
# give the checksummed PEIM a real data checksum
fv_main = bytearray(fv_main)
p = fv_main.find(g('AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'))
fsize = int.from_bytes(fv_main[p + 20:p + 23], 'little')
fv_main[p + 17] = (-sum(fv_main[p + 24:p + fsize])) & 0xff
fv_main = bytes(fv_main)

# NVRAM volume with an authenticated variable store
def auth_var(name, guid_s, data, attrs=0x7, state=0x3f):
    n = name.encode('utf-16-le') + b'\x00\x00'
    hdr = struct.pack('<HBBIQ16sIII', 0x55aa, state, 0, attrs, 0, b'\x00' * 16, 0, len(n), len(data)) + g(guid_s)
    return align(hdr + n + data, 4, b'\xff')
GLOBAL = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C'
load_opt = struct.pack('<IH', 1, 4) + 'RevLens Shell'.encode('utf-16-le') + b'\x00\x00' + b'\x7f\xff\x04\x00'
vars_ = (auth_var('SecureBoot', GLOBAL, b'\x00', 0x6) + auth_var('SetupMode', GLOBAL, b'\x01', 0x6) + auth_var('Boot0000', GLOBAL, load_opt)
         + auth_var('BootOrder', GLOBAL, b'\x00\x00') + auth_var('OldVar', GLOBAL, b'gone', state=0x3c))
store = g('AAF32C78-947B-439A-A180-2E144EC37792') + struct.pack('<IBBHI', 0x2000 - 0x48, 0x5a, 0xfe, 0, 0) + vars_
nv_hdr = bytearray(b'\x00' * 16 + g('FFF12B8D-7696-4C8B-A985-2747075B4F50') + struct.pack('<Q', 0x2000) + b'_FVH' + struct.pack('<IHHHBB', 0x0004feff, 0x48, 0, 0, 0, 2))
nv_hdr += struct.pack('<II', 2, 0x1000) + b'\x00' * 8
struct.pack_into('<H', nv_hdr, 0x32, (-sum(struct.unpack('<36H', nv_hdr))) & 0xffff)
fv_nv = bytes(nv_hdr) + store
fv_nv += b'\xff' * (0x2000 - len(fv_nv))

# AMI NVAR store in a raw FFS file, GUID store at the end of the file body
def nvar(name, data, guid_index=0, attrs=0x83):
    body = bytes([guid_index]) + name.encode() + b'\x00' + data
    return b'NVAR' + struct.pack('<H', 10 + len(body)) + b'\xff\xff\xff' + bytes([attrs]) + body
nvars = nvar('Setup', b'\x01\x02\x03\x04') + nvar('SecureBoot', b'\x01', 1) + nvar('Lang', b'eng')
guid_store = g(GLOBAL) + g('EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9')  # index 1 then index 0, stored from the end backwards
ami_body = nvars + b'\xff' * 64 + guid_store
fv_ami = volume(FFS2, [ffs('CEF5B9A3-476D-497F-9FDC-E98143E0422C', 1, ami_body)])
image = fv_main + fv_nv + fv_ami
open('uefi-flash.bin', 'wb').write(image)
open('nvram-vss.bin', 'wb').write(store + b'\xff' * 256)

# ---------------- Qualcomm MBN (v6, SHA-384) ----------------
tmp = tempfile.mkdtemp()
def run(*a): subprocess.run(a, check=True, capture_output=True)
run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{tmp}/root.key', '-subj', '/CN=RevLens Test Root CA/O=RevLens', '-days', '7300', '-outform', 'DER', '-out', f'{tmp}/root.der')
run('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', f'{tmp}/leaf.key', '-subj', '/CN=RevLens Test Attestation/OU=01 0000000000000042 SW_ID/OU=02 0000000000000000 HW_ID/OU=07 0001 SHA256/O=RevLens', '-out', f'{tmp}/leaf.csr')
run('openssl', 'x509', '-req', '-in', f'{tmp}/leaf.csr', '-CA', f'{tmp}/root.der', '-CAform', 'DER', '-CAkey', f'{tmp}/root.key', '-set_serial', '7', '-days', '7300', '-outform', 'DER', '-out', f'{tmp}/leaf.der')
certs = open(f'{tmp}/leaf.der', 'rb').read() + open(f'{tmp}/root.der', 'rb').read()
code = b'\x00\xc0\x00\x7f' * 256 + b'RevLens hexagon code'
dataseg = b'RevLens data segment\x00' * 8
phnum = 4
ehdr_len, ph_len = 52, 32 * phnum
segs = [  # (p_type, offset, vaddr, filesz, memsz, flags)
    (0, 0, 0, ehdr_len + ph_len, 0, 0x07000000),
    (0, 0x1000, 0x6000, 0, 0x2000, 0x02200000),
    (1, 0x3000, 0x5000, len(code), len(code), 0x80000005),
    (1, 0x4000, 0x7000, len(dataseg), 0x200, 0x80000006),
]
meta = b'\x00' * 0x78
sig = os.urandom(256)
table_len = 48 * phnum
hs_len = 48 + len(meta) + table_len + len(sig) + len(certs)
segs[1] = (0, 0x1000, 0x6000, hs_len, 0x2000, 0x02200000)
ehdr = b'\x7fELF\x01\x01\x01' + b'\x00' * 9 + struct.pack('<HHIIIIIHHHHHH', 2, 164, 1, 0x5000, ehdr_len, 0, 0x73, ehdr_len, 32, phnum, 0, 0, 0)
phdrs = b''.join(struct.pack('<8I', t, o, va, va, fs, ms, fl, 0x1000) for t, o, va, fs, ms, fl in segs)
headers = ehdr + phdrs
hashes = [hashlib.sha384(headers).digest(), b'\x00' * 48, hashlib.sha384(code).digest(), hashlib.sha384(dataseg).digest()]
hseg = struct.pack('<12I', 0, 6, 0, 0, table_len + len(sig) + len(certs), table_len, 0xffffffff, len(sig), 0xffffffff, len(certs), 0, len(meta)) + meta + b''.join(hashes) + sig + certs
elf = bytearray(0x4000 + len(dataseg))
elf[0:len(headers)] = headers
elf[0x1000:0x1000 + len(hseg)] = hseg
elf[0x3000:0x3000 + len(code)] = code
elf[0x4000:] = dataseg
open('qcom-test.mbn', 'wb').write(bytes(elf))
print('uefi', len(image), 'mbn', len(elf))
