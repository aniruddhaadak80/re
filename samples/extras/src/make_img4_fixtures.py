"""Builds the Apple Image4 fixtures in samples/extras/firmware with pyimg4 (MIT, PyPI) for the
payloads and the IMG4 wrapper, and a small DER writer here for the manifest, which pyimg4
then parses back. The manifest is signed with the public AOSP RSA-2048 test key from
external/avb (not an Apple key) through a self-signed certificate made by openssl.
Run: PYTHONPATH=<pyimg4 site> python3 src/make_img4_fixtures.py"""
import os, struct, hashlib, subprocess, tempfile, urllib.request, base64
import pyimg4
os.chdir(os.path.join(os.path.dirname(__file__), '..', 'firmware'))
tmp = tempfile.mkdtemp()
key = os.path.join(tmp, 'key.pem')
open(key, 'wb').write(base64.b64decode(urllib.request.urlopen('https://android.googlesource.com/platform/external/avb/+/refs/heads/main/test/data/testkey_rsa2048.pem?format=TEXT').read()))
cert = os.path.join(tmp, 'cert.der')
subprocess.run(['openssl', 'req', '-x509', '-new', '-key', key, '-subj', '/CN=RevLens Test Image4 Signer/O=RevLens', '-days', '7300', '-set_serial', '4242', '-outform', 'DER', '-out', cert], check=True)

# a fake but well formed little Mach-O 64 header followed by text, LZSS compressed by pyimg4
macho = struct.pack('<IiiIIIII', 0xfeedfacf, 0x0100000c, 0, 2, 0, 0, 0, 0) + b'RevLens kernelcache test payload\n' * 300
im4p = pyimg4.IM4P(fourcc='krnl', description='RevLens test kernelcache', payload=macho)
im4p.payload.compress(pyimg4.Compression.LZSS)
im4p_der = im4p.output()
open('krnl.im4p', 'wb').write(im4p_der)

# an "encrypted" iBEC style payload with a production keybag (random bytes, no real key)
ibec = pyimg4.IM4P(fourcc='ibec', description='iBoot-0000.0.0.0.0', payload=os.urandom(2048))
ibec.payload.add_keybag(pyimg4.Keybag(iv=bytes(range(16)), key=bytes(range(32, 64)), type_=pyimg4.KeybagType.PRODUCTION))
open('ibec.im4p', 'wb').write(ibec.output())

def tlv(tag: bytes, content: bytes) -> bytes:
    n = len(content)
    ln = bytes([n]) if n < 0x80 else (lambda b: bytes([0x80 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, 'big'))
    return tag + ln + content
def private(name: str, content: bytes) -> bytes:
    v = int.from_bytes(name.encode(), 'big'); groups = []
    while True:
        groups.insert(0, v & 0x7f); v >>= 7
        if not v: break
    tag = bytes([0xff]) + bytes([g | 0x80 for g in groups[:-1]] + [groups[-1]])
    return tlv(tag, content)
ia5 = lambda s: tlv(b'\x16', s.encode())
octet = lambda b: tlv(b'\x04', b)
integer = lambda v: tlv(b'\x02', v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big'))
boolean = lambda v: tlv(b'\x01', b'\xff' if v else b'\x00')
seq = lambda *x: tlv(b'\x30', b''.join(x))
set_ = lambda *x: tlv(b'\x31', b''.join(x))
prop = lambda name, val: private(name, seq(ia5(name), val))

manp = prop('MANP', set_(prop('BNCH', octet(hashlib.sha384(b'revlens nonce').digest())), prop('BORD', integer(0x0c)), prop('CHIP', integer(0x8020)),
                         prop('CEPO', integer(1)), prop('CPRO', boolean(True)), prop('CSEC', boolean(True)), prop('ECID', integer(0x001a2b3c4d5e6f)),
                         prop('SDOM', integer(1)), prop('srvn', octet(bytes(20))), prop('snon', octet(bytes(20)))))
krnl = prop('krnl', set_(prop('DGST', octet(hashlib.sha384(im4p_der).digest())), prop('EKEY', boolean(False)), prop('EPRO', boolean(True)), prop('ESEC', boolean(True))))
ibss = prop('ibss', set_(prop('DGST', octet(hashlib.sha384(b'other image').digest())), prop('EPRO', boolean(True))))
body = set_(prop('MANB', set_(manp, krnl, ibss)))
open(os.path.join(tmp, 'body'), 'wb').write(body)
sig = subprocess.run(['openssl', 'dgst', '-sha384', '-sign', key, os.path.join(tmp, 'body')], check=True, capture_output=True).stdout
im4m = seq(ia5('IM4M'), integer(0), body, octet(sig), seq(open(cert, 'rb').read()))
open('manifest.im4m', 'wb').write(im4m)
print(pyimg4.IM4M(im4m).ecid, pyimg4.IM4M(im4m).chip_id)
im4r = pyimg4.IM4R()
im4r.add_property(pyimg4.RestoreProperty(fourcc='BNCN', value=bytes.fromhex('1122334455667788')))
open('krnl.img4', 'wb').write(pyimg4.IMG4(im4p=pyimg4.IM4P(im4p_der), im4m=pyimg4.IM4M(im4m), im4r=im4r).output())
print('ok', os.path.getsize('krnl.img4'))
