#!/usr/bin/env bash
# Builds samples/extras/firmware/ota-payload.bin and ota-update.zip: an A/B OTA payload whose
# manifest is encoded by the protobuf runtime from AOSP's update_metadata.proto (compiled with
# grpcio-tools' protoc), with REPLACE, REPLACE_XZ, ZERO and SOURCE_COPY operations, dynamic
# partition groups, and metadata and payload signatures made with the AOSP RSA-2048 test key.
# Needs python3 with protobuf and grpcio-tools, and openssl.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d)
curl -sf "https://android.googlesource.com/platform/system/update_engine/+/refs/heads/main/update_metadata.proto?format=TEXT" | base64 -d > "$T/update_metadata.proto"
curl -sf "https://android.googlesource.com/platform/external/avb/+/refs/heads/main/test/data/testkey_rsa2048.pem?format=TEXT" | base64 -d > "$T/key.pem"
python3 -m grpc_tools.protoc -I"$T" --python_out="$T" "$T/update_metadata.proto"
python3 - "$T" <<'PY'
import sys, struct, lzma, hashlib, subprocess, zipfile, base64
t = sys.argv[1]; sys.path.insert(0, t)
import update_metadata_pb2 as um
BS = 4096
def sign(data):
    open(f'{t}/m', 'wb').write(data)
    return subprocess.run(['openssl', 'dgst', '-sha256', '-sign', f'{t}/key.pem', f'{t}/m'], check=True, capture_output=True).stdout
def sigs(data):
    s = um.Signatures(); x = s.signatures.add(); x.data = sign(data); x.unpadded_signature_size = len(x.data); return s.SerializeToString()
boot_new = (b'RevLens OTA boot block ' * 400)[:2 * BS]
blobs = bytearray()
m = um.DeltaArchiveManifest(block_size=BS, minor_version=8, max_timestamp=1700000000, security_patch_level='2024-02-05')
p = m.partitions.add(partition_name='boot', version='14.0.0')
p.new_partition_info.size = 4 * BS
p.new_partition_info.hash = hashlib.sha256(boot_new + boot_new[:BS] + bytes(BS)).digest()
def op(part, typ, data=None, dst=(), src=()):
    o = part.operations.add(type=typ)
    if data is not None:
        o.data_offset = len(blobs); o.data_length = len(data); o.data_sha256_hash = hashlib.sha256(data).digest(); blobs.extend(data)
    for s, n in dst: o.dst_extents.add(start_block=s, num_blocks=n)
    for s, n in src: o.src_extents.add(start_block=s, num_blocks=n)
op(p, um.InstallOperation.REPLACE, boot_new, [(0, 2)])
op(p, um.InstallOperation.REPLACE_XZ, lzma.compress(boot_new[:BS], format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32), [(2, 1)])
op(p, um.InstallOperation.ZERO, None, [(3, 1)])
s = m.partitions.add(partition_name='system', filesystem_type='ext4', run_postinstall=True, postinstall_path='bin/otapreopt_script', estimate_cow_size=65536)
s.old_partition_info.size = 8 * BS; s.old_partition_info.hash = hashlib.sha256(b'old system').digest()
s.new_partition_info.size = 8 * BS; s.new_partition_info.hash = hashlib.sha256(b'new system').digest()
op(s, um.InstallOperation.SOURCE_COPY, None, [(0, 6)], [(0, 6)])
op(s, um.InstallOperation.REPLACE, b'\x00system delta block\x00' * 100, [(6, 1)])
g = m.dynamic_partition_metadata.groups.add(name='revlens_dynamic_partitions', size=1 << 30); g.partition_names.append('system')
m.dynamic_partition_metadata.snapshot_enabled = True; m.dynamic_partition_metadata.vabc_enabled = True
m.dynamic_partition_metadata.vabc_compression_param = 'lz4'; m.dynamic_partition_metadata.cow_version = 2
m.apex_info.add(package_name='com.android.revlens', version=340000000, is_compressed=False)
# the payload signature blob goes after the data; its size is known from a dummy signature
dummy = sigs(b'x')
m.signatures_offset = len(blobs); m.signatures_size = len(dummy)
man = m.SerializeToString()
meta_sig = sigs(b'CrAU' + struct.pack('>QQI', 2, len(man), len(dummy)) + man)
hdr = b'CrAU' + struct.pack('>QQI', 2, len(man), len(meta_sig))
body = hdr + man + meta_sig + bytes(blobs)
payload = body + sigs(body)
open('firmware/ota-payload.bin', 'wb').write(payload)
meta_len = len(hdr) + len(man)
props = f"FILE_HASH={base64.b64encode(hashlib.sha256(payload).digest()).decode()}\nFILE_SIZE={len(payload)}\nMETADATA_HASH={base64.b64encode(hashlib.sha256(payload[:meta_len]).digest()).decode()}\nMETADATA_SIZE={meta_len}\n"
with zipfile.ZipFile('firmware/ota-update.zip', 'w', zipfile.ZIP_STORED) as z:
    for name, data in [('META-INF/com/android/metadata', 'ota-type=AB\npre-device=revlens\npost-build=revlens/14\n'), ('payload_properties.txt', props), ('payload.bin', payload)]:
        zi = zipfile.ZipInfo(name, date_time=(2024, 2, 5, 0, 0, 0)); z.writestr(zi, data)
print(len(payload), len(man), meta_len)
PY
rm -rf "$T"; ls -la firmware/ota-*
