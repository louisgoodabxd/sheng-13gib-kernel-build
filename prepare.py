from pathlib import Path
import hashlib
import json
import struct

inputs = Path(__file__).parent / 'inputs'
device = Path('device')
core = Path('UniXNU')

patch = core / 'patches/xnu-12377/native-4k-bootstrap-capacity.patch'
source = patch.read_text()
old = 'ARM_PGBYTES * 16'
if source.count(old) != 1:
    raise SystemExit('Expected exactly one native 4 KiB bootstrap capacity')
source = source.replace(old, 'ARM_PGBYTES * 48')
source = source.replace('two roots plus up to seven L2 pages per 6 GiB mapping.',
                        'two roots plus up to 23 L2 pages for each mapping.')
patch.write_text(source)

config = device / 'configs/sheng_macos_defconfig'
source = config.read_text()
old = 'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="79157BD4-6A8C-45D6-A0EB-11FEA89BDE46"'
if source.count(old) != 1:
    raise SystemExit('The baseline Data UUID has changed')
config.write_text(source.replace(old, 'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="5F328FD5-CD58-4C1B-97E3-CB2FC3075516"'))

bundle = (inputs / 'root-policies.bin').read_bytes()
key = (inputs / 'trusted-key.bin').read_bytes()
if struct.unpack_from('<8sQQQ', bundle) != (b'VROOTB01', 1, 3, len(bundle)):
    raise SystemExit('Expected exactly three verified root headers')
digest = hashlib.sha256(key).digest()
if len(key) != 395 or key[:8] != b'VROOTKEY':
    raise SystemExit('Missing the original public verification key')
policies = device / 'scripts/policies/macos-27.3-26C5035r'
for index, name in enumerate(('OS', 'SystemOS', 'App')):
    directory = policies / name
    evidence = directory / 'verification.json'
    record = json.loads(evidence.read_text())
    offset, size = struct.unpack_from('<QQ', bundle, 32 + 16 * index)
    header = bundle[offset:offset+size]
    if size != 544 or header[56:88].hex() != record['image_sha256'] or header[120:152] != digest:
        raise SystemExit(f'{name}: signed header does not match its root window or owner key')
    payload = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(header[:160]).digest()
    expected = b'\0\1' + b'\xff' * (384 - len(payload) - 3) + b'\0' + payload
    signature = pow(int.from_bytes(header[160:], 'big'), int.from_bytes(key[392:], 'big'),
                    int.from_bytes(key[8:392], 'big')).to_bytes(384, 'big')
    if signature != expected:
        raise SystemExit(f'{name}: invalid signature')
    (directory / 'manifest.header.bin').write_bytes(header)
    (directory / 'trusted-key.bin').write_bytes(key)
    record['trusted_key_sha256'] = digest.hex()
    evidence.write_text(json.dumps(record, indent=2) + '\n')

# Size optimization for board radio drivers from UniXNU-sheng 8fc234c9.
for name, old, new in (('scripts/build-ath12k-wifi.py', "'-mkernel', '-O2', '-g0'", "'-mkernel', '-Os', '-g0'"), ('scripts/build-qca-bluetooth.py', "cc += ['-Wno-sign-compare']", "cc += ['-Wno-sign-compare', '-Os']")):
    script = device / name
    source = script.read_text()
    if source.count(old) != 1:
        raise SystemExit(f'{name}: upstream size optimization context differs')
    script.write_text(source.replace(old, new))

# Remaining applicable board size optimizations from UniXNU-sheng 8fc234c9.
board_builder = device / 'scripts/build-gop-legacy-display-27.py'
board_edits = (("    compile_cpp(KITS / (stem + '.cpp'), board_dir / (stem + '.o'), extra)", "    compile_cpp(KITS / (stem + '.cpp'), board_dir / (stem + '.o'), extra + ('-Os',))", 2), ("usb_flags = ('-I', str(USB_OUT), '-I', str(USB), '-I', str(KITS))", "usb_flags = ('-I', str(USB_OUT), '-I', str(USB), '-I', str(KITS), '-Os')", 1), ("compile_cpp(KITS / 'SoftwareAesProbe.cpp', AES_OUT / 'SoftwareAesProbe.o', ())", "compile_cpp(KITS / 'SoftwareAesProbe.cpp', AES_OUT / 'SoftwareAesProbe.o', ('-Os',))", 1))
source = board_builder.read_text()
for old, new, count in board_edits:
    if source.count(old) != count:
        raise SystemExit(f'{board_builder}: upstream size optimization context differs')
    source = source.replace(old, new)
board_builder.write_text(source)

# Keep the slot within the original kernel collection using the initialization code.
import re
kernel_builder = core / 'scripts/build-xnu-4k-baseline.sh'
init_objects = ('bsd_init.o', 'IOKitBSDInit.cpo', 'pe_init.o', 'startup.o')
source = kernel_builder.read_text()
for name in init_objects:
    target = re.compile(r'(?m)^(?P<line>EXTRA_MAKE_ARGS\+=\("' + re.escape(name) +
                        r'_CFLAGS_ADD=[^"\n]*)"\)$')
    source, count = target.subn(lambda match: match['line'] + ' -Oz")', source)
    if count != 1:
        raise SystemExit(f'Missing unique compiler option for {name}')
kernel_builder.write_text(source)
