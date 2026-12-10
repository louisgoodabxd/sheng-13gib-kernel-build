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

profile_patches = core / 'profiles/os/macos-27.3-26C5035r/patches'
series = profile_patches / 'xnu/series'

extra_patches = [Path(__file__).with_name('sheng-macos-13gib-va-budget.patch')]
extra_patches += sorted(Path(__file__).with_name('xnu-patches').glob('*.patch'))
if not extra_patches:
    raise SystemExit('no XNU patches selected for this build')

lines = series.read_text().splitlines()
for patch in extra_patches:
    if not patch.is_file():
        raise SystemExit(f'missing XNU patch {patch}')
    target = profile_patches / 'xnu-12377' / patch.name
    target.write_bytes(patch.read_bytes())
    entry = f'../xnu-12377/{patch.name}'
    if entry not in lines:
        lines.append(entry)
series.write_text('\n'.join(lines) + '\n')
