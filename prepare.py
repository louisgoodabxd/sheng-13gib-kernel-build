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
arch_series = core / 'profiles/arch/arm64e/patches/xnu/series'
existing_basenames = {
    Path(ln.strip()).name
    for ln in (lines + (arch_series.read_text().splitlines() if arch_series.is_file() else []))
    if ln.strip() and not ln.strip().startswith('#')
}
import re
for patch in extra_patches:
    if not patch.is_file():
        raise SystemExit(f'missing XNU patch {patch}')
    stripped_name = re.sub(r'^\d+-', '', patch.name)
    if (
        patch.name in existing_basenames
        or stripped_name in existing_basenames
        or (patch.name == 'macos-perf-strip-dev-extra.patch' and 'macos-perf-strip-dev-overhead.patch' in existing_basenames)
    ):
        print(f'xnu-patches: skipping {patch.name} (already covered upstream)')
        continue
    target = profile_patches / 'xnu-12377' / patch.name
    target.write_bytes(patch.read_bytes())
    entry = f'../xnu-12377/{patch.name}'
    if entry not in lines:
        lines.append(entry)
series.write_text('\n'.join(lines) + '\n')


def replace_once_text(path: Path, old: str, new: str, label: str) -> None:
    text = path.read_text(encoding='utf-8')
    if text.count(old) != 1:
        raise SystemExit(f'{path}: expected 1 match for {label}, found {text.count(old)}')
    path.write_text(text.replace(old, new, 1), encoding='utf-8')
    print(f'compiler-opt: patched {path.name} ({label})')


# 0. Disable UBSan minimal runtime in macOS profile (backport core 4e9ef64 onto pinned 13774047)
macos_cfg = core / 'profiles/os/macos-27.3-26C5035r/configs/macos.config'
macos_cfg_text = macos_cfg.read_text(encoding='utf-8')
if 'CONFIG_XNU_UBSAN_MINIMAL_RUNTIME' not in macos_cfg_text:
    macos_cfg.write_text(macos_cfg_text.rstrip('\n') + '\nCONFIG_XNU_UBSAN_MINIMAL_RUNTIME="DEBUG"\n', encoding='utf-8')
    print('compiler-opt: enabled CONFIG_XNU_UBSAN_MINIMAL_RUNTIME="DEBUG" in macos.config')

# 1. XNU core hot objects -> -O2 + UBSAN_MINIMAL_RUNTIME plumbing (keeps rest of XNU at -Os for __TEXT budget)
xnu_build = core / 'scripts/build-xnu-4k-baseline.sh'
if 'XNU_UBSAN_MINIMAL_RUNTIME' not in xnu_build.read_text(encoding='utf-8'):
    replace_once_text(
        xnu_build,
        '  BUILD_LTO=0 BOUND_CHECKS=0 BUILD_WERROR="${XNU_BUILD_WERROR:-0}" MAKEJOBS=-j"${JOBS:-4}" \\',
        '  BUILD_LTO=0 BOUND_CHECKS=0 ${XNU_UBSAN_MINIMAL_RUNTIME:+UBSAN_MINIMAL_RUNTIME="$XNU_UBSAN_MINIMAL_RUNTIME"} BUILD_WERROR="${XNU_BUILD_WERROR:-0}" MAKEJOBS=-j"${JOBS:-4}" \\',
        'UBSAN_MINIMAL_RUNTIME passthrough',
    )
replace_once_text(
    xnu_build,
    'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE")',
    'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2")',
    'ubc_subr.o -O2',
)
replace_once_text(
    xnu_build,
    'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE")',
    'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2")',
    'zalloc.o -O2',
)
replace_once_text(
    xnu_build,
    '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a")',
    '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2")',
    'copyio.o -O2',
)
replace_once_text(
    xnu_build,
    'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"',
    'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"\n'
    'for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do\n'
    '  EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
    'done',
    'vm_fault/pmap/sched_prim/ipc_kmsg -O2',
)

# 2. corecrypto (pure-C SHA256/AES/ChaCha20) -> -O3 + optional SM8550 mtune (no FP/NEON)
replace_once_text(
    core / 'scripts/build-corecrypto-14.py',
    "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O2',\n"
    "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',",
    "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O3',\n"
    "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
    "           *([__import__('os').environ['SHENG_MTUNE_FLAG']] if __import__('os').environ.get('SHENG_MTUNE_FLAG') else []),",
    'corecrypto -O3 + mtune',
)

# 3. libpthread-kernel -> -O3 + optional SM8550 mtune (no FP/NEON, keeps ABI macros intact)
replace_once_text(
    core / 'scripts/build-libpthread-kernel.py',
    "                   '-std=gnu11', '-fblocks', '-O2', '-mno-implicit-float',",
    "                   '-std=gnu11', '-fblocks', '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
    "                   *([os.environ['SHENG_MTUNE_FLAG']] if os.environ.get('SHENG_MTUNE_FLAG') else []),",
    'libpthread-kernel -O3 + mtune',
)

# 4. ShengUfs / RamBlock / VerifiedRoot (vroot SHA256 + block I/O) -> -O3 (no FP/NEON)
replace_once_text(
    core / 'scripts/build-sheng-source-storage.py',
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']",
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
    "             '-O3', '-fno-vectorize', '-fno-slp-vectorize']",
    'sheng-source-storage -O3',
)

# 5. NativeAdrenoAccelerator (GPU submit hotpath) -> -O3 (no FP/NEON)
replace_once_text(
    core / 'scripts/build-adreno740-accelerator.py',
    "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
    "        '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
    "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
    'adreno740-accelerator -O3',
)

# Stage-2: compiler/linker optimizations (ThinLTO, -mno-outline-atomics, order file, cold -Oz, etc.)
import importlib.util

_stage2_path = Path(__file__).resolve().parent / 'compiler-opt' / 'apply_stage2_compiler_opts.py'
_stage2_spec = importlib.util.spec_from_file_location('apply_stage2_compiler_opts', _stage2_path)
if _stage2_spec is None or _stage2_spec.loader is None:
    raise SystemExit(f'Unable to load Stage-2 module: {_stage2_path}')
_stage2 = importlib.util.module_from_spec(_stage2_spec)
_stage2_spec.loader.exec_module(_stage2)
_stage2.apply(core=core, device=device, ci_root=Path(__file__).resolve().parent)

# 6. Core 46e7331 (GopFramebuffer 2bb3503 + Adreno740 fabdf17) symbol shims on pinned device 4727ca48
legacy_disp_json = device / 'scripts/legacy-display-26C5035r.json'
if legacy_disp_json.is_file():
    disp_map = json.loads(legacy_disp_json.read_text(encoding='utf-8'))
    bindings = disp_map.get('bindings')
    if isinstance(bindings, dict) and '_native_legacy_relbufinfo_notify_dispatch' not in bindings:
        bindings['_native_legacy_relbufinfo_notify_dispatch'] = '0xfffffe000ac2e780'
        legacy_disp_json.write_text(json.dumps(disp_map, indent=2) + '\n', encoding='utf-8')
        print('core-46e7331-compat: added _native_legacy_relbufinfo_notify_dispatch to legacy-display-26C5035r.json bindings')

bootlog_c = device / 'package/BootLog.c'
if bootlog_c.is_file():
    bl_text = bootlog_c.read_text(encoding='utf-8')
    if 'sheng_sched_note_gpu_client_thread' not in bl_text:
        bootlog_c.write_text(
            bl_text.rstrip('\n') + '\n\n__attribute__((weak)) void sheng_sched_note_gpu_client_thread(void) {}\n',
            encoding='utf-8',
        )
        print('core-46e7331-compat: added weak sheng_sched_note_gpu_client_thread stub to BootLog.c')
