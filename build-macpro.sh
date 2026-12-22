#!/usr/bin/env bash
set -euo pipefail

# Standalone macOS 27.3 (26C5035r) native 16 KiB kernel build for sheng on Mac Pro:
#   UniXNU @ 484b8a6 + UniXNU-sheng @ 2b4662b
#   + tablet identity (macos GPT label, owner Data UUID, owner root-policies.bin d2981800)
#   + gpu-uv-70a7880.patch (boot-arg-gated guv=0..5)
#   + UniXNU-sheng PR #283 (110719f: xHCI interrupter bindings + kern.unixnu_usb_diag)
#   + UniXNU-sheng feat/ext-dp-ubwc (cc0e1a3: DPU 9.0 UBWC 4.0 DP out + AltMode PAN + SET_UOR)
#   + QcomDwc3 PR #5 (6e01157: host enumeration, IR1/2 poll, PHY reset, U3-suspend block, UCSI recovery)
#   + safe -O2 hotpath optimizations (XNU hot objs, storage, GPU submit)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="${WORK_DIR:-$HOME/unixnu-sheng-stack-build}"
DEVICE_REF="${DEVICE_REF:-2b4662bca3615c412d73f565cc78d0d57639986e}"
CORE_REF="${CORE_REF:-484b8a6c688ff05271750ee98a81ebfb4a422453}"
POLICY_MODE="${POLICY_MODE:-owner}"

# Prefer Homebrew bison and Cargo on PATH; keep Homebrew llvm/lld OFF PATH so Apple Clang builds XNU.
[ -d "$HOME/.cargo/bin" ] && export PATH="$HOME/.cargo/bin:$PATH"
if command -v brew >/dev/null 2>&1; then
  BISON_PREFIX="$(brew --prefix bison 2>/dev/null || true)"
  [ -n "$BISON_PREFIX" ] && [ -d "$BISON_PREFIX/bin" ] && export PATH="$BISON_PREFIX/bin:$PATH"
fi

echo "== 1. Toolchain preflight =="
XCODE_DEV="${DEVELOPER_DIR:-}"
if [ -z "$XCODE_DEV" ]; then
  if [ -d "/Applications/Xcode_26.6.app/Contents/Developer" ]; then
    XCODE_DEV="/Applications/Xcode_26.6.app/Contents/Developer"
  else
    LATEST_26=$(ls -d /Applications/Xcode_26.*.app 2>/dev/null | sort -V | tail -n 1 || true)
    if [ -n "$LATEST_26" ] && [ -d "$LATEST_26/Contents/Developer" ]; then
      XCODE_DEV="$LATEST_26/Contents/Developer"
    elif [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
      XCODE_DEV="/Applications/Xcode.app/Contents/Developer"
    fi
  fi
fi
[ -n "$XCODE_DEV" ] || { echo "BLOCKER: Full Xcode.app not found under /Applications" >&2; exit 2; }
export DEVELOPER_DIR="$XCODE_DEV"
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
xcrun clang --version | head -n 2
ok=1
for t in clang xcodebuild make git ninja cmake dtc fdtget fdtput aea compression_tool mformat mcopy ipsw unifdef zstd; do
  command -v "$t" >/dev/null 2>&1 || { echo "MISSING tool: $t" >&2; ok=0; }
done
[ "$ok" = 1 ] || { echo "BLOCKER: missing required build tools" >&2; exit 2; }

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

echo "== 2. Prepare clean UniXNU and UniXNU-sheng checkouts =="
if [ ! -d UniXNU/.git ]; then
  git clone https://github.com/UniXNU/UniXNU.git UniXNU
fi
if [ ! -d device/.git ]; then
  git clone https://github.com/UniXNU/UniXNU-sheng.git device
fi
git -C UniXNU fetch origin "$CORE_REF" || git -C UniXNU fetch origin
git -C UniXNU checkout --force "$CORE_REF"
git -C UniXNU submodule sync --recursive
git -C UniXNU submodule update --init --recursive
git -C UniXNU clean -fd

git -C device fetch origin "$DEVICE_REF" || git -C device fetch origin
git -C device checkout --force "$DEVICE_REF"
git -C device submodule sync --recursive
git -C device submodule update --init --recursive
git -C device clean -fd
git -C device/drivers/QcomDwc3 checkout --force 7c13943a757cd5e0234b51e13b159c858de6b57b
git -C device/drivers/QcomDwc3 clean -fd

echo "== 3. Apply tablet identity, GPU UV, PR #283, feat/ext-dp-ubwc, QcomDwc3 PR #5, and -O2 =="
BUILD_DIR="$SCRIPT_DIR" POLICY_MODE="$POLICY_MODE" python3 - <<'PY'
import hashlib, json, os, struct
from pathlib import Path

device = Path('device')
inputs = Path(os.environ['BUILD_DIR']) / 'inputs'

layout = device / 'drivers/ShengUfs/RootLayout.h'
t = layout.read_text(encoding='utf-8')
old_label = 'static const char wanted[] = "userdata";'
assert t.count(old_label) == 1, f'RootLayout.h match={t.count(old_label)}'
layout.write_text(t.replace(old_label, 'static const char wanted[] = "macos";', 1), encoding='utf-8')

cfg = device / 'configs/sheng_macos_defconfig'
ct = cfg.read_text(encoding='utf-8')
assert 'CONFIG_XNU_ARM64_16K_PAGES=y' in ct
old_uuid = 'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="79157BD4-6A8C-45D6-A0EB-11FEA89BDE46"'
new_uuid = 'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="5F328FD5-CD58-4C1B-97E3-CB2FC3075516"'
assert ct.count(old_uuid) == 1, f'defconfig UUID match={ct.count(old_uuid)}'
cfg.write_text(ct.replace(old_uuid, new_uuid, 1), encoding='utf-8')

if os.environ['POLICY_MODE'] == 'owner':
    bundle = (inputs / 'root-policies.bin').read_bytes()
    key = (inputs / 'trusted-key.bin').read_bytes()
    assert struct.unpack_from('<8sQQQ', bundle) == (b'VROOTB01', 1, 3, len(bundle))
    digest = hashlib.sha256(key).digest()
    assert len(key) == 395 and key[:8] == b'VROOTKEY'
    policies = device / 'scripts/policies/macos-27.3-26C5035r'
    for index, name in enumerate(('OS', 'SystemOS', 'App')):
        d = policies / name
        ev = d / 'verification.json'
        rec = json.loads(ev.read_text(encoding='utf-8'))
        off, sz = struct.unpack_from('<QQ', bundle, 32 + 16 * index)
        hdr = bundle[off:off + sz]
        assert sz == 544 and hdr[56:88].hex() == rec['image_sha256'] and hdr[120:152] == digest
        payload = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(hdr[:160]).digest()
        expected = b'\0\1' + b'\xff' * (384 - len(payload) - 3) + b'\0' + payload
        sig = pow(int.from_bytes(hdr[160:], 'big'), int.from_bytes(key[392:], 'big'),
                  int.from_bytes(key[8:392], 'big')).to_bytes(384, 'big')
        assert sig == expected
        (d / 'manifest.header.bin').write_bytes(hdr)
        (d / 'trusted-key.bin').write_bytes(key)
        rec['trusted_key_sha256'] = digest.hex()
        ev.write_text(json.dumps(rec, indent=2) + '\n', encoding='utf-8')
    print(f'Installed owner root-policies.bin sha256={hashlib.sha256(bundle).hexdigest()}')
PY

git -C device apply --check "$SCRIPT_DIR/gpu-uv/gpu-uv-70a7880.patch"
git -C device apply "$SCRIPT_DIR/gpu-uv/gpu-uv-70a7880.patch"
git -C device apply --check "$SCRIPT_DIR/usb/unixnu-sheng-pr283.patch"
git -C device apply "$SCRIPT_DIR/usb/unixnu-sheng-pr283.patch"
git -C device apply --check "$SCRIPT_DIR/usb/unixnu-sheng-ext-dp-ubwc.patch"
git -C device apply "$SCRIPT_DIR/usb/unixnu-sheng-ext-dp-ubwc.patch"
git -C device/drivers/QcomDwc3 apply --check "$SCRIPT_DIR/usb/qcomdwc3-pr5.patch"
git -C device/drivers/QcomDwc3 apply "$SCRIPT_DIR/usb/qcomdwc3-pr5.patch"

python3 - <<'PY'
from pathlib import Path
def rep(p, old, new, label):
    t = p.read_text(encoding='utf-8')
    assert t.count(old) == 1, f'{p}: expected 1 match for {label}, got {t.count(old)}'
    p.write_text(t.replace(old, new, 1), encoding='utf-8')
    print(f'O2-opt: patched {p} ({label})')

xnu = Path('UniXNU/scripts/build-xnu-4k-baseline.sh')
rep(xnu, 'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE")',
         'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2")', 'ubc_subr.o -O2')
rep(xnu, 'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE")',
         'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2")', 'zalloc.o -O2')
rep(xnu, '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a")',
         '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2")', 'copyio.o -O2')
rep(xnu, 'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"',
         'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"\n'
         'for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do\n'
         '  EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
         'done', 'vm_fault/pmap/sched_prim/ipc_kmsg -O2')
rep(Path('UniXNU/scripts/build-sheng-source-storage.py'),
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']",
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
    "             '-O2', '-fno-vectorize', '-fno-slp-vectorize']", 'sheng-source-storage -O2')
rep(Path('UniXNU/scripts/build-adreno740-accelerator.py'),
    "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
    "        '-O2', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
    "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]", 'adreno740-accelerator -O2')
PY

echo "== 4. Mandatory completeness gate =="
python3 - <<'PY'
from pathlib import Path
checks = [
    (Path('device/drivers/ShengUfs/RootLayout.h'), 'wanted[] = "macos";'),
    (Path('device/configs/sheng_macos_defconfig'), 'CONFIG_XNU_ARM64_16K_PAGES=y'),
    (Path('device/configs/sheng_macos_defconfig'), '5F328FD5-CD58-4C1B-97E3-CB2FC3075516'),
    (Path('device/package/GpuPowerProbe.cpp'), 'applyGpuUndervolt'),
    (Path('device/package/GpuPowerProbe.cpp'), 'sheng-gpu-uv'),
    (Path('device/package/GpuPowerProbe.cpp'), 'guv-l1'),
    (Path('device/scripts/usb-xhci-26C5035r.json'), 'isochronousInterrupt'),
    (Path('device/scripts/build-gop-legacy-display-27.py'), 'QCOM_DWC3_HAS_XHCI_INTR_HOOKS'),
    (Path('device/package/BootDiagExport.c'), 'qcom_dwc3_format_diag'),
    (Path('device/package/BootDiagExport.c'), 'usb-ucsi:'),
    (Path('device/drivers/QcomDwc3/QcomDwc3.cpp'), 'GCTL.DSBLCLKGTNG'),
    (Path('device/drivers/QcomDwc3/QcomDwc3.cpp'), 'usb-host-quirks'),
    (Path('device/drivers/QcomDwc3/QcomDwc3.cpp'), 'isochronousInterrupt'),
    (Path('device/drivers/QcomDwc3/QcomDwc3.cpp'), 'qcom_dwc3_format_diag'),
    (Path('device/package/ShengDp.cpp'), 'sheng_battery_pan_reenable'),
    (Path('device/package/ShengDpu9Backend.cpp'), 'native_dpu_ubwc_hbb'),
    (Path('device/package/ShengExternalDisplay.cpp'), 'native_dpu_retain_ubwc_companion'),
    (Path('device/package/ShengBattery.cpp'), 'SET_UOR'),
    (Path('device/board.toml'), 'dp=3'),
    (Path('UniXNU/scripts/build-xnu-4k-baseline.sh'), 'vm_fault.o pmap.o sched_prim.o ipc_kmsg.o'),
    (Path('UniXNU/scripts/build-sheng-source-storage.py'), "'-O2', '-fno-vectorize'"),
    (Path('UniXNU/scripts/build-adreno740-accelerator.py'), "'-O2', '-fno-vectorize'"),
]
for p, needle in checks:
    assert needle in p.read_text(encoding='utf-8'), f'GATE FAIL: missing {needle!r} in {p}'
print(f'GATE PASS: {len(checks)}/{len(checks)} checks verified')
PY

echo "== 5. Build kernel =="
cd "$WORK_DIR/UniXNU"
export UNIXNU_ROOT="$WORK_DIR/UniXNU"
export UNIXNU_IPSW_JOBS="${UNIXNU_IPSW_JOBS:-16}"
./unixnu defconfig sheng_macos_defconfig -D ../device --os macos-27
./unixnu fetch --os macos-27
python3 ../device/scripts/extract-files.py --device ../device
python3 ../device/drivers/Ath12kWifi/tools/fetch-sources.py
./unixnu build kernel --os macos-27

echo "== 6. Collect artifacts =="
ART="$WORK_DIR/artifacts"
rm -rf "$ART" && mkdir -p "$ART"
TARGET="$WORK_DIR/UniXNU/out/sheng/macos-27.3-26C5035r/sheng_macos"
K="$TARGET/kernel/kernel.macho"
cp "$K" "$ART/kernel.macho"
[ -f "$TARGET/kernel/kernel.json" ] && cp "$TARGET/kernel/kernel.json" "$ART/"
VROOT="$TARGET/tree/build/sheng-source-storage/root-policies.bin"
if [ -f "$VROOT" ]; then
  cp "$VROOT" "$ART/kernel.macho.vroot"
  [ "$POLICY_MODE" = "owner" ] && cmp "$SCRIPT_DIR/inputs/root-policies.bin" "$VROOT" && echo "PASS: vroot matches owner"
fi
(cd "$ART" && shasum -a 256 kernel.macho $( [ -f kernel.macho.vroot ] && echo kernel.macho.vroot )) | tee "$ART/SHA256SUMS.txt"
ls -lh "$ART"
