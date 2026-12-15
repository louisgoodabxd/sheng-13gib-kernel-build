#!/usr/bin/env python3
"""Stage-2 compiler/linker optimizations for UniXNU / UniXNU-sheng.

This module runs after the Stage-1 replacements in ``prepare.py`` (or directly
on the pinned upstream trees for isolated testing). Every transform is
idempotent, checks its exact anchor, and validates generated Python/shell
syntax before writing.

Environment gates and safe defaults:
  SHENG_XNU_HOT_O2=1           hot XNU .o -O2 promotion (default 1)
  SHENG_COLD_OZ_MOUTLINE=1     cold kdp/dtrace/panic/debug .o -> -Oz -moutline (default 1)
  SHENG_ENABLE_ORDER_FILE=1    Apple ld64 -Wl,-order_file,<abs path> (default 1)
  SHENG_CORECRYPTO_THINLTO=1   archive-scoped ThinLTO for corecrypto (default 1)
  SHENG_VROOT_SHRINK_OZ=1      VerifiedRoot storage objects -> -Oz -moutline (default 1)
  SHENG_ATH12K_STRIP_DEBUG=0   strip CONFIG_ATH12K_DEBUG (default 0; see note below)
  SHENG_MNO_OUTLINE_ATOMICS=1  add -mno-outline-atomics where safe (default 1)

Ath12kWifi note (verified against submodule 61c3fac122ccfdc54c4adc70eae93c545918928c
and upstream ath12k debug.h): stripping CONFIG_ATH12K_DEBUG is NOT compile-safe
by default.  Without it, upstream debug.h defines static inline __ath12k_dbg /
ath12k_dbg_dump, which conflict with the externally linked definitions in
src/nw_debug.c.  The gate therefore defaults to 0 (keep the define).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


class PatchError(RuntimeError):
    """Raised when an expected exact anchor is missing or ambiguous."""


def _replace_exact(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise PatchError(f"{label}: expected exactly 1 anchor, found {count}")
    return text.replace(old, new, 1)


def _patch(text: str, marker: str, pairs: list[tuple[str, str]], label: str) -> tuple[str, bool]:
    """Apply the first matching (old, new) pair unless marker is already present."""
    if marker and marker in text:
        return text, False
    for old, new in pairs:
        count = text.count(old)
        if count > 1:
            raise PatchError(f"{label}: anchor occurred {count} times")
        if count == 1:
            return text.replace(old, new, 1), True
    counts = ", ".join(str(text.count(old)) for old, _ in pairs)
    raise PatchError(f"{label}: no unique anchor found (variant counts: {counts})")


def _order_expr(core: Path, ci_root: Path) -> str:
    """Return the absolute POSIX path to the order file (core kept for API symmetry)."""
    return (ci_root / "compiler-opt" / "kernel.order").resolve().as_posix()


# ---------------------------------------------------------------------------
# corecrypto: archive-scoped ThinLTO
# ---------------------------------------------------------------------------

def patch_corecrypto(text: str) -> tuple[str, bool]:
    changed = False

    text, did = _patch(
        text,
        "\nimport os\n",
        [(
            "import json\nfrom pathlib import Path\n",
            "import json\nimport os\nfrom pathlib import Path\n",
        )],
        "corecrypto: import os",
    )
    changed |= did

    text, did = _patch(
        text,
        "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object",
        [(
            "from kernel_target import TRIPLE, check_object\n",
            "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object\n",
        )],
        "corecrypto: import ARCH/IOS_VERSION",
    )
    changed |= did

    text, did = _patch(
        text,
        "thin_lto = os.environ.get('SHENG_CORECRYPTO_THINLTO'",
        [(
            "args = parser.parse_args()\n",
            "args = parser.parse_args()\n"
            "thin_lto = os.environ.get('SHENG_CORECRYPTO_THINLTO', '1') != '0'\n",
        )],
        "corecrypto: thin_lto gate",
    )
    changed |= did

    text, did = _patch(
        text,
        "'-flto=thin'",
        [(
            "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n",
            "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
            "           *(['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []),\n"
            "           *(['-flto=thin'] if thin_lto else []),\n",
        )],
        "corecrypto: clang -flto=thin / -mno-outline-atomics",
    )
    changed |= did

    text, did = _patch(
        text,
        "ThreadPoolExecutor(max_workers=max(4, os.cpu_count() or 4))",
        [(
            "with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:\n",
            "with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, os.cpu_count() or 4)) as executor:\n",
        )],
        "corecrypto: dynamic ThreadPoolExecutor workers",
    )
    changed |= did

    old_archive = (
        "for result in results:\n"
        "    check_object((object_dir / result['object']).read_bytes(), result['object'])\n"
        "archive = OUT / f'libcorecrypto_kernel_noasm{variant}.a'\n"
        "archive.unlink(missing_ok=True)\n"
        "subprocess.run(['xcrun', 'ar', 'rcs', archive, *[object_dir / result['object'] for result in results]], check=True)\n"
    )
    new_archive = (
        "archive = OUT / f'libcorecrypto_kernel_noasm{variant}.a'\n"
        "archive.unlink(missing_ok=True)\n"
        "if thin_lto:\n"
        "    collapsed = object_dir / 'corecrypto_thinlto.o'\n"
        "    collapsed.unlink(missing_ok=True)\n"
        "    subprocess.run(['xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION,\n"
        "                    '-o', collapsed, *[object_dir / result['object'] for result in results]], check=True)\n"
        "    check_object(collapsed.read_bytes(), collapsed.name)\n"
        "    subprocess.run(['xcrun', 'ar', 'rcs', archive, collapsed], check=True)\n"
        "else:\n"
        "    for result in results:\n"
        "        check_object((object_dir / result['object']).read_bytes(), result['object'])\n"
        "    subprocess.run(['xcrun', 'ar', 'rcs', archive, *[object_dir / result['object'] for result in results]], check=True)\n"
    )
    text, did = _patch(
        text,
        "corecrypto_thinlto.o",
        [(old_archive, new_archive)],
        "corecrypto: ld -r ThinLTO collapse",
    )
    changed |= did

    return text, changed


# ---------------------------------------------------------------------------
# XNU build script
# ---------------------------------------------------------------------------

HOT_VM_OBJECTS = (
    "vm_fault.o vm_map.o vm_object.o vm_pageout.o vm_compressor.o vm_resident.o"
)
HOT_OBJECTS = (
    "pmap.o sched_prim.o ipc_kmsg.o vfs_subr.o vfs_cache.o vfs_vnops.o "
    "ipc_mqueue.o ipc_right.o locks_arm.o sleh.o thread_act.o turnstile.o "
    "mach_msg.o ipc_port.o syscall_subr.o"
)
COLD_OBJECTS = (
    "kdp.o kdp_machdep.o kdp_udp.o kdp_core.o dtrace.o debug.o kern_debug.o"
)


def patch_xnu(text: str, order_expr: str) -> tuple[str, bool]:
    changed = False

    # Stage-1 compatible hot object promotions (no-op if prepare.py already ran).
    text, did = _patch(
        text,
        "ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2",
        [(
            'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE")\n',
            'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2")\n',
        )],
        "xnu: ubc_subr.o -O2",
    )
    changed |= did

    text, did = _patch(
        text,
        "zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2",
        [(
            'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE")\n',
            'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2")\n',
        )],
        "xnu: zalloc.o -O2",
    )
    changed |= did

    text, did = _patch(
        text,
        "copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2",
        [(
            '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a")\n',
            '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n',
        )],
        "xnu: copyio.o -O2",
    )
    changed |= did

    # pcb.o already carries -march=armv8.1-a: preserve it and merge -O2.
    old_pcb = '  EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n'
    new_pcb = (
        '  if [ "${SHENG_XNU_HOT_O2:-1}" = "1" ]; then\n'
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n'
        "  else\n"
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n'
        "  fi\n"
    )
    text, did = _patch(
        text,
        "pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2",
        [(old_pcb, new_pcb)],
        "xnu: pcb.o merged -O2",
    )
    changed |= did

    hot_cold_block = (
        "# Stage-2: hot VM objects -> preserve XNU's -DVM_UNSAFE_TYPES + -O2\n"
        'if [ "${SHENG_XNU_HOT_O2:-1}" = "1" ]; then\n'
        "  for _hot_vm_obj in "
        + HOT_VM_OBJECTS.replace(" vm_compressor", " \\\n      vm_compressor")
        + "; do\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_vm_obj}_CFLAGS_ADD=-DVM_UNSAFE_TYPES -O2")\n'
        "  done\n"
        "# Stage-2: other collision-free hot XNU objects -> -O2\n"
        "  for _hot_obj in "
        + HOT_OBJECTS.replace(" ipc_right", " \\\n      ipc_right").replace(
            " turnstile", " \\\n      turnstile"
        )
        + "; do\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
        "  done\n"
        "fi\n"
        "# Stage-2: cold diagnostic/KDP/panic/dtrace objects -> -Oz -moutline (reclaim __TEXT_EXEC)\n"
        'if [ "${SHENG_COLD_OZ_MOUTLINE:-1}" = "1" ]; then\n'
        "  for _cold_obj in " + COLD_OBJECTS + "; do\n"
        '    EXTRA_MAKE_ARGS+=("${_cold_obj}_CFLAGS_ADD=-Oz -moutline")\n'
        "  done\n"
        "fi\n"
    )
    old_stage1_loop = (
        "for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do\n"
        '  EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
        "done\n"
    )
    boot_line = 'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"\n'
    text, did = _patch(
        text,
        "_hot_vm_obj",
        [
            (old_stage1_loop, hot_cold_block),
            (boot_line, boot_line + hot_cold_block),
        ],
        "xnu: expanded hot -O2 + cold -Oz -moutline",
    )
    changed |= did

    if "SHENG_ENABLE_ORDER_FILE" not in text:
        old_linker = '  DEPLOYMENT_LINKER_FLAGS="-Wl,-ios_version_min,$IOS_VERSION" \\\n'
        new_linker = (
            '  DEPLOYMENT_LINKER_FLAGS="-Wl,-ios_version_min,$IOS_VERSION'
            '${SHENG_ORDER_FLAGS:+ $SHENG_ORDER_FLAGS}" \\\n'
        )
        order_block = (
            'if [ "${SHENG_ENABLE_ORDER_FILE:-1}" = "1" ] && [ -f "' + order_expr + '" ]; then\n'
            '  SHENG_ORDER_FLAGS="-Wl,-order_file,' + order_expr + '"\n'
            "else\n"
            '  SHENG_ORDER_FLAGS=""\n'
            "fi\n"
        )
        text = _replace_exact(text, boot_line, boot_line + order_block, "xnu: order_file shell gate")
        text = _replace_exact(text, old_linker, new_linker, "xnu: order_file linker flag")
        changed = True

    return text, changed


# ---------------------------------------------------------------------------
# libpthread / source-storage / adreno740: -mno-outline-atomics
# ---------------------------------------------------------------------------

def patch_libpthread(text: str) -> tuple[str, bool]:
    old = "                   '-Wno-deprecated-declarations', '-c', str(source), '-o', str(destination)]\n"
    new = (
        "                   '-Wno-deprecated-declarations',\n"
        "                   *(['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []),\n"
        "                   '-c', str(source), '-o', str(destination)]\n"
    )
    return _patch(text, "SHENG_MNO_OUTLINE_ATOMICS", [(old, new)], "libpthread-kernel: -mno-outline-atomics")


def patch_source_storage(text: str) -> tuple[str, bool]:
    if "SHENG_VROOT_SHRINK_OZ" in text:
        return text, False
    raw_flags = (
        "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
        "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']\n"
    )
    staged_flags = (
        "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
        "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
        "             '-O3', '-fno-vectorize', '-fno-slp-vectorize']\n"
    )
    new_flags = (
        "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
        "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
        "             '-fno-vectorize', '-fno-slp-vectorize']\n"
        "    if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
        "        flags.append('-mno-outline-atomics')\n"
    )
    old_loop = (
        "    for source in sources:\n"
        "        record = (bsd if source.name in bsd_sources else c) if source.suffix == '.c' else cpp\n"
        "        output = out / (source.stem + '.o')\n"
        "        command = build.compile_command(record, source, output, includes, flags)\n"
    )
    new_loop = (
        "    for source in sources:\n"
        "        record = (bsd if source.name in bsd_sources else c) if source.suffix == '.c' else cpp\n"
        "        output = out / (source.stem + '.o')\n"
        "        if os.environ.get('SHENG_VROOT_SHRINK_OZ', '1') != '0' and 'VerifiedRoot' in str(source):\n"
        "            source_opt = ['-Oz', '-moutline']\n"
        "        else:\n"
        "            source_opt = ['-O3']\n"
        "        command = build.compile_command(record, source, output, includes, [*flags, *source_opt])\n"
    )

    replaced_flags = False
    for old in (staged_flags, raw_flags):
        count = text.count(old)
        if count > 1:
            raise PatchError(f"sheng-source-storage flags: anchor occurred {count} times")
        if count == 1:
            text = text.replace(old, new_flags, 1)
            replaced_flags = True
            break
    if not replaced_flags:
        raise PatchError("sheng-source-storage flags: no unique raw/Stage-1 anchor found")
    if text.count(old_loop) != 1:
        raise PatchError(
            f"sheng-source-storage compile loop: expected 1 anchor, found {text.count(old_loop)}"
        )
    text = text.replace(old_loop, new_loop, 1)
    return text, True


def patch_adreno(text: str) -> tuple[str, bool]:
    old = "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]\n"
    new = old + (
        "if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
        "    cmd.append('-mno-outline-atomics')\n"
    )
    return _patch(text, "SHENG_MNO_OUTLINE_ATOMICS", [(old, new)], "adreno740-accelerator: -mno-outline-atomics")


# ---------------------------------------------------------------------------
# Ath12k Wi-Fi build script
# ---------------------------------------------------------------------------

def patch_ath12k(text: str) -> tuple[str, bool]:
    changed = False

    text, did = _patch(
        text,
        "import hashlib, json, os, shlex",
        [(
            "import hashlib, json, shlex, shutil, subprocess, sys\n",
            "import hashlib, json, os, shlex, shutil, subprocess, sys\n",
        )],
        "ath12k: import os",
    )
    changed |= did

    old_debug = "         '-DCONFIG_ATH12K_DEBUG', '-DCONFIG_CFG80211=1', '-DCONFIG_MAC80211=1',\n"
    new_debug = (
        "         # Default 0: upstream debug.h maps __ath12k_dbg to static inline without\n"
        "         # CONFIG_ATH12K_DEBUG, conflicting with src/nw_debug.c external definitions.\n"
        "         *(['-DCONFIG_ATH12K_DEBUG'] if os.environ.get('SHENG_ATH12K_STRIP_DEBUG', '0') != '1' else []),\n"
        "         '-DCONFIG_CFG80211=1', '-DCONFIG_MAC80211=1',\n"
    )
    text, did = _patch(
        text,
        "SHENG_ATH12K_STRIP_DEBUG",
        [(old_debug, new_debug)],
        "ath12k: CONFIG_ATH12K_DEBUG gate",
    )
    changed |= did

    old_flags = "flags += ['-I', str(module / 'out')]\n"
    new_flags = (
        old_flags
        + "flags += ['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []\n"
        "if os.environ.get('SHENG_MTUNE_FLAG'):\n"
        "    flags.append(os.environ['SHENG_MTUNE_FLAG'])\n"
    )
    text, did = _patch(
        text,
        "SHENG_MNO_OUTLINE_ATOMICS",
        [(old_flags, new_flags)],
        "ath12k: -mno-outline-atomics + SHENG_MTUNE_FLAG",
    )
    changed |= did

    return text, changed


# ---------------------------------------------------------------------------
# Validation and Stage-1 compatibility simulation
# ---------------------------------------------------------------------------

EXPECTED_MARKERS = {
    "scripts/build-corecrypto-14.py": [
        "SHENG_CORECRYPTO_THINLTO",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "ARCH, IOS_VERSION, TRIPLE, check_object",
        "max(4, os.cpu_count() or 4)",
        "'-flto=thin'",
        "'ld', '-r'",
        "corecrypto_thinlto.o",
    ],
    "scripts/build-xnu-4k-baseline.sh": [
        "SHENG_XNU_HOT_O2",
        "SHENG_COLD_OZ_MOUTLINE",
        "SHENG_ENABLE_ORDER_FILE",
        "SHENG_ORDER_FLAGS",
        "-Wl,-order_file,",
        "pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2",
        "_hot_vm_obj",
        "_hot_obj",
        "_cold_obj",
        "-DVM_UNSAFE_TYPES -O2",
        "vm_resident.o",
        "mach_msg.o",
        "ipc_port.o",
        "syscall_subr.o",
        "kdp.o",
    ],
    "scripts/build-libpthread-kernel.py": ["SHENG_MNO_OUTLINE_ATOMICS", "-mno-outline-atomics"],
    "scripts/build-sheng-source-storage.py": [
        "SHENG_MNO_OUTLINE_ATOMICS",
        "-mno-outline-atomics",
        "SHENG_VROOT_SHRINK_OZ",
        "source_opt = ['-Oz', '-moutline']",
        "source_opt = ['-O3']",
        "'VerifiedRoot' in str(source)",
        "[*flags, *source_opt]",
    ],
    "scripts/build-adreno740-accelerator.py": ["SHENG_MNO_OUTLINE_ATOMICS", "-mno-outline-atomics"],
    "scripts/build-ath12k-wifi.py": [
        "SHENG_ATH12K_STRIP_DEBUG",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "SHENG_MTUNE_FLAG",
        "-mno-outline-atomics",
        "-DCONFIG_ATH12K_DEBUG",
    ],
}


def _validate_syntax(name: str, text: str) -> None:
    if name.endswith(".py"):
        compile(text, name, "exec")
    elif name.endswith(".sh"):
        bash = shutil.which("bash")
        if bash:
            result = subprocess.run(
                [bash, "-n"], input=text, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            )
            if result.returncode != 0:
                raise PatchError(f"{name}: bash -n failed:\n{result.stdout}")


def _verify_output(name: str, text: str) -> None:
    for marker in EXPECTED_MARKERS.get(name, []):
        if marker not in text:
            raise PatchError(f"{name}: missing expected marker {marker!r}")
    if name == "scripts/build-corecrypto-14.py":
        ld_lines = [line for line in text.splitlines() if "'xcrun', 'ld'" in line]
        if len(ld_lines) != 1:
            raise PatchError("corecrypto: expected exactly one xcrun ld collapse line")
        if "-flto=thin" in ld_lines[0]:
            raise PatchError("corecrypto: -flto=thin must not be passed to xcrun ld")
        if "'-platform_version', 'ios', IOS_VERSION, IOS_VERSION" not in ld_lines[0]:
            raise PatchError("corecrypto: ld -r platform_version tuple missing")
    if name == "scripts/build-xnu-4k-baseline.sh":
        if "for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do" in text:
            raise PatchError("xnu: old 4-object Stage-1 loop still present")
        if "panic_dialog.o" in text:
            raise PatchError("xnu: nonexistent panic_dialog.o must not be referenced")
        if text.count("for _hot_vm_obj in ") != 1 or text.count("for _hot_obj in ") != 1:
            raise PatchError("xnu: expected exactly one VM hot loop and one non-VM hot loop")
    if name == "scripts/build-sheng-source-storage.py":
        flags_start = text.find("    flags = [")
        flags_end = text.find("]", flags_start)
        if flags_start < 0 or flags_end < 0:
            raise PatchError("sheng-source-storage: flags declaration not found")
        flags_block = text[flags_start:flags_end]
        if "-O3" in flags_block:
            raise PatchError("sheng-source-storage: global flags must not contain -O3")
        for required in ("-fno-vectorize", "-fno-slp-vectorize"):
            if required not in flags_block:
                raise PatchError(f"sheng-source-storage: global flags missing {required}")
    if name == "scripts/build-ath12k-wifi.py":
        if "SHENG_ATH12K_STRIP_DEBUG', '0'" not in text:
            raise PatchError("ath12k: strip-debug gate must default to 0")


def _simulate_prepare_stage1(texts: dict[str, str]) -> dict[str, str]:
    """Apply the Stage-1 prepare.py replacements in memory (for compatibility checks)."""
    out = dict(texts)

    t = out["scripts/build-xnu-4k-baseline.sh"]
    t = _replace_exact(
        t,
        '  BUILD_LTO=0 BOUND_CHECKS=0 BUILD_WERROR="${XNU_BUILD_WERROR:-0}" MAKEJOBS=-j"${JOBS:-4}" \\\n',
        '  BUILD_LTO=0 BOUND_CHECKS=0 ${XNU_UBSAN_MINIMAL_RUNTIME:+UBSAN_MINIMAL_RUNTIME="$XNU_UBSAN_MINIMAL_RUNTIME"} '
        'BUILD_WERROR="${XNU_BUILD_WERROR:-0}" MAKEJOBS=-j"${JOBS:-4}" \\\n',
        "stage1 xnu UBSAN line",
    )
    t = _replace_exact(
        t,
        'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE")\n',
        'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2")\n',
        "stage1 xnu ubc_subr -O2",
    )
    t = _replace_exact(
        t,
        'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE")\n',
        'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2")\n',
        "stage1 xnu zalloc -O2",
    )
    t = _replace_exact(
        t,
        '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a")\n',
        '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n',
        "stage1 xnu copyio -O2",
    )
    t = _replace_exact(
        t,
        'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"',
        'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"\n'
        "for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do\n"
        '  EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
        "done",
        "stage1 xnu hot loop",
    )
    out["scripts/build-xnu-4k-baseline.sh"] = t

    t = out["scripts/build-corecrypto-14.py"]
    t = _replace_exact(
        t,
        "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O2',\n"
        "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',",
        "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O3',\n"
        "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
        "           *([__import__('os').environ['SHENG_MTUNE_FLAG']] if __import__('os').environ.get('SHENG_MTUNE_FLAG') else []),",
        "stage1 corecrypto -O3 + mtune",
    )
    out["scripts/build-corecrypto-14.py"] = t

    t = out["scripts/build-libpthread-kernel.py"]
    t = _replace_exact(
        t,
        "                   '-std=gnu11', '-fblocks', '-O2', '-mno-implicit-float',",
        "                   '-std=gnu11', '-fblocks', '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
        "                   *([os.environ['SHENG_MTUNE_FLAG']] if os.environ.get('SHENG_MTUNE_FLAG') else []),",
        "stage1 libpthread -O3 + mtune",
    )
    out["scripts/build-libpthread-kernel.py"] = t

    t = out["scripts/build-sheng-source-storage.py"]
    t = _replace_exact(
        t,
        "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
        "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']",
        "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
        "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
        "             '-O3', '-fno-vectorize', '-fno-slp-vectorize']",
        "stage1 source-storage -O3",
    )
    out["scripts/build-sheng-source-storage.py"] = t

    t = out["scripts/build-adreno740-accelerator.py"]
    t = _replace_exact(
        t,
        "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
        "        '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
        "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
        "stage1 adreno740 -O3",
    )
    out["scripts/build-adreno740-accelerator.py"] = t

    return out


def _patch_files(core: Path, device: Path, order_expr: str) -> list[tuple[str, Path, object]]:
    return [
        ("scripts/build-corecrypto-14.py", core / "scripts/build-corecrypto-14.py", patch_corecrypto),
        (
            "scripts/build-xnu-4k-baseline.sh",
            core / "scripts/build-xnu-4k-baseline.sh",
            lambda text: patch_xnu(text, order_expr),
        ),
        (
            "scripts/build-libpthread-kernel.py",
            core / "scripts/build-libpthread-kernel.py",
            patch_libpthread,
        ),
        (
            "scripts/build-sheng-source-storage.py",
            core / "scripts/build-sheng-source-storage.py",
            patch_source_storage,
        ),
        (
            "scripts/build-adreno740-accelerator.py",
            core / "scripts/build-adreno740-accelerator.py",
            patch_adreno,
        ),
        ("scripts/build-ath12k-wifi.py", device / "scripts/build-ath12k-wifi.py", patch_ath12k),
    ]


def apply(core: Path, device: Path, ci_root: Path) -> None:
    core, device, ci_root = Path(core), Path(device), Path(ci_root)
    order_path = (ci_root / "compiler-opt" / "kernel.order").resolve()
    if not order_path.is_file():
        raise PatchError(f"missing order file: {order_path}")
    order_expr = _order_expr(core, ci_root)

    for name, path, transform in _patch_files(core, device, order_expr):
        if not path.is_file():
            raise PatchError(f"missing target file: {path}")
        original = path.read_bytes().decode("utf-8")
        updated, changed = transform(original)
        _validate_syntax(name, updated)
        _verify_output(name, updated)
        if not changed or updated == original:
            print(f"unchanged: {path}")
            continue
        path.write_bytes(updated.encode("utf-8"))
        print(f"patched: {path}")


def _validate_order_file(ci_root: Path) -> int:
    order_path = (ci_root / "compiler-opt" / "kernel.order").resolve()
    if not order_path.is_file():
        raise PatchError(f"missing order file: {order_path}")
    lines = order_path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise PatchError("kernel.order is empty")
    seen = set()
    for number, line in enumerate(lines, 1):
        if not line.startswith("_") or any(ch.isspace() for ch in line):
            raise PatchError(f"kernel.order:{number}: malformed symbol {line!r}")
        if line in seen:
            raise PatchError(f"kernel.order:{number}: duplicate symbol {line!r}")
        seen.add(line)
    return len(lines)


def check_only(core: Path, device: Path, ci_root: Path) -> None:
    core, device, ci_root = Path(core), Path(device), Path(ci_root)
    order_lines = _validate_order_file(ci_root)
    order_expr = _order_expr(core, ci_root)
    texts: dict[str, str] = {}
    paths: dict[str, Path] = {}
    for name, path, _ in _patch_files(core, device, order_expr):
        if not path.is_file():
            raise PatchError(f"missing target file: {path}")
        texts[name] = path.read_bytes().decode("utf-8")
        paths[name] = path

    # 1) Transform raw pinned inputs in memory.
    for name, _, transform in _patch_files(core, device, order_expr):
        updated, _ = transform(texts[name])
        _validate_syntax(name, updated)
        _verify_output(name, updated)
        print(f"check-only raw ok: {name}")

    # 2) Simulate prepare.py Stage-1 edits in memory, then transform again.
    try:
        staged = _simulate_prepare_stage1(texts)
    except PatchError as exc:
        print(f"check-only stage1 simulation skipped (not raw pinned files?): {exc}")
    else:
        for name, _, transform in _patch_files(core, device, order_expr):
            updated, _ = transform(staged[name])
            _validate_syntax(name, updated)
            _verify_output(name, updated)
            if name == "scripts/build-xnu-4k-baseline.sh":
                if updated.count("for _hot_vm_obj in ") != 1:
                    raise PatchError("xnu: VM hot loop duplicated on Stage-1 prepared tree")
                if updated.count("for _hot_obj in ") != 1:
                    raise PatchError("xnu: hot loop duplicated on Stage-1 prepared tree")
                if updated.count("for _cold_obj in ") != 1:
                    raise PatchError("xnu: cold loop duplicated on Stage-1 prepared tree")
                if updated.count("if [ \"${SHENG_ENABLE_ORDER_FILE:-1}\"") != 1:
                    raise PatchError("xnu: order gate duplicated on Stage-1 prepared tree")
            if name == "scripts/build-sheng-source-storage.py":
                if "SHENG_VROOT_SHRINK_OZ" not in updated:
                    raise PatchError("sheng-source-storage: Stage-1 compatible output missing shrink gate")
            if name == "scripts/build-corecrypto-14.py":
                for required in ("-O3", "-flto=thin", "-mno-outline-atomics"):
                    if required not in updated:
                        raise PatchError(f"corecrypto: Stage-1 compatible output missing {required}")
            print(f"check-only stage1-compat ok: {name}")

    print(f"check-only OK: kernel.order={order_lines} symbols, order={order_expr}, files={len(texts)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, help="path to UniXNU core repo (13774047 or prepared copy)")
    parser.add_argument("--device", required=True, help="path to UniXNU-sheng device repo (4727ca48 or prepared copy)")
    parser.add_argument(
        "--ci-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="CI repo root containing compiler-opt/kernel.order (default: parent of compiler-opt)",
    )
    parser.add_argument("--check-only", action="store_true", help="verify anchors and syntax without writing")
    args = parser.parse_args(argv)

    core, device, ci_root = Path(args.core), Path(args.device), Path(args.ci_root)
    try:
        if args.check_only:
            check_only(core, device, ci_root)
        else:
            apply(core, device, ci_root)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
