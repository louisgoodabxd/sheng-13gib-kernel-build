#!/usr/bin/env python3
"""Stage-3 compiler/linker orchestration for Sheng triple-boot kernel builds.

This module is loaded by ``prepare.py`` immediately after its Stage-1 edits and
keeps the historical public API (``PatchError``, ``apply``, ``check_only``,
``main``).  It wires the twelve build scripts to the Stage-3 sibling modules in
this directory (loaded by path, so no ``sys.path`` setup is required):

  * ``stage3_xnu_lists``   -- XNU hot ``-O3`` / cold ``-Oz -moutline`` lists
  * ``pgo_hooks``          -- default-OFF XNU PGO make-variable hook
  * ``stage3_thinlto``     -- archive-scoped ThinLTO for corecrypto/libpthread
  * ``stage3_drivers_o3``  -- driver ``-O3 -mno-outline-atomics`` transforms

The local ``patch_source_storage`` transform keeps ``build-sheng-source-storage.py``
on a global ``-fno-vectorize -fno-slp-vectorize`` baseline with no global
``-O3``: VerifiedRoot (``SHENG_VROOT_SHRINK_OZ``) and the cold storage sources
(``SHENG_COLD_STORAGE_OZ``) get ``-Oz -moutline``, while all other storage
sources get ``-O3``.

Environment gates and defaults:
  SHENG_XNU_HOT_O3=1           XNU hot objects -> -O3 (0 -> -O2 fallback)
  SHENG_COLD_OZ_MOUTLINE=1     XNU cold objects -> -Oz -moutline
  SHENG_ENABLE_ORDER_FILE=1    -Wl,-order_file,<abs path>/kernel.order
  SHENG_CORECRYPTO_THINLTO=1   corecrypto archive-scoped ThinLTO
  SHENG_LIBPTHREAD_THINLTO=1   libpthread archive-scoped ThinLTO
  SHENG_DRIVER_O3=1            driver/kernel objects -> -O3 (no vectorize)
  SHENG_IRIS_O2=1              use -O2 instead of -Os for QcomIris
  SHENG_VROOT_SHRINK_OZ=1      VerifiedRoot objects -> -Oz -moutline
  SHENG_COLD_STORAGE_OZ=1      cold storage objects -> -Oz -moutline
  SHENG_ATH12K_STRIP_DEBUG=0   keep ath12k debug symbols unless explicitly 1
  SHENG_MNO_OUTLINE_ATOMICS=1  add -mno-outline-atomics where safe
  SHENG_PGO_MODE=off           PGO hook mode: off | gen | use
  SHENG_PGO_PROFDATA=...       merged .profdata path (required for mode=use)

All transforms are pure, exact-anchor, LF-only and idempotent on raw pinned
inputs and on Stage-1 prepared inputs.
"""

from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path


_HERE = Path(__file__).resolve().parent


class PatchError(RuntimeError):
    """Raised when a Stage-3 anchor, transform or verification fails."""


def _load_sibling(module_name: str):
    path = _HERE / f"{module_name}.py"
    if not path.is_file():
        raise PatchError(f"missing sibling module: {path}")
    spec = importlib.util.spec_from_file_location(
        f"_sheng_stage3_{module_name}", path
    )
    if spec is None or spec.loader is None:
        raise PatchError(f"unable to load sibling module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


stage3_xnu_lists = _load_sibling("stage3_xnu_lists")
stage3_thinlto = _load_sibling("stage3_thinlto")
stage3_drivers_o3 = _load_sibling("stage3_drivers_o3")
pgo_hooks = _load_sibling("pgo_hooks")


XNU_SCRIPT = "scripts/build-xnu-4k-baseline.sh"
CORECRYPTO_SCRIPT = "scripts/build-corecrypto-14.py"
LIBPTHREAD_SCRIPT = "scripts/build-libpthread-kernel.py"
SOURCE_STORAGE_SCRIPT = "scripts/build-sheng-source-storage.py"
ADRENO_ACCEL_SCRIPT = "scripts/build-adreno740-accelerator.py"
ARM_DRIVER_SCRIPT = "scripts/build-arm-driver.py"
ADRENO_KITS_SCRIPT = "scripts/build-adreno740-kits.py"
GOP_DRIVER_SCRIPT = "scripts/build-gop-legacy-display-27.py"
ATH12K_SCRIPT = "scripts/build-ath12k-wifi.py"
SOURCE_DRIVERS_SCRIPT = "scripts/build-sheng-source-drivers.py"
QCA_BT_SCRIPT = "scripts/build-qca-bluetooth.py"
QCOM_IRIS_SCRIPT = "scripts/build-qcom-iris.py"

DRIVER_SCRIPTS = (
    ADRENO_ACCEL_SCRIPT,
    ARM_DRIVER_SCRIPT,
    ADRENO_KITS_SCRIPT,
    GOP_DRIVER_SCRIPT,
    ATH12K_SCRIPT,
    SOURCE_DRIVERS_SCRIPT,
    QCA_BT_SCRIPT,
    QCOM_IRIS_SCRIPT,
)

TARGETS = (
    (XNU_SCRIPT, "core"),
    (CORECRYPTO_SCRIPT, "core"),
    (LIBPTHREAD_SCRIPT, "core"),
    (SOURCE_STORAGE_SCRIPT, "core"),
    (ADRENO_ACCEL_SCRIPT, "core"),
    (ARM_DRIVER_SCRIPT, "core"),
    (ADRENO_KITS_SCRIPT, "device"),
    (GOP_DRIVER_SCRIPT, "device"),
    (ATH12K_SCRIPT, "device"),
    (SOURCE_DRIVERS_SCRIPT, "core"),
    (QCA_BT_SCRIPT, "device"),
    (QCOM_IRIS_SCRIPT, "device"),
)

COLD_STORAGE_SOURCES = (
    "BootLog.c",
    "BootLogDefaults.c",
    "BootReset.c",
    "BootProcessProbe.c",
    "BootUiTraceProbe.c",
    "BootProcessWorker.c",
    "BootWatchdogPolicy.c",
    "BootDiagExport.c",
    "BootLatencyTrace.c",
    "WifiFirmware.c",
    "BluetoothFirmware.c",
    "SourceRootPolicies.cpp",
    "SourceRootBinding.cpp",
    "RootAnchor.c",
)

_SOURCE_STORAGE_FLAGS_RAW = (
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']"
)

_SOURCE_STORAGE_FLAGS_STAGE1 = (
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
    "             '-O3', '-fno-vectorize', '-fno-slp-vectorize']"
)

_SOURCE_STORAGE_FLAGS_NEW = (
    "    flags = ['-DNATIVE_UFS_SOURCE_API=1', '-DNATIVE_VERIFIED_BLOCK=1',\n"
    "             '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1',\n"
    "             '-fno-vectorize', '-fno-slp-vectorize']\n"
    "    if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
    "        flags.append('-mno-outline-atomics')\n"
    "    if os.environ.get('SHENG_MTUNE_FLAG'):\n"
    "        flags.append(os.environ['SHENG_MTUNE_FLAG'])"
)

_SOURCE_STORAGE_LOOP_OLD = (
    "    for source in sources:\n"
    "        record = (bsd if source.name in bsd_sources else c) if source.suffix == '.c' else cpp\n"
    "        output = out / (source.stem + '.o')\n"
    "        command = build.compile_command(record, source, output, includes, flags)"
)

_SOURCE_STORAGE_LOOP_NEW = (
    "    for source in sources:\n"
    "        record = (bsd if source.name in bsd_sources else c) if source.suffix == '.c' else cpp\n"
    "        output = out / (source.stem + '.o')\n"
    "        cold_storage_sources = {"
    + ", ".join(repr(name) for name in COLD_STORAGE_SOURCES)
    + "}\n"
    "        if ((os.environ.get('SHENG_VROOT_SHRINK_OZ', '1') != '0' and 'VerifiedRoot' in str(source))\n"
    "                or (os.environ.get('SHENG_COLD_STORAGE_OZ', '1') != '0' and source.name in cold_storage_sources)):\n"
    "            source_opt = ['-Oz', '-moutline']\n"
    "        else:\n"
    "            source_opt = ['-O3']\n"
    "        command = build.compile_command(record, source, output, includes, [*flags, *source_opt])"
)


def _replace_exact(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise PatchError(f"{label}: expected exactly 1 anchor, found {count}")
    return text.replace(old, new, 1)


def _call_sibling(label: str, func, *args):
    try:
        return func(*args)
    except (RuntimeError, SyntaxError) as exc:
        raise PatchError(f"{label}: {exc}") from exc


def patch_source_storage(text: str) -> tuple[str, bool]:
    """Stage-3 fixed global flags + per-source -Oz/-O3 split for storage."""
    if "SHENG_COLD_STORAGE_OZ" in text:
        return text, False
    changed = False

    for old_flags in (_SOURCE_STORAGE_FLAGS_RAW, _SOURCE_STORAGE_FLAGS_STAGE1):
        count = text.count(old_flags)
        if count > 1:
            raise PatchError(
                f"source-storage: global flags anchor occurred {count} times"
            )
        if count == 1:
            text = text.replace(old_flags, _SOURCE_STORAGE_FLAGS_NEW, 1)
            changed = True
            break
    else:
        raise PatchError("source-storage: no unique global flags block anchor found")

    text = _replace_exact(
        text,
        _SOURCE_STORAGE_LOOP_OLD,
        _SOURCE_STORAGE_LOOP_NEW,
        "source-storage: per-source optimization loop",
    )
    return text, changed


def patch_xnu(text: str, order_expr: str) -> tuple[str, bool]:
    updated, c1 = _call_sibling(
        "xnu Stage-3", stage3_xnu_lists.patch_xnu_stage3, text, order_expr
    )
    updated, c2 = _call_sibling(
        "xnu PGO hooks", pgo_hooks.patch_xnu_pgo_hooks, updated
    )
    return updated, (c1 or c2)


def patch_corecrypto(text: str) -> tuple[str, bool]:
    return _call_sibling(
        "corecrypto ThinLTO", stage3_thinlto.patch_corecrypto, text
    )


def patch_libpthread(text: str) -> tuple[str, bool]:
    return _call_sibling(
        "libpthread ThinLTO",
        stage3_thinlto.patch_libpthread_thinlto,
        text,
    )


def patch_adreno(text: str) -> tuple[str, bool]:
    return _call_sibling(
        "adreno740-accelerator",
        stage3_drivers_o3.patch_adreno_accel,
        text,
    )


def patch_ath12k(text: str) -> tuple[str, bool]:
    return _call_sibling(
        "ath12k-wifi", stage3_drivers_o3.patch_ath12k_stage3, text
    )


def _transform(name: str, text: str, order_expr: str) -> tuple[str, bool]:
    if name == XNU_SCRIPT:
        return patch_xnu(text, order_expr)
    if name == CORECRYPTO_SCRIPT:
        return patch_corecrypto(text)
    if name == LIBPTHREAD_SCRIPT:
        return patch_libpthread(text)
    if name == SOURCE_STORAGE_SCRIPT:
        return patch_source_storage(text)
    if name == ADRENO_ACCEL_SCRIPT:
        return patch_adreno(text)
    if name == ARM_DRIVER_SCRIPT:
        return _call_sibling(
            "arm-driver", stage3_drivers_o3.patch_arm_driver, text
        )
    if name == ADRENO_KITS_SCRIPT:
        return _call_sibling(
            "adreno740-kits", stage3_drivers_o3.patch_adreno_kits, text
        )
    if name == GOP_DRIVER_SCRIPT:
        return _call_sibling(
            "gop-legacy-display-27",
            stage3_drivers_o3.patch_gop_driver_o3,
            text,
        )
    if name == ATH12K_SCRIPT:
        return patch_ath12k(text)
    if name == SOURCE_DRIVERS_SCRIPT:
        return _call_sibling(
            "sheng-source-drivers",
            stage3_drivers_o3.patch_source_drivers,
            text,
        )
    if name == QCA_BT_SCRIPT:
        return _call_sibling(
            "qca-bluetooth",
            stage3_drivers_o3.patch_qca_bluetooth,
            text,
        )
    if name == QCOM_IRIS_SCRIPT:
        return _call_sibling(
            "qcom-iris",
            stage3_drivers_o3.patch_qcom_iris,
            text,
        )
    raise PatchError(f"unknown Stage-3 target: {name}")


def _order_expr(core: Path, ci_root: Path) -> str:
    del core
    return (ci_root / "compiler-opt" / "kernel.order").resolve().as_posix()


def _validate_syntax(name: str, text: str) -> None:
    if "\r" in text:
        raise PatchError(f"{name}: CR character present (expected LF only)")
    if name.endswith(".py"):
        try:
            compile(text, name, "exec")
        except SyntaxError as exc:
            raise PatchError(f"{name}: syntax error: {exc}") from exc
    elif name.endswith(".sh"):
        bash = shutil.which("bash")
        if bash is None:
            raise PatchError(f"{name}: unable to locate bash for bash -n")
        try:
            proc = subprocess.run(
                [bash, "-n"],
                input=text.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        except OSError as exc:
            raise PatchError(f"{name}: unable to run bash -n: {exc}") from exc
        if proc.returncode != 0:
            out = proc.stdout.decode("utf-8", errors="replace").strip()
            raise PatchError(f"{name}: bash -n failed: {out}")


def _verify_source_storage(text: str) -> None:
    _validate_syntax(SOURCE_STORAGE_SCRIPT, text)

    flags_start = text.find("    flags = [")
    if flags_start < 0:
        raise PatchError("source-storage: global flags block missing")
    flags_end = text.find("]", flags_start)
    if flags_end < 0:
        raise PatchError("source-storage: global flags block unterminated")
    flags_block = text[flags_start:flags_end + 1]
    if "-O3" in flags_block:
        raise PatchError("source-storage: global flags must not contain -O3")
    if "'-fno-vectorize'" not in flags_block:
        raise PatchError("source-storage: global flags missing -fno-vectorize")
    if "'-fno-slp-vectorize'" not in flags_block:
        raise PatchError("source-storage: global flags missing -fno-slp-vectorize")
    if "flags.append('-mno-outline-atomics')" not in text:
        raise PatchError("source-storage: missing conditional -mno-outline-atomics")

    required_markers = (
        "SHENG_MNO_OUTLINE_ATOMICS",
        "SHENG_MTUNE_FLAG",
        "SHENG_VROOT_SHRINK_OZ",
        "SHENG_COLD_STORAGE_OZ",
        "cold_storage_sources = {",
        "source_opt = ['-Oz', '-moutline']",
        "source_opt = ['-O3']",
        "command = build.compile_command(record, source, output, includes, [*flags, *source_opt])",
    )
    for marker in required_markers:
        if marker not in text:
            raise PatchError(f"source-storage: missing expected marker {marker!r}")

    cold_start = text.find("cold_storage_sources = {")
    cold_end = text.find("}", cold_start)
    if cold_start < 0 or cold_end < 0:
        raise PatchError("source-storage: cold_storage_sources literal malformed")
    cold_block = text[cold_start:cold_end + 1]
    for filename in COLD_STORAGE_SOURCES:
        if repr(filename) not in cold_block:
            raise PatchError(
                f"source-storage: cold_storage_sources missing {filename}"
            )
    for filename in ("NativeUfs.cpp", "NativeRamBlock.cpp"):
        if filename in cold_block:
            raise PatchError(
                f"source-storage: {filename} must not be in cold_storage_sources"
            )
    if "'VerifiedRoot' in str(source)" not in text:
        raise PatchError("source-storage: missing VerifiedRoot shrink condition")


def _verify_output(name: str, text: str) -> None:
    if name == XNU_SCRIPT:
        _validate_syntax(name, text)
        _call_sibling(
            "verify xnu Stage-3",
            stage3_xnu_lists.verify_xnu_stage3,
            text,
        )
        _call_sibling(
            "verify xnu PGO hooks", pgo_hooks.verify_pgo_hooks, text
        )
    elif name == CORECRYPTO_SCRIPT:
        _validate_syntax(name, text)
        _call_sibling(
            "verify corecrypto ThinLTO",
            stage3_thinlto.verify_thinlto,
            name,
            text,
        )
    elif name == LIBPTHREAD_SCRIPT:
        _validate_syntax(name, text)
        _call_sibling(
            "verify libpthread ThinLTO",
            stage3_thinlto.verify_thinlto,
            name,
            text,
        )
    elif name == SOURCE_STORAGE_SCRIPT:
        _verify_source_storage(text)
    elif name in DRIVER_SCRIPTS:
        _call_sibling(
            f"verify {name}",
            stage3_drivers_o3.verify_driver_o3,
            name,
            text,
        )
    else:
        raise PatchError(f"unknown Stage-3 target: {name}")


def _simulate_prepare_stage1(texts: dict[str, str]) -> dict[str, str]:
    """Apply the Stage-1 prepare.py replacements in memory (compat check)."""
    out = dict(texts)

    t = out[XNU_SCRIPT]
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
    out[XNU_SCRIPT] = t

    t = out[CORECRYPTO_SCRIPT]
    t = _replace_exact(
        t,
        "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O2',\n"
        "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',",
        "           '-mkernel', '-ffreestanding', '-fno-builtin', '-fno-stack-check', '-std=gnu99', '-fblocks', '-O3',\n"
        "           '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
        "           *([__import__('os').environ['SHENG_MTUNE_FLAG']] if __import__('os').environ.get('SHENG_MTUNE_FLAG') else []),",
        "stage1 corecrypto -O3 + mtune",
    )
    out[CORECRYPTO_SCRIPT] = t

    t = out[LIBPTHREAD_SCRIPT]
    t = _replace_exact(
        t,
        "                   '-std=gnu11', '-fblocks', '-O2', '-mno-implicit-float',",
        "                   '-std=gnu11', '-fblocks', '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-implicit-float',\n"
        "                   *([os.environ['SHENG_MTUNE_FLAG']] if os.environ.get('SHENG_MTUNE_FLAG') else []),",
        "stage1 libpthread -O3 + mtune",
    )
    out[LIBPTHREAD_SCRIPT] = t

    t = out[SOURCE_STORAGE_SCRIPT]
    t = _replace_exact(
        t,
        _SOURCE_STORAGE_FLAGS_RAW,
        _SOURCE_STORAGE_FLAGS_STAGE1,
        "stage1 source-storage -O3",
    )
    out[SOURCE_STORAGE_SCRIPT] = t

    t = out[ADRENO_ACCEL_SCRIPT]
    t = _replace_exact(
        t,
        "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
        "        '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
        "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]",
        "stage1 adreno740 -O3",
    )
    out[ADRENO_ACCEL_SCRIPT] = t

    return out


def _target_path(name: str, repo_key: str, core: Path, device: Path) -> Path:
    return (core if repo_key == "core" else device) / name


def _validate_order_file(ci_root: Path) -> int:
    order_path = (ci_root / "compiler-opt" / "kernel.order").resolve()
    if not order_path.is_file():
        raise PatchError(f"missing order file: {order_path}")
    raw = order_path.read_bytes().decode("utf-8")
    if "\r" in raw:
        raise PatchError("kernel.order: CR character present (expected LF only)")
    lines = raw.splitlines()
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


def apply(core: Path, device: Path, ci_root: Path) -> None:
    core, device, ci_root = Path(core), Path(device), Path(ci_root)
    _validate_order_file(ci_root)
    order_expr = _order_expr(core, ci_root)

    for name, repo_key in TARGETS:
        path = _target_path(name, repo_key, core, device)
        if not path.is_file():
            raise PatchError(f"missing target file: {path}")
        original = path.read_bytes().decode("utf-8")
        updated, changed = _transform(name, original, order_expr)
        _validate_syntax(name, updated)
        _verify_output(name, updated)
        if not changed or updated == original:
            print(f"unchanged: {path}")
            continue
        path.write_bytes(updated.encode("utf-8"))
        print(f"patched: {path}")


def _check_transform(name: str, text: str, order_expr: str, label: str) -> None:
    updated, _ = _transform(name, text, order_expr)
    _validate_syntax(name, updated)
    _verify_output(name, updated)

    again, changed2 = _transform(name, updated, order_expr)
    if changed2 or again != updated:
        raise PatchError(
            f"{name}: {label} transform is not idempotent (second run changed={changed2})"
        )
    _validate_syntax(name, again)
    _verify_output(name, again)


def check_only(core: Path, device: Path, ci_root: Path) -> None:
    core, device, ci_root = Path(core), Path(device), Path(ci_root)
    order_lines = _validate_order_file(ci_root)
    order_expr = _order_expr(core, ci_root)
    texts: dict[str, str] = {}
    for name, repo_key in TARGETS:
        path = _target_path(name, repo_key, core, device)
        if not path.is_file():
            raise PatchError(f"missing target file: {path}")
        texts[name] = path.read_bytes().decode("utf-8")

    # 1) Raw pinned inputs in memory.
    for name, _ in TARGETS:
        _check_transform(name, texts[name], order_expr, "raw")
        print(f"check-only raw ok: {name}")

    # 2) Simulate prepare.py Stage-1 edits in memory, then transform again.
    try:
        staged = _simulate_prepare_stage1(texts)
    except PatchError as exc:
        print(f"check-only stage1 simulation skipped (not raw pinned files?): {exc}")
    else:
        for name, _ in TARGETS:
            _check_transform(name, staged[name], order_expr, "stage1-compat")
            print(f"check-only stage1-compat ok: {name}")

    print(
        f"check-only OK: kernel.order={order_lines} symbols, "
        f"order={order_expr}, files={len(texts)}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--core",
        required=True,
        help="path to UniXNU core repo (13774047 or prepared copy)",
    )
    parser.add_argument(
        "--device",
        required=True,
        help="path to UniXNU-sheng device repo (4727ca48 or prepared copy)",
    )
    parser.add_argument(
        "--ci-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="CI repo root containing compiler-opt/kernel.order (default: parent of compiler-opt)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="verify anchors and syntax without writing",
    )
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
