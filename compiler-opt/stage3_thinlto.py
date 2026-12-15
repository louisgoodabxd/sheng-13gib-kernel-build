#!/usr/bin/env python3
"""Stage-3 archive-scoped ThinLTO transforms for corecrypto and libpthread.

Every transform is pure (string in, string out), idempotent, and validates the
exact Stage-3 ThinLTO shape via ``verify_thinlto``.

Environment gates and safe defaults:
  SHENG_CORECRYPTO_THINLTO=1   archive-scoped ThinLTO for corecrypto (default 1)
  SHENG_LIBPTHREAD_THINLTO=1   archive-scoped ThinLTO for libpthread kern_*.c (default 1)
  SHENG_MNO_OUTLINE_ATOMICS=1  add -mno-outline-atomics where safe (default 1)

Only clang receives ``-flto=thin``. ``xcrun ld -r`` collapses the resulting
LLVM bitcode objects into a single native Mach-O relocatable object, which is
then checked by ``check_object`` before archiving. The libpthread bootstrap
object stays a plain Mach-O ``.o`` and remains a separate archive member.
"""

from __future__ import annotations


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


# ---------------------------------------------------------------------------
# corecrypto: archive-scoped ThinLTO (identical to Stage-2 behavior)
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
# libpthread: archive-scoped ThinLTO over kern_*.c only
# ---------------------------------------------------------------------------

def patch_libpthread_thinlto(text: str) -> tuple[str, bool]:
    changed = False

    text, did = _patch(
        text,
        "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object",
        [(
            "from kernel_target import TRIPLE, check_object\n",
            "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object\n",
        )],
        "libpthread: import ARCH/IOS_VERSION",
    )
    changed |= did

    text, did = _patch(
        text,
        "SHENG_LIBPTHREAD_THINLTO",
        [(
            "from xnu_symbols import kernel_names\n",
            "from xnu_symbols import kernel_names\n"
            "thin_lto = os.environ.get('SHENG_LIBPTHREAD_THINLTO', '1') != '0'\n",
        )],
        "libpthread: thin_lto gate",
    )
    changed |= did

    if "SHENG_MNO_OUTLINE_ATOMICS" not in text:
        text, did = _patch(
            text,
            "SHENG_MNO_OUTLINE_ATOMICS",
            [(
                "                   '-Wno-deprecated-declarations', '-c', str(source), '-o', str(destination)]\n",
                "                   '-Wno-deprecated-declarations',\n"
                "                   *(['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []),\n"
                "                   *(['-flto=thin'] if thin_lto else []),\n"
                "                   '-c', str(source), '-o', str(destination)]\n",
            )],
            "libpthread: clang -flto=thin / -mno-outline-atomics",
        )
        changed |= did
    elif "'-flto=thin'] if thin_lto" not in text:
        text, did = _patch(
            text,
            "'-flto=thin'] if thin_lto",
            [(
                "                   *(['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []),\n",
                "                   *(['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []),\n"
                "                   *(['-flto=thin'] if thin_lto else []),\n",
            )],
            "libpthread: clang -flto=thin on Stage-2 flags",
        )
        changed |= did

    text, did = _patch(
        text,
        "thin_lto and source.name != 'source_pthread_bootstrap.c'",
        [(
            "        raise SystemExit(result.stdout[-4500:])\n"
            "    check_object(destination.read_bytes(), destination.name)\n",
            "        raise SystemExit(result.stdout[-4500:])\n"
            "    if not (thin_lto and source.name != 'source_pthread_bootstrap.c'):\n"
            "        check_object(destination.read_bytes(), destination.name)\n",
        )],
        "libpthread: guard bitcode check_object",
    )
    changed |= did

    old_archive = (
        "archive = OUT / 'libpthread_kernel.a'\n"
        "archive.unlink(missing_ok=True)\n"
        "compile_one(ROOT / '.cache/xnu-work/bsd/kern/source_pthread_bootstrap.c', OUT / 'source_pthread_bootstrap.o')\n"
        "subprocess.run(['xcrun', 'ar', 'rcs', archive, *objects, OUT / 'source_pthread_bootstrap.o'], check=True)\n"
    )
    new_archive = (
        "archive = OUT / 'libpthread_kernel.a'\n"
        "archive.unlink(missing_ok=True)\n"
        "compile_one(ROOT / '.cache/xnu-work/bsd/kern/source_pthread_bootstrap.c', OUT / 'source_pthread_bootstrap.o')\n"
        "if thin_lto:\n"
        "    collapsed = OUT / 'libpthread_thinlto.o'\n"
        "    collapsed.unlink(missing_ok=True)\n"
        "    subprocess.run(['xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION,\n"
        "                    '-o', collapsed, *objects], check=True)\n"
        "    check_object(collapsed.read_bytes(), collapsed.name)\n"
        "    subprocess.run(['xcrun', 'ar', 'rcs', archive, collapsed, OUT / 'source_pthread_bootstrap.o'], check=True)\n"
        "else:\n"
        "    subprocess.run(['xcrun', 'ar', 'rcs', archive, *objects, OUT / 'source_pthread_bootstrap.o'], check=True)\n"
    )
    text, did = _patch(
        text,
        "libpthread_thinlto.o",
        [(old_archive, new_archive)],
        "libpthread: ld -r ThinLTO collapse",
    )
    changed |= did

    return text, changed


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

EXPECTED_THINLTO_MARKERS: dict[str, list[str]] = {
    "scripts/build-corecrypto-14.py": [
        "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object",
        "SHENG_CORECRYPTO_THINLTO",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "'-flto=thin'",
        "ThreadPoolExecutor(max_workers=max(4, os.cpu_count() or 4))",
        "corecrypto_thinlto.o",
        "'xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION",
        "check_object(collapsed.read_bytes(), collapsed.name)",
        "subprocess.run(['xcrun', 'ar', 'rcs', archive, collapsed], check=True)",
    ],
    "scripts/build-libpthread-kernel.py": [
        "from kernel_target import ARCH, IOS_VERSION, TRIPLE, check_object",
        "SHENG_LIBPTHREAD_THINLTO",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "'-flto=thin'",
        "if not (thin_lto and source.name != 'source_pthread_bootstrap.c'):",
        "check_object(collapsed.read_bytes(), collapsed.name)",
        "libpthread_thinlto.o",
        "'xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION",
        "subprocess.run(['xcrun', 'ar', 'rcs', archive, collapsed, OUT / 'source_pthread_bootstrap.o'], check=True)",
    ],
}


def verify_thinlto(name: str, text: str) -> None:
    markers = EXPECTED_THINLTO_MARKERS.get(name)
    if markers is None:
        raise PatchError(f"thinlto: unknown target {name!r}")
    for marker in markers:
        if marker not in text:
            raise PatchError(f"{name}: missing expected ThinLTO marker {marker!r}")

    ld_lines = [line for line in text.splitlines() if "'xcrun', 'ld'" in line]
    if len(ld_lines) != 1:
        raise PatchError(f"{name}: expected exactly one xcrun ld collapse line, found {len(ld_lines)}")
    ld_line = ld_lines[0]
    if "'xcrun', 'ld', '-r'" not in ld_line:
        raise PatchError(f"{name}: expected xcrun ld -r")
    if "-flto=thin" in ld_line:
        raise PatchError(f"{name}: -flto=thin must not be passed to xcrun ld")
    if "'-platform_version', 'ios', IOS_VERSION, IOS_VERSION" not in ld_line:
        raise PatchError(f"{name}: ld -r platform_version tuple missing")

    if name == "scripts/build-corecrypto-14.py":
        call = (
            "    subprocess.run(['xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION,\n"
            "                    '-o', collapsed, *[object_dir / result['object'] for result in results]], check=True)\n"
        )
        if call not in text:
            raise PatchError(f"{name}: malformed corecrypto ld -r collapse call")
        if text.count("check_object(collapsed.read_bytes(), collapsed.name)") != 1:
            raise PatchError(f"{name}: expected exactly one collapsed check_object")
    elif name == "scripts/build-libpthread-kernel.py":
        guarded = (
            "    if not (thin_lto and source.name != 'source_pthread_bootstrap.c'):\n"
            "        check_object(destination.read_bytes(), destination.name)\n"
        )
        if guarded not in text:
            raise PatchError(f"{name}: check_object must be guarded for bitcode objects")
        call = (
            "    subprocess.run(['xcrun', 'ld', '-r', '-arch', ARCH, '-platform_version', 'ios', IOS_VERSION, IOS_VERSION,\n"
            "                    '-o', collapsed, *objects], check=True)\n"
        )
        if call not in text:
            raise PatchError(f"{name}: malformed libpthread ld -r collapse call")
        if "source_pthread_bootstrap.o" in call:
            raise PatchError(f"{name}: source_pthread_bootstrap.o must not be passed to ld -r")
        if text.count("check_object(collapsed.read_bytes(), collapsed.name)") != 1:
            raise PatchError(f"{name}: expected exactly one collapsed check_object")
        ar_line = (
            "    subprocess.run(['xcrun', 'ar', 'rcs', archive, collapsed, OUT / 'source_pthread_bootstrap.o'], check=True)\n"
        )
        if ar_line not in text:
            raise PatchError(f"{name}: source_pthread_bootstrap.o must remain a separate ar rcs member")
