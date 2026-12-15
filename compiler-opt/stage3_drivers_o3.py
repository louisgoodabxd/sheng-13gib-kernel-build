#!/usr/bin/env python3
"""Stage-3 kernel-driver optimization patches for UniXNU / UniXNU-sheng.

This module patches the five driver/kernel build scripts with idempotent,
exactly-anchored transforms:

  * core/scripts/build-arm-driver.py
  * device/scripts/build-adreno740-kits.py
  * device/scripts/build-gop-legacy-display-27.py
  * device/scripts/build-ath12k-wifi.py
  * core/scripts/build-adreno740-accelerator.py

Environment gates and safe defaults:
  SHENG_DRIVER_O3=1            promote driver objects to -O3 (no vectorization)
  SHENG_MNO_OUTLINE_ATOMICS=1  add -mno-outline-atomics where safe (default 1)

Every function accepts either the raw CI-pinned script or a copy already
prepared by Stage-1 prepare.py / Stage-2 compiler optimizations, verifies its
exact anchors, and returns ``(text, changed)``.  A second application returns
``(text, False)`` with byte-identical output.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


class PatchError(RuntimeError):
    """Raised when an expected exact anchor is missing or ambiguous."""


def _replace_unique(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise PatchError(f"{label}: expected exactly 1 anchor, found {count}")
    return text.replace(old, new, 1)


def _patch(text: str, marker: str, old: str, new: str, label: str) -> tuple[str, bool]:
    if marker and marker in text:
        return text, False
    return _replace_unique(text, old, new, label), True


# ---------------------------------------------------------------------------
# 1. core/scripts/build-arm-driver.py
# ---------------------------------------------------------------------------

_ARM_ANCHOR = (
    "command.extend(['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',\n"
    "                '-Wno-c99-designator', '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',\n"
    "                '-Wno-unnecessary-virtual-specifier', '-I', str(ROOT / '.cache/xnu-work/osfmk')])\n"
)

_ARM_FLAGS = (
    "if os.environ.get('SHENG_DRIVER_O3', '1') != '0':\n"
    "    command += ['-O3', '-fno-vectorize', '-fno-slp-vectorize']\n"
    "if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
    "    command += ['-mno-outline-atomics']\n"
)


def patch_arm_driver(text: str) -> tuple[str, bool]:
    """Add -O3 (no vectorize) and -mno-outline-atomics to build-arm-driver.py."""
    if (
        "import json\nimport os\n" in text
        and "SHENG_DRIVER_O3" in text
        and "SHENG_MNO_OUTLINE_ATOMICS" in text
    ):
        return text, False
    changed = False
    if "import json\nimport os\n" not in text:
        text = _replace_unique(
            text,
            "import json\n",
            "import json\nimport os\n",
            "build-arm-driver: import os",
        )
        changed = True
    if "SHENG_DRIVER_O3" not in text:
        text = _replace_unique(
            text,
            _ARM_ANCHOR,
            _ARM_ANCHOR + _ARM_FLAGS,
            "build-arm-driver: driver -O3/atomics flags",
        )
        changed = True
    return text, changed


# ---------------------------------------------------------------------------
# 2. device/scripts/build-adreno740-kits.py
# ---------------------------------------------------------------------------

_KITS_ANCHOR = "                '-Wno-unnecessary-virtual-specifier']\n"

_KITS_FLAGS = (
    "    if os.environ.get('SHENG_DRIVER_O3', '1') != '0':\n"
    "        command += ['-O3', '-fno-vectorize', '-fno-slp-vectorize']\n"
    "        if source.suffix == '.c':\n"
    "            command.append('-mgeneral-regs-only')\n"
    "    if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
    "        command.append('-mno-outline-atomics')\n"
)


def patch_adreno_kits(text: str) -> tuple[str, bool]:
    """Add driver -O3 / C -mgeneral-regs-only / -mno-outline-atomics to adreno kits."""
    if (
        "import hashlib, json, os, subprocess, sys\n" in text
        and "SHENG_DRIVER_O3" in text
        and "SHENG_MNO_OUTLINE_ATOMICS" in text
    ):
        return text, False
    changed = False
    if "import hashlib, json, os, subprocess, sys\n" not in text:
        text = _replace_unique(
            text,
            "import hashlib, json, subprocess, sys\n",
            "import hashlib, json, os, subprocess, sys\n",
            "build-adreno740-kits: import os",
        )
        changed = True
    if "SHENG_DRIVER_O3" not in text:
        text = _replace_unique(
            text,
            _KITS_ANCHOR,
            _KITS_ANCHOR + _KITS_FLAGS,
            "build-adreno740-kits: driver -O3/atomics flags",
        )
        changed = True
    return text, changed


# ---------------------------------------------------------------------------
# 3. device/scripts/build-gop-legacy-display-27.py
# ---------------------------------------------------------------------------

_GOP_CPP_MARKER = "SHENG_GOP_CPP_O3"
_GOP_C_MARKER = "SHENG_GOP_C_O3"

_GOP_CPP_ANCHOR = (
    "            '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion', '-I', "
    "str(ROOT / '.cache/xnu-work/osfmk'), *extra]\n"
)
_GOP_CPP_NEW = (
    "            '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion', '-I', "
    "str(ROOT / '.cache/xnu-work/osfmk'),\n"
    "            # SHENG_GOP_CPP_O3\n"
    "            *(['-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-outline-atomics'] "
    "if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else []),\n"
    "            *extra]\n"
)

_GOP_C_ANCHOR = (
    "    cmd += ['-Wall', '-Wextra', '-Werror', '-mgeneral-regs-only', '-I', "
    "str(ROOT / '.cache/xnu-work/osfmk'), '-I', str(ROOT / 'kits/sheng')]\n"
)
_GOP_C_NEW = (
    "    # SHENG_GOP_C_O3\n"
    "    _cold = Path(src).name in ('Wn8030Firmware.c', 'AdspFirmware.c', 'QcomMdt.c')\n"
    "    if _cold:\n"
    "        cmd += ['-Oz', '-moutline']\n"
    "    elif os.environ.get('SHENG_DRIVER_O3', '1') != '0':\n"
    "        cmd += ['-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-outline-atomics']\n"
    "    cmd += ['-Wall', '-Wextra', '-Werror', '-mgeneral-regs-only', '-I', "
    "str(ROOT / '.cache/xnu-work/osfmk'), '-I', str(ROOT / 'kits/sheng')]\n"
)


def patch_gop_driver_o3(text: str) -> tuple[str, bool]:
    """Patch compile_cpp and compile_c independently (distinct idempotency markers)."""
    cpp_changed = False
    c_changed = False
    if _GOP_CPP_MARKER not in text:
        text = _replace_unique(
            text,
            _GOP_CPP_ANCHOR,
            _GOP_CPP_NEW,
            "build-gop-legacy-display-27: compile_cpp -O3 before extra",
        )
        cpp_changed = True
    if _GOP_C_MARKER not in text:
        text = _replace_unique(
            text,
            _GOP_C_ANCHOR,
            _GOP_C_NEW,
            "build-gop-legacy-display-27: compile_c cold/warm O3",
        )
        c_changed = True
    return text, (cpp_changed or c_changed)


# ---------------------------------------------------------------------------
# 4. device/scripts/build-ath12k-wifi.py
# ---------------------------------------------------------------------------

_ATH_OLD_DEBUG = "         '-DCONFIG_ATH12K_DEBUG', '-DCONFIG_CFG80211=1', '-DCONFIG_MAC80211=1',\n"
_ATH_NEW_DEBUG = (
    "         # Default 0: upstream debug.h maps __ath12k_dbg to static inline without\n"
    "         # CONFIG_ATH12K_DEBUG, conflicting with src/nw_debug.c external definitions.\n"
    "         *(['-DCONFIG_ATH12K_DEBUG'] if os.environ.get('SHENG_ATH12K_STRIP_DEBUG', '0') != '1' else []),\n"
    "         '-DCONFIG_CFG80211=1', '-DCONFIG_MAC80211=1',\n"
)
_ATH_OLD_FLAGS = "flags += ['-I', str(module / 'out')]\n"
_ATH_NEW_FLAGS = (
    _ATH_OLD_FLAGS
    + "flags += ['-mno-outline-atomics'] if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0' else []\n"
    "if os.environ.get('SHENG_MTUNE_FLAG'):\n"
    "    flags.append(os.environ['SHENG_MTUNE_FLAG'])\n"
)
_ATH_OLD_O2 = "'-mkernel', '-O2', '-g0'"
_ATH_NEW_O3 = (
    "'-mkernel', *(['-O3', '-fno-vectorize', '-fno-slp-vectorize'] "
    "if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else ['-O2']), '-g0'"
)


def patch_ath12k_stage3(text: str) -> tuple[str, bool]:
    """Combine Stage-2 gates with the Stage-3 -O3 upgrade in build-ath12k-wifi.py."""
    changed = False

    text, did = _patch(
        text,
        "import hashlib, json, os, shlex, shutil, subprocess, sys",
        "import hashlib, json, shlex, shutil, subprocess, sys\n",
        "import hashlib, json, os, shlex, shutil, subprocess, sys\n",
        "ath12k: import os",
    )
    changed |= did

    text, did = _patch(
        text,
        "SHENG_ATH12K_STRIP_DEBUG",
        _ATH_OLD_DEBUG,
        _ATH_NEW_DEBUG,
        "ath12k: CONFIG_ATH12K_DEBUG gate",
    )
    changed |= did

    text, did = _patch(
        text,
        "SHENG_MNO_OUTLINE_ATOMICS",
        _ATH_OLD_FLAGS,
        _ATH_NEW_FLAGS,
        "ath12k: -mno-outline-atomics + SHENG_MTUNE_FLAG",
    )
    changed |= did

    text, did = _patch(
        text,
        "SHENG_DRIVER_O3",
        _ATH_OLD_O2,
        _ATH_NEW_O3,
        "ath12k: -O3 driver upgrade",
    )
    changed |= did

    return text, changed


# ---------------------------------------------------------------------------
# 5. core/scripts/build-adreno740-accelerator.py
# ---------------------------------------------------------------------------

_ACC_O3_FLAGS = (
    "        *(['-O3', '-fno-vectorize', '-fno-slp-vectorize'] "
    "if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else []),\n"
)
_ACC_STAGE1_LINE = "        '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
_ACC_OSFMK_TAIL = "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]\n"
_ACC_ATOMICS = (
    "if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
    "    cmd.append('-mno-outline-atomics')\n"
)


def patch_adreno_accel(text: str) -> tuple[str, bool]:
    """Add gated -O3 and preserve/apply the Stage-2 -mno-outline-atomics gate."""
    if "SHENG_DRIVER_O3" in text and "SHENG_MNO_OUTLINE_ATOMICS" in text:
        return text, False
    changed = False
    if "SHENG_DRIVER_O3" not in text:
        if _ACC_STAGE1_LINE in text:
            text = _replace_unique(
                text,
                _ACC_STAGE1_LINE,
                _ACC_O3_FLAGS + "        '-mgeneral-regs-only',\n",
                "build-adreno740-accelerator: gate Stage-1 -O3 flags",
            )
        else:
            text = _replace_unique(
                text,
                _ACC_OSFMK_TAIL,
                _ACC_O3_FLAGS + _ACC_OSFMK_TAIL,
                "build-adreno740-accelerator: add -O3 flags",
            )
        changed = True
    if "SHENG_MNO_OUTLINE_ATOMICS" not in text:
        text = _replace_unique(
            text,
            _ACC_OSFMK_TAIL,
            _ACC_OSFMK_TAIL + _ACC_ATOMICS,
            "build-adreno740-accelerator: -mno-outline-atomics",
        )
        changed = True
    return text, changed


# ---------------------------------------------------------------------------
# Expected markers and invariant verification
# ---------------------------------------------------------------------------

EXPECTED_DRIVER_MARKERS: dict[str, list[str]] = {
    "scripts/build-arm-driver.py": [
        "import json\nimport os\n",
        "SHENG_DRIVER_O3",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "'-O3', '-fno-vectorize', '-fno-slp-vectorize'",
        "'-mno-outline-atomics'",
        "check_object(destination.read_bytes(), component)",
    ],
    "scripts/build-adreno740-kits.py": [
        "import hashlib, json, os, subprocess, sys",
        "SHENG_DRIVER_O3",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "'-O3', '-fno-vectorize', '-fno-slp-vectorize'",
        "'-mgeneral-regs-only'",
        "'-mno-outline-atomics'",
        "source.suffix == '.c'",
        "subprocess.run(['xcrun', 'clang', '-target', TRIPLE, '-Wno-incompatible-sysroot', '-c', out / 'firmware.S',",
    ],
    "scripts/build-gop-legacy-display-27.py": [
        "SHENG_GOP_CPP_O3",
        "SHENG_GOP_C_O3",
        "SHENG_DRIVER_O3",
        "if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else [])",
        "iris_flags + ('-Os',)",
        "_cold = Path(src).name in ('Wn8030Firmware.c', 'AdspFirmware.c', 'QcomMdt.c')",
        "'-Oz', '-moutline'",
        "'-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-outline-atomics'",
    ],
    "scripts/build-ath12k-wifi.py": [
        "import hashlib, json, os, shlex, shutil, subprocess, sys",
        "SHENG_ATH12K_STRIP_DEBUG",
        "os.environ.get('SHENG_ATH12K_STRIP_DEBUG', '0') != '1'",
        "'-DCONFIG_ATH12K_DEBUG'",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "SHENG_MTUNE_FLAG",
        "SHENG_DRIVER_O3",
        "'-mkernel', *(['-O3', '-fno-vectorize', '-fno-slp-vectorize'] if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else ['-O2']), '-g0'",
        "'-mgeneral-regs-only'",
        "'-Wno-error'",
        "'-w'",
    ],
    "scripts/build-adreno740-accelerator.py": [
        "SHENG_DRIVER_O3",
        "SHENG_MNO_OUTLINE_ATOMICS",
        "'-O3', '-fno-vectorize', '-fno-slp-vectorize'",
        "'-mno-outline-atomics'",
        "subprocess.run(cmd, cwd=record['directory'], check=True)",
    ],
}


def verify_driver_o3(name: str, text: str) -> None:
    """Verify syntax and every Stage-3 invariant for one patched driver script."""
    if name not in EXPECTED_DRIVER_MARKERS:
        raise PatchError(f"verify_driver_o3: unknown target {name!r}")

    compile(text, name, "exec")

    for marker in EXPECTED_DRIVER_MARKERS[name]:
        if marker not in text:
            raise PatchError(f"{name}: missing expected marker {marker!r}")

    if name == "scripts/build-arm-driver.py":
        if text.count("check_object(destination.read_bytes(), component)") != 1:
            raise PatchError("build-arm-driver: check_object call changed")
        if "command.extend(" not in text:
            raise PatchError("build-arm-driver: command.extend missing")
        if text.index("command.extend(") > text.index("SHENG_DRIVER_O3"):
            raise PatchError("build-arm-driver: -O3 gate must follow command.extend")

    elif name == "scripts/build-adreno740-kits.py":
        firmware = (
            "subprocess.run(['xcrun', 'clang', '-target', TRIPLE, '-Wno-incompatible-sysroot', '-c', out / 'firmware.S',\n"
            "                '-o', out / 'firmware.o'], check=True)"
        )
        if firmware not in text:
            raise PatchError("build-adreno740-kits: firmware.S assembly compile changed")
        for line in text.splitlines():
            if "firmware.S" in line and any(flag in line for flag in ("-O3", "-mno-outline-atomics", "-Oz")):
                raise PatchError(f"build-adreno740-kits: firmware.S compile must stay untouched: {line!r}")
        if text.index("for source in sources:") > text.index("SHENG_DRIVER_O3"):
            raise PatchError("build-adreno740-kits: -O3 gate must be inside the source loop")

    elif name == "scripts/build-gop-legacy-display-27.py":
        cpp_pos = text.find("SHENG_GOP_CPP_O3")
        c_pos = text.find("SHENG_GOP_C_O3")
        extra_pos = text.find("*extra]", cpp_pos)
        if cpp_pos < 0 or c_pos < 0 or extra_pos < 0:
            raise PatchError("build-gop-legacy-display-27: missing cpp/c or *extra anchor")
        if not (cpp_pos < extra_pos):
            raise PatchError("build-gop-legacy-display-27: compile_cpp -O3 gate must precede *extra")
        gate = (
            "*(['-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mno-outline-atomics'] "
            "if os.environ.get('SHENG_DRIVER_O3', '1') != '0' else [])"
        )
        if text.count(gate) != 1:
            raise PatchError("build-gop-legacy-display-27: compile_cpp gate must appear once before *extra")
        if text.index(gate) > extra_pos:
            raise PatchError("build-gop-legacy-display-27: compile_cpp gate must precede *extra")
        if text.count("iris_flags + ('-Os',)") != 1:
            raise PatchError("build-gop-legacy-display-27: iris -Os override must remain intact")
        if text.index("iris_flags + ('-Os',)") < text.index("def compile_c("):
            raise PatchError("build-gop-legacy-display-27: iris override moved unexpectedly")
        if text.count("_cold = Path(src).name in ('Wn8030Firmware.c', 'AdspFirmware.c', 'QcomMdt.c')") != 1:
            raise PatchError("build-gop-legacy-display-27: compile_c _cold definition missing")
        if text.count("elif os.environ.get('SHENG_DRIVER_O3', '1') != '0':") != 1:
            raise PatchError("build-gop-legacy-display-27: compile_c warm -O3 gate missing")
        if "-fno-jump-tables" in text:
            raise PatchError("build-gop-legacy-display-27: -fno-jump-tables must not be present")

    elif name == "scripts/build-ath12k-wifi.py":
        if "SHENG_ATH12K_STRIP_DEBUG', '0'" not in text:
            raise PatchError("build-ath12k-wifi: strip-debug gate must default to 0")
        if "'-mkernel', '-O2', '-g0'" in text:
            raise PatchError("build-ath12k-wifi: original -O2 flag sequence still present")
        if text.count(_ATH_NEW_O3) != 1:
            raise PatchError("build-ath12k-wifi: -O3 driver gate anchor missing")

    elif name == "scripts/build-adreno740-accelerator.py":
        if _ACC_STAGE1_LINE in text:
            raise PatchError("build-adreno740-accelerator: ungated Stage-1 -O3 line still present")
        if text.count("SHENG_DRIVER_O3") < 1 or text.count("SHENG_MNO_OUTLINE_ATOMICS") < 1:
            raise PatchError("build-adreno740-accelerator: missing gates")


# ---------------------------------------------------------------------------
# Self-test against fresh git-show copies (raw and Stage-1 prepared)
# ---------------------------------------------------------------------------

_CORE_REV = "137740473de6ce9026484f69eb3c5d1703cf77ee"
_DEVICE_REV = "4727ca4891dfccbc86e062fce2f06f9d5714314c"

_TARGETS = [
    ("scripts/build-arm-driver.py", "core", "scripts/build-arm-driver.py", patch_arm_driver),
    ("scripts/build-adreno740-kits.py", "device", "scripts/build-adreno740-kits.py", patch_adreno_kits),
    (
        "scripts/build-gop-legacy-display-27.py",
        "device",
        "scripts/build-gop-legacy-display-27.py",
        patch_gop_driver_o3,
    ),
    ("scripts/build-ath12k-wifi.py", "device", "scripts/build-ath12k-wifi.py", patch_ath12k_stage3),
    (
        "scripts/build-adreno740-accelerator.py",
        "core",
        "scripts/build-adreno740-accelerator.py",
        patch_adreno_accel,
    ),
]


def _git_show(repo: Path, rev: str, path: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), "show", f"{rev}:{path}"],
        text=True,
    )


def _check_and_idempotent(name: str, raw: str, transform, label: str) -> None:
    patched, changed = transform(raw)
    if not changed:
        raise PatchError(f"{name}: {label} first run reported changed=False")
    if patched == raw:
        raise PatchError(f"{name}: {label} first run left text byte-identical")
    compile(patched, name, "exec")
    verify_driver_o3(name, patched)
    again, changed2 = transform(patched)
    if changed2 or again != patched:
        raise PatchError(f"{name}: {label} second run not idempotent (changed={changed2})")
    print(f"PASS {name} [{label}] changed={changed} idempotent=True")


def self_test(core: Path, device: Path) -> int:
    for name, repo_key, path, transform in _TARGETS:
        repo = core if repo_key == "core" else device
        rev = _CORE_REV if repo_key == "core" else _DEVICE_REV
        raw = _git_show(repo, rev, path)
        _check_and_idempotent(name, raw, transform, "raw")

        if name == "scripts/build-adreno740-accelerator.py":
            stage1_old = "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]"
            stage1_new = (
                "        '-O3', '-fno-vectorize', '-fno-slp-vectorize', '-mgeneral-regs-only',\n"
                "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]"
            )
            stage1 = _replace_unique(raw, stage1_old, stage1_new, "self-test: simulate Stage-1 adreno")
            _check_and_idempotent(name, stage1, transform, "stage1-prepared")

            stage2_anchor = "        '-I', str(ROOT / '.cache/xnu-work/osfmk')]\n"
            stage2 = _replace_unique(
                stage1,
                stage2_anchor,
                stage2_anchor
                + "if os.environ.get('SHENG_MNO_OUTLINE_ATOMICS', '1') != '0':\n"
                "    cmd.append('-mno-outline-atomics')\n",
                "self-test: simulate Stage-2 adreno",
            )
            _check_and_idempotent(name, stage2, transform, "stage2-prepared")

        if name == "scripts/build-ath12k-wifi.py":
            # Simulate the Stage-2 patches being applied first, then Stage-3.
            stage2 = raw
            stage2 = _replace_unique(
                stage2,
                "import hashlib, json, shlex, shutil, subprocess, sys\n",
                "import hashlib, json, os, shlex, shutil, subprocess, sys\n",
                "self-test: simulate Stage-2 ath import",
            )
            stage2 = _replace_unique(stage2, _ATH_OLD_DEBUG, _ATH_NEW_DEBUG, "self-test: simulate Stage-2 ath debug")
            stage2 = _replace_unique(stage2, _ATH_OLD_FLAGS, _ATH_NEW_FLAGS, "self-test: simulate Stage-2 ath flags")
            _check_and_idempotent(name, stage2, transform, "stage2-prepared")

    print("PASS stage3_drivers_o3 self-test: 5 scripts raw + Stage-1/Stage-2 prepared variants")
    return 0


def _default_repos() -> tuple[Path, Path]:
    ci_root = Path(__file__).resolve().parents[1]
    workspace = ci_root.parents[1]
    return ci_root.parent / "core", workspace / "review-20261207" / "UniXNU-sheng"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run raw + Stage-1/2 prepared self-test")
    parser.add_argument("--core", default=None, help="path to UniXNU core repo")
    parser.add_argument("--device", default=None, help="path to UniXNU-sheng device repo")
    args = parser.parse_args(argv)

    default_core, default_device = _default_repos()
    core = Path(args.core) if args.core else default_core
    device = Path(args.device) if args.device else default_device
    try:
        if args.self_test or (args.core is None and args.device is None):
            return self_test(core, device)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
