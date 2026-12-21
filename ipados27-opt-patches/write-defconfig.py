#!/usr/bin/env python3
"""Rewrite device/configs/sheng_ipados27_defconfig for the Apple-Xcode CI build.

Usage: write-defconfig.py <defconfig> <lto:thin|full|off> <inline_threshold>
Hybrid scheme: core optimisation comes from the XNU hybrid patch
(CFLAGS_DEVELOPMENTARM64=-Os, osfmk/hot-BSD at $XNU_HOT_OPT), so this file
carries NO global -O* at all.
The -mtune flag comes from $MTUNE_FLAG (Apple-clang probe result, empty when
rejected). Never emits -march (Apple arm64e diversity must stay native) and
never emits any handicapping flag. Warning suppressions are preserved from
the upstream defconfig's own CONFIG_XNU_EXTRA_CFLAGS value.
"""
import os
import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    path = Path(sys.argv[1])
    lto = sys.argv[2]
    inline = sys.argv[3]
    mtune = os.environ.get("MTUNE_FLAG", os.environ.get("UNIXNU_MTUNE", "")).strip()
    if lto not in ("thin", "full", "off"):
        print(f"bad lto mode {lto!r}")
        return 2
    if not re.fullmatch(r"[0-9]+", inline or "") or inline == "0":
        print(f"bad inline threshold {inline!r} (0 is forbidden)")
        return 2

    text = path.read_text()
    warnings = []
    for line in text.splitlines():
        if line.startswith("CONFIG_XNU_EXTRA_CFLAGS="):
            m = re.search(r'"([^"]*)"', line)
            if m:
                warnings = [t for t in m.group(1).split() if t.startswith("-Wno-")]
            break

    extra = []  # hybrid: no global -O (see ipados-hybrid-hot-o3.patch)
    if lto == "thin":
        extra.append("-flto=thin")
    elif lto == "full":
        extra.append("-flto")
    if mtune:
        extra.append(mtune)
    extra.extend(warnings)
    extra_line = 'CONFIG_XNU_EXTRA_CFLAGS="' + " ".join(extra) + '"'

    managed = {
        "CONFIG_XNU_EXTRA_CFLAGS": extra_line,
        "CONFIG_XNU_UBSAN_MINIMAL_RUNTIME": 'CONFIG_XNU_UBSAN_MINIMAL_RUNTIME="DEBUG"',
        "CONFIG_XNU_BUILD_LTO": "CONFIG_XNU_BUILD_LTO=y" if lto != "off" else "CONFIG_XNU_BUILD_LTO=n",
    }
    if lto != "off":
        # The -miphoneos-version-min prefix is required on macOS: the PRE_LTO
        # partition link (MakeInc.kernel) carries only LDFLAGS_KERNEL_LTO, and
        # Apple ld otherwise defaults to the macOS platform and rejects the
        # iOS objects (upstream build-fileset-release-reference.py uses the
        # same form). 27.0 matches this profile's ios_version/deployment flags.
        managed["CONFIG_XNU_LDFLAGS_KERNEL_LTO"] = (
            f'CONFIG_XNU_LDFLAGS_KERNEL_LTO="-miphoneos-version-min=27.0 '
            f'-Wl,-mllvm,-inline-threshold={inline}"'
        )

    out_lines = []
    seen = set()
    for line in text.splitlines():
        key = line.split("=", 1)[0].strip() if "=" in line else ""
        if key in managed or key == "CONFIG_XNU_LDFLAGS_KERNEL_LTO":
            if key in seen:
                continue
            seen.add(key)
            if key in managed:
                out_lines.append(managed[key])
            continue
        out_lines.append(line)
    missing = [managed[k] for k in managed if k not in seen]
    if missing:
        # Insert after the first CONFIG_XNU_BUILD_ARCHIVES line if present, else at top.
        idx = 0
        for i, line in enumerate(out_lines):
            if line.startswith("CONFIG_XNU_BUILD_ARCHIVES="):
                idx = i + 1
                break
        out_lines[idx:idx] = missing

    new_text = "\n".join(out_lines) + "\n"
    assert "-march" not in new_text, "defconfig must never force -march for Apple clang"
    assert "inline-threshold=0" not in new_text
    path.write_text(new_text)
    print(new_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
