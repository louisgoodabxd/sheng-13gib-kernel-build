#!/usr/bin/env python3
"""Compile and run DarwinBoot host tests (window-size.c + test_darwinboot_window.c) in a temp copy.

Never mutates the DarwinBoot checkout; creates minimal EDK2 shim headers and stubs READ_SYSREG()
only inside a temporary directory so DarwinBoot.c runs safely on both macOS arm64 and Linux x86_64.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SHIM_HEADERS = [
    "Base.h",
    "Uefi.h",
    "Guid/FileInfo.h",
    "Library/BaseLib.h",
    "Library/BaseMemoryLib.h",
    "Library/DebugLib.h",
    "Library/MemoryAllocationLib.h",
    "Library/PrintLib.h",
    "Library/UefiBootServicesTableLib.h",
    "Library/UefiLib.h",
    "Protocol/GraphicsOutput.h",
    "Protocol/LoadedImage.h",
    "Protocol/SimpleFileSystem.h",
    "Protocol/UniXNULoader.h",
]


def find_cc() -> str:
    override = os.environ.get("CC")
    if override:
        return override
    for name in ("clang", "gcc", "cc"):
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("FAIL: no C compiler found (set CC)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("darwinboot_dir", type=Path)
    ap.add_argument("--test-c", type=Path, default=Path(__file__).with_name("test_darwinboot_window.c"))
    ap.add_argument("--adt", type=Path, default=None)
    args = ap.parse_args()

    cc = find_cc()
    db_root = args.darwinboot_dir.resolve()
    drv_src = db_root / "DarwinBootPkg" / "Driver"
    ws_test = db_root / "Test" / "window-size.c"
    if not drv_src.is_dir() or not ws_test.is_file():
        raise SystemExit(f"FAIL: unexpected DarwinBoot layout under {db_root}")
    if not args.test_c.is_file():
        raise SystemExit(f"FAIL: missing host test {args.test_c}")

    with tempfile.TemporaryDirectory(prefix="darwinboot-host-") as td:
        tmp = Path(td)
        drv_tmp = tmp / "Driver"
        shutil.copytree(drv_src, drv_tmp)

        # 1. Upstream Test/window-size.c
        ws_exe = tmp / "window-size"
        subprocess.run(
            [
                cc, "-std=c11", "-O1", "-fshort-wchar", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                f"-I{drv_tmp}", str(ws_test), "-o", str(ws_exe),
            ],
            check=True,
        )
        subprocess.run([str(ws_exe)], check=True)
        print("PASS: DarwinBoot/Test/window-size.c")

        # 2. Patched DarwinBoot.c alignment & 3-tier AllocateWindow host suite
        shim_inc = tmp / "shim_inc"
        for rel in SHIM_HEADERS:
            hp = shim_inc / rel
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text("/* host shim */\n", encoding="utf-8", newline="\n")

        db_c = drv_tmp / "DarwinBoot.c"
        host_src, count = re.subn(
            r"#define READ_SYSREG\(Name\)[^\n]*",
            "#define READ_SYSREG(Name) (0ULL)",
            db_c.read_text(encoding="utf-8"),
            count=1,
        )
        if count != 1:
            raise SystemExit(f"FAIL: expected 1 READ_SYSREG macro in DarwinBoot.c, got {count}")
        db_c.write_text(host_src, encoding="utf-8", newline="\n")

        win_exe = tmp / "test_darwinboot_window"
        subprocess.run(
            [
                cc, "-std=c11", "-O1", "-fshort-wchar", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                f"-I{shim_inc}", f"-I{drv_tmp}", str(args.test_c), "-o", str(win_exe),
            ],
            check=True,
        )
        run_cmd = [str(win_exe)]
        if args.adt is not None:
            run_cmd.append(str(args.adt.resolve()))
        subprocess.run(run_cmd, check=True)
        print("PASS: test_darwinboot_window.c")

    return 0


if __name__ == "__main__":
    sys.exit(main())
