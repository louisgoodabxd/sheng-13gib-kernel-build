#!/usr/bin/env python3
"""Apply verified userspace compiler optimizations to five build scripts (core + device tree).

Targets:
  --core <core-root>      scripts/build-turnip-darwin.py
                          scripts/build-air-nir-ios.py
                          scripts/build-adreno-metal-plugin.py
                          scripts/build-adreno-metal-bridge.py
  --device <device-root>  scripts/build-sheng-audio-hal.py

The patcher is idempotent: each edit is skipped when its replacement block is already
present, and re-checked against an exact, unique anchor otherwise. --check-only never
mutates any file and exits non-zero unless every anchor resolves (either original
anchor present or edit already applied).
"""
import argparse
import hashlib
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Anchor-defined edits. Keep anchors byte-exact to the inspected sources.
# ---------------------------------------------------------------------------

CORE_FILES = [
    {
        "rel": "scripts/build-turnip-darwin.py",
        "edits": [
            {
                "id": "turnip-cross-flags",
                "old": "    flags = ['-target', triple, '-isysroot', sdk, '-fstack-protector-strong']\n",
                "new": (
                    "    mtune = os.environ.get('SHENG_MTUNE_FLAG', '-mtune=cortex-x3')\n"
                    "    flags = ['-target', triple, '-isysroot', sdk, '-fstack-protector-strong',\n"
                    "             '-O3', '-fno-math-errno', '-fno-trapping-math', '-mno-outline-atomics']\n"
                    "    if mtune:\n"
                    "        flags.append(mtune)\n"
                    "    link_flags = ['-target', triple, '-isysroot', sdk, '-fstack-protector-strong', '-Wl,-dead_strip']\n"
                ),
            },
            {
                "id": "turnip-cross-link-args",
                "old": (
                    "        ''.join('%s = %r\\n' % (k, flags) for k in ('c_args', 'cpp_args', 'objc_args', 'c_link_args', 'cpp_link_args',\n"
                    "                                                    'objc_link_args')))\n"
                ),
                "new": (
                    "        ''.join('%s = %r\\n' % (k, link_flags if '_link_args' in k else flags)\n"
                    "                for k in ('c_args', 'cpp_args', 'objc_args', 'c_link_args', 'cpp_link_args', 'objc_link_args')))\n"
                ),
            },
            {
                "id": "turnip-thin-lto",
                "old": (
                    "    options += ['-Dlibunwind=disabled', '-Dlmsensors=disabled', '-Dvalgrind=disabled', '-Dexpat=disabled',\n"
                    "                '-Dzstd=disabled', '-Dbuildtype=release', '-Db_ndebug=true']\n"
                ),
                "new": (
                    "    # Thin LTO across Mesa/Turnip translation units (cross targets only; the host keeps debugoptimized).\n"
                    "    options += ['-Dlibunwind=disabled', '-Dlmsensors=disabled', '-Dvalgrind=disabled', '-Dexpat=disabled',\n"
                    "                '-Dzstd=disabled', '-Dbuildtype=release', '-Db_ndebug=true']\n"
                    "    if os.environ.get('SHENG_TURNIP_THINLTO', '1') != '0':\n"
                    "        options += ['-Db_lto=true', '-Db_lto_mode=thin']\n"
                ),
            },
        ],
    },
    {
        "rel": "scripts/build-air-nir-ios.py",
        "edits": [
            {
                "id": "air-nir-cross-flags",
                "old": "flags=['-target','arm64-apple-ios17.0','-isysroot',sdk,'-fstack-protector-strong']\n",
                "new": (
                    "mtune=os.environ.get('SHENG_MTUNE_FLAG','-mtune=cortex-x3')\n"
                    "flags=['-target','arm64-apple-ios17.0','-isysroot',sdk,'-fstack-protector-strong',"
                    "'-fno-math-errno','-fno-trapping-math','-mno-outline-atomics']\n"
                    "if mtune:flags.append(mtune)\n"
                ),
            },
            {
                "id": "air-nir-release-lto",
                "old": (
                    "    '-Dbuildtype=debugoptimized','-Db_ndebug=false','-Doffline-air-nir-dir='+str(ROOT/'kits/AirNir'),\n"
                    "    '-Doffline-air-nir-llvm-config='+str(wrapper)]\n"
                ),
                "new": (
                    "    '-Dbuildtype=release','-Db_ndebug=true','-Doffline-air-nir-dir='+str(ROOT/'kits/AirNir'),\n"
                    "    '-Doffline-air-nir-llvm-config='+str(wrapper)]\n"
                    "if os.environ.get('SHENG_AIR_NIR_THINLTO', '1') != '0':\n"
                    "    options+=['-Db_lto=true','-Db_lto_mode=thin']\n"
                ),
            },
        ],
    },
    {
        "rel": "scripts/build-adreno-metal-plugin.py",
        "edits": [
            {
                "id": "plugin-import-os",
                "old": "import json\nimport plistlib\n",
                "new": "import json\nimport os\nimport plistlib\n",
            },
            {
                "id": "plugin-cxx-flags-and-thinlto-gate",
                "old": (
                    "base = ['xcrun', 'clang', '-target', {'ios': 'arm64-apple-ios17.0', 'ios27': 'arm64e-apple-ios27.0', 'macos27': 'arm64e-apple-macos27.0'}[args.target], '-isysroot', sdk, '-O2', '-g', '-Wall', '-Wextra', '-Werror',\n"
                    "        '-fstack-protector-strong']\n"
                ),
                "new": (
                    "# Keep -g for crash symbolication (rust-pac-rewrite.py consumes the linker map, not dSYM); strip -x below\n"
                    "# strips debug/symbol tables from the shipped bundle. Never -ffast-math (Metal shader math must stay IEEE-safe).\n"
                    "base = ['xcrun', 'clang', '-target', {'ios': 'arm64-apple-ios17.0', 'ios27': 'arm64e-apple-ios27.0', 'macos27': 'arm64e-apple-macos27.0'}[args.target], '-isysroot', sdk, '-O3', '-g', '-fno-math-errno', '-fno-trapping-math', '-Wall', '-Wextra', '-Werror',\n"
                    "        '-fstack-protector-strong', '-mno-outline-atomics']\n"
                    "mtune = os.environ.get('SHENG_MTUNE_FLAG', '-mtune=cortex-x3')\n"
                    "if mtune:\n"
                    "    base.append(mtune)\n"
                    "if os.environ.get('SHENG_PLUGIN_THINLTO') == '1':\n"
                    "    base += ['-flto=thin']\n"
                ),
            },
        ],
    },
    {
        "rel": "scripts/build-adreno-metal-bridge.py",
        "edits": [
            {
                "id": "bridge-release-no-debuginfo",
                "old": "    '[profile.release]', 'panic = \"unwind\"', 'debug = 1', 'lto = \"fat\"', 'codegen-units = 1', '',\n",
                "new": "    '[profile.release]', 'panic = \"unwind\"', 'debug = 0', 'lto = \"fat\"', 'codegen-units = 1', '',\n",
            },
        ],
    },
]

DEVICE_FILES = [
    {
        "rel": "scripts/build-sheng-audio-hal.py",
        "edits": [
            {
                "id": "audio-hal-import-os",
                "old": "import json\nimport plistlib\n",
                "new": "import json\nimport os\nimport plistlib\n",
            },
            {
                "id": "audio-hal-opt-flags-dead-strip",
                "old": (
                    "    subprocess.run(['xcrun', 'clang', '-target', target, '-isysroot', mac if macos else ios, '-I', tmp, '-I', str(PACKAGE), '-O2', '-g0',\n"
                    "                    '-Wall', '-Wextra', '-Werror', '-bundle', '-fvisibility=hidden', '-framework', 'CoreFoundation', '-framework', 'IOKit',\n"
                    "                    str(ROOT / 'hal/ShengAudioPlugIn.c'), '-o', str(executable)], check=True)\n"
                ),
                "new": (
                    "    mtune = os.environ.get('SHENG_MTUNE_FLAG', '-mtune=cortex-x3')\n"
                    "    audio_flags = ['xcrun', 'clang', '-target', target, '-isysroot', mac if macos else ios, '-I', tmp, '-I', str(PACKAGE), '-O3', '-g0',\n"
                    "                   '-fno-math-errno', '-fno-trapping-math', '-mno-outline-atomics', '-Wl,-dead_strip',\n"
                    "                   '-Wall', '-Wextra', '-Werror', '-bundle', '-fvisibility=hidden', '-framework', 'CoreFoundation', '-framework', 'IOKit']\n"
                    "    if mtune:\n"
                    "        audio_flags.append(mtune)\n"
                    "    subprocess.run(audio_flags + [str(ROOT / 'hal/ShengAudioPlugIn.c'), '-o', str(executable)], check=True)\n"
                ),
            },
        ],
    },
]


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def process_tree(label, root, specs, check_only):
    root = Path(root)
    total = 0
    ok = 0
    missing = []
    mutated = 0
    for spec in specs:
        path = root / spec["rel"]
        total += len(spec["edits"])
        print(f"[{label}] {spec['rel']}")
        if not path.is_file():
            print(f"  ERROR: missing file: {path}")
            missing.append(f"{label}:{spec['rel']}:<file>")
            continue
        # Bytes I/O preserves the original LF line endings on Windows too.
        original = path.read_bytes().decode("utf-8")
        before_hash = sha256_text(original)
        text = original
        for edit in spec["edits"]:
            old = edit["old"]
            new = edit["new"]
            if new in text:
                print(f"  {edit['id']}: ALREADY APPLIED")
                ok += 1
            elif old in text:
                count = text.count(old)
                if count != 1:
                    print(f"  ERROR: {edit['id']}: anchor matched {count} times (must be unique)")
                    missing.append(f"{label}:{spec['rel']}:{edit['id']}:ambiguous")
                    continue
                if check_only:
                    print(f"  {edit['id']}: MATCH (would apply)")
                else:
                    text = text.replace(old, new, 1)
                    print(f"  {edit['id']}: APPLIED")
                ok += 1
            else:
                print(f"  ERROR: {edit['id']}: anchor not found and edit not already applied")
                missing.append(f"{label}:{spec['rel']}:{edit['id']}:missing")
        if not check_only and text != original:
            path.write_bytes(text.encode("utf-8"))
            after_hash = sha256_text(path.read_bytes().decode("utf-8"))
            assert after_hash != before_hash
            mutated += 1
    return total, ok, missing, mutated


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--core", type=Path, help="Path to build-ref/core (or its checkout/worktree)")
    parser.add_argument("--device", type=Path, help="Path to UniXNU-sheng")
    parser.add_argument("--check-only", action="store_true", help="verify anchors without modifying files")
    args = parser.parse_args()
    if not args.core and not args.device:
        parser.error("at least one of --core or --device is required")

    total = 0
    ok = 0
    missing = []
    mutated = 0
    if args.core:
        t, o, m, mu = process_tree("core", args.core, CORE_FILES, args.check_only)
        total += t
        ok += o
        missing += m
        mutated += mu
    if args.device:
        t, o, m, mu = process_tree("device", args.device, DEVICE_FILES, args.check_only)
        total += t
        ok += o
        missing += m
        mutated += mu

    if missing:
        print(f"\nFAIL: {ok}/{total} anchors resolved; problems:")
        for item in missing:
            print("  - " + item)
        return 1
    if args.check_only:
        print(f"\nPASS: {ok}/{total} anchors matched (check-only; 0 files mutated)")
    else:
        print(f"\nPASS: {ok}/{total} anchors resolved ({mutated} files updated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
