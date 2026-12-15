# Userspace Compiler Optimizations (`userspace-opt`)

Idempotent, anchor-verified patcher for the five userspace build scripts (Mesa Turnip, AIR/NIR
compiler, Adreno Metal plugin/bridge, and Sheng Audio HAL). It lives in its own directory and
does **not** modify kernel files, `prepare.py`, `.github/workflows/*`, `build-ref/core`, or
`UniXNU-sheng` unless explicitly invoked against them.

## Usage

```bash
# Dry-run verification (zero mutations; exits nonzero on any missing/ambiguous anchor)
python userspace-opt/apply_userspace_compiler_opts.py --check-only \
  --core "E:\desktop\Sheng Macos\build-ref\core" \
  --device "E:\desktop\Sheng Macos\review-20261207\UniXNU-sheng"

# Apply (safe to re-run; already-applied edits are skipped)
python userspace-opt/apply_userspace_compiler_opts.py \
  --core "E:\desktop\Sheng Macos\build-ref\core" \
  --device "E:\desktop\Sheng Macos\review-20261207\UniXNU-sheng"
```

Valid for `build-ref/core` at both pinned revisions `13774047` and `46e73313` (the four target
scripts are identical at both commits).

## What is patched

### `core/scripts/build-turnip-darwin.py`
- Cross `flags`: `-O3 -mtune=cortex-x3 -fno-math-errno -fno-trapping-math` (never `-ffast-math`).
- Separate `link_flags = flags + ['-Wl,-dead_strip']` so dead-stripping applies only to
  `*_link_args` in the generated cross file. The script's post-link check for the exported
  `vk_icdGetInstanceProcAddr` symbol remains the export-preservation guard.
- Meson options: `-Db_lto=true -Db_lto_mode=thin` (cross targets only; host stays debugoptimized).

### `core/scripts/build-air-nir-ios.py`
- `-Dbuildtype=release`, `-Db_ndebug=true` (was `debugoptimized` / `false`).
- Cross `flags`: `-mtune=cortex-x3 -fno-math-errno -fno-trapping-math`.
- Meson options: `-Db_lto=true -Db_lto_mode=thin`. Remove these two entries if thin LTO with the
  static LLVM archives proves incompatible on a specific host toolchain.

### `core/scripts/build-adreno-metal-plugin.py`
- C/ObjC++ frontend `base` flags: `-O2` → `-O3 -mtune=cortex-x3 -fno-math-errno -fno-trapping-math`.
- `-g` is deliberately kept: `rust-pac-rewrite.py` (arm64e) consumes the linker map/dSYM symbols,
  and `strip -x` at line 125 strips debug/symbol tables from the shipped bundle anyway.
- Optional thin LTO: set `SHENG_PLUGIN_THINLTO=1` to append `-flto=thin`. Verify
  `rust-pac-rewrite.py` map compatibility before enabling in CI; default is off.
- Existing `-Wl,-dead_strip` on the plugin link line is unchanged.

### `core/scripts/build-adreno-metal-bridge.py`
- Cargo release profile: `debug = 1` → `debug = 0`. Keeps `panic = "unwind"`, `lto = "fat"`,
  `codegen-units = 1`, and `sha2` `asm` feature.
- This script emits only a static library (`libadreno_metal_bridge.a`), no dylib; the final
  plugin executable is still `strip -x`'d by `build-adreno-metal-plugin.py` (line 125).

### `device/scripts/build-sheng-audio-hal.py`
- Clang flags: `-O2` → `-O3 -mtune=cortex-x3 -fno-math-errno -fno-trapping-math`, plus
  `-Wl,-dead_strip`. Keeps `-g0 -fvisibility=hidden`.

## Design notes
- 9 exact anchors total (3 Turnip, 2 AIR/NIR, 2 plugin, 1 bridge, 1 Audio HAL).
- Every edit requires a unique anchor match; check-only reports `MATCH (would apply)` or
  `ALREADY APPLIED` and exits nonzero if any anchor is missing or ambiguous.
- Patched files remain valid Python; patching uses byte-preserving I/O so original LF line endings and file mode are unchanged on Windows.
