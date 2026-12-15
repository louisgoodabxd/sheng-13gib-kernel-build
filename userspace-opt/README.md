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

## Environment switches

| Variable | Default | Behavior |
|---|---|---|
| `SHENG_MTUNE_FLAG` | `-mtune=cortex-x3` | Tuning flag appended to compile flags in all four clang-driven scripts (Turnip, AIR/NIR, Adreno Metal plugin, Sheng Audio HAL). Set to an empty string (`""`) to omit the flag, or to another flag such as `-mtune=cortex-a710` when using a probed fallback CPU target. |
| `SHENG_TURNIP_THINLTO` | `0` (disabled; opt-in) | Set to `1` to add `-Db_lto=true -Db_lto_mode=thin` to Turnip's cross Meson options. Mesa `meson.build:52` explicitly rejects `-Db_lto=true` (`Building Mesa with LTO is not supported`), so this is off by default. |
| `SHENG_AIR_NIR_THINLTO` | `0` (disabled; opt-in) | Set to `1` to add `-Db_lto=true -Db_lto_mode=thin` to the AIR/NIR Meson options. AIR/NIR also builds from `.cache/mesa-work/meson.build:52`, which rejects LTO, so this is off by default. |
| `SHENG_PLUGIN_THINLTO` | unset (off) | Set to `1` to append `-flto=thin` to the Adreno Metal plugin's clang base flags. Verify `rust-pac-rewrite.py` linker-map compatibility before enabling in CI. |

## What is patched

### `core/scripts/build-turnip-darwin.py`
- Cross compile `flags`: `-O3 -fno-math-errno -fno-trapping-math -mno-outline-atomics`, plus the
  `SHENG_MTUNE_FLAG` value (default `-mtune=cortex-x3`) only when non-empty. Never `-ffast-math`.
- Separate clean `link_flags = ['-target', triple, '-isysroot', sdk, '-fstack-protector-strong',
  '-Wl,-dead_strip']` for `*_link_args` in the generated cross file, so compile-only flags
  (`-O3`, `-fno-math-errno`, `-fno-trapping-math`, `-mtune=...`, `-mno-outline-atomics`) are not
  passed to the linker. The script's post-link check for the exported `vk_icdGetInstanceProcAddr`
  symbol remains the export-preservation guard.
- Meson options: `-Db_lto=true -Db_lto_mode=thin` (cross targets only; host stays debugoptimized),
  opt-in only via `SHENG_TURNIP_THINLTO=1`. Mesa `meson.build:52` explicitly rejects
  `-Db_lto=true`, so this is disabled by default.

### `core/scripts/build-air-nir-ios.py`
- `-Dbuildtype=release`, `-Db_ndebug=true` (was `debugoptimized` / `false`).
- Cross compile `flags`: `-fno-math-errno -fno-trapping-math -mno-outline-atomics`, plus the
  `SHENG_MTUNE_FLAG` value when non-empty.
- Meson options: `-Db_lto=true -Db_lto_mode=thin`, opt-in only via `SHENG_AIR_NIR_THINLTO=1`.
  AIR/NIR builds from the same `.cache/mesa-work/meson.build:52` that rejects `-Db_lto=true`, so
  this is disabled by default.

### `core/scripts/build-adreno-metal-plugin.py`
- Adds `import os` for the environment gates and `SHENG_MTUNE_FLAG`.
- C/ObjC++ frontend `base` flags: `-O2` → `-O3 -fno-math-errno -fno-trapping-math
  -mno-outline-atomics`, plus the `SHENG_MTUNE_FLAG` value when non-empty.
- `-g` is deliberately kept for crash symbolication; `rust-pac-rewrite.py` (arm64e) consumes the
  linker map, not the dSYM, and `strip -x` at line 125 strips debug/symbol tables from the shipped
  bundle anyway.
- Optional thin LTO: set `SHENG_PLUGIN_THINLTO=1` to append `-flto=thin`. Verify
  `rust-pac-rewrite.py` map compatibility before enabling in CI; default is off.
- Existing `-Wl,-dead_strip` on the plugin link line is unchanged.

### `core/scripts/build-adreno-metal-bridge.py`
- Cargo release profile: `debug = 1` → `debug = 0`. Keeps `panic = "unwind"`, `lto = "fat"`,
  `codegen-units = 1`, and `sha2` `asm` feature.
- This script emits only a static library (`libadreno_metal_bridge.a`), no dylib; the final
  plugin executable is still `strip -x`'d by `build-adreno-metal-plugin.py` (line 125).

### `device/scripts/build-sheng-audio-hal.py`
- Adds `import os` for the environment gate and `SHENG_MTUNE_FLAG`.
- Clang flags: `-O2` → `-O3 -fno-math-errno -fno-trapping-math -mno-outline-atomics
  -Wl,-dead_strip`, plus the `SHENG_MTUNE_FLAG` value when non-empty. Keeps `-g0` and
  `-fvisibility=hidden`.

## Design notes
- 10 exact anchors total (3 Turnip, 2 AIR/NIR, 2 plugin, 1 bridge, 2 Audio HAL).
- Every edit requires a unique anchor match; check-only reports `MATCH (would apply)` or
  `ALREADY APPLIED` and exits nonzero if any anchor is missing or ambiguous.
- Patched files remain valid Python; patching uses byte-preserving I/O so original LF line endings and file mode are unchanged on Windows.
