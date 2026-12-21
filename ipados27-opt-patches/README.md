# iPadOS 27 extreme-opt patches (Apple Xcode / macOS CI)

Derived from the locally verified `kernel-opt/patches/` set, stripped of all
Linux-only changes (`unixnu-linux-cross.patch` is not used here; the upstream
Apple Full-LTO reference build `build-fileset-release-reference.py --lto`
keeps its native macOS behaviour untouched):

- `unixnu-ipados27-opt.patch` — applied to `UniXNU/UniXNU@main`:
  LTO guards + `.compile-flags-mode` fingerprint + PRE_LTO bootstrap support
  in `scripts/unixnu/kernel.py`, `kernel_target.py`, `xnu_symbols.py`;
  `-flto*`/`BUILT_LTO` filtering in all kernel archive replay scripts;
  `build-xnu-4k-baseline.sh` LTO passthrough, arm64e skip of the
  `-march=armv8.1-a` downgrade for copyio/pcb/platform_tests, `fbt_arm.o`
  `-fno-lto -O2` (inline-asm label cloning at -O3);
  `build-corecrypto-14.py` / `build-libpthread-kernel.py` at `-O3` with the
  `-mtune` flag taken from `$UNIXNU_MTUNE` (Apple-clang probe; libpthread's
  `-DMACH_ASSERT=1 -DDEBUG=1 -mno-implicit-float` untouched);
  the `macos-perf-strip-dev-overhead{,-extreme}` XNU patches added to the
  iPadOS 27.0.1-24A446 series (no `config_dtrace`/`zleaks` removal, no
  stack-protector stripping).
- `sheng-ipados27-opt.patch` — applied to `UniXNU/UniXNU-sheng@main`:
  `-flto*`/`BUILT_LTO` filtering in the device replay scripts, non-OSX
  guards in `LegacyDisplayProbe.cpp`/`ShengDp.cpp`, hot paths at `$UNIXNU_HOT_OPT` (default `-O3`, `-O2` on the honest fallback) in
  `build-gop-legacy-display-27.py` (cold probes stay `-Os`/`-Oz`).
  Regenerated against current upstream `main`: the `build-qcom-camera.py`
  hunk was dropped (file no longer exists upstream) and the defconfig hunks
  were dropped on purpose — the workflow writes
  `configs/sheng_ipados27_defconfig` dynamically (no `-march`, probe-gated
  `-mtune`, chosen `-O` level / LTO mode / inline threshold).
- `ath12k-submodule-fixes.patch` — applied inside the `Ath12kWifi` submodule
  only when `git apply --check` passes; skipped when upstream already fixed it.
- `write-defconfig.py` — workflow helper that stamps the effective
  optimisation config into the device defconfig.
- `gates.py` — zero-trust acceptance gates + `manifest.json` generation
  (prelink policy untouched, flag audit, XnuPrelink layout, objdump audit).

No handicapping flags anywhere: no `-inline-threshold=0`, no
`-fno-unroll-loops`, no inlining/unrolling suppression of any kind.
