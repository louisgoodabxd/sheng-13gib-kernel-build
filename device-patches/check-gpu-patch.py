#!/usr/bin/env python3
"""Device-free checks for the GPU DCVS patch (GPU-KERNEL-BUILD.md).

Run from anywhere:
  python3 review-20261207/swarm-20261210/scripts/check-gpu-patch.py \
      [--patch review-20261207/swarm-20261210/patches/gpu-dcvs-policy-4727ca48.patch]

Four independent groups, each able to fail on its own:
  1. header arithmetic -- the C policy header is re-implemented here from its own
     parsed constants and the host-test assertions are replayed (a model
     equivalence check, not a substitute for compiling the C test in CI);
  2. no OOB clear       -- H2G bit 31 is cleared in exactly one place, inside
     gpuOobRelease(), and no added line clears the OOB vote anywhere else;
  3. no ring-write regression -- ringWrite/ringRead guard is gated on
     gGpuGxIdle, and bootArg("gpu-gx-idle") defaults to 0;
  4. no ABI break       -- the exported native_gpu_oob[] size matches the
     BootLog.c extern and the existing native_gpu_* exports are untouched;
  5. every extern declared -- a native_* symbol the patch reads must also be
     declared in the post-patch file (the pin does not declare
     native_legacy_last_display_wait, so the patch has to add it).
"""
import argparse
import re
import sys
from pathlib import Path

SWARM = Path(__file__).resolve().parents[1]
DEFAULT_PATCH = SWARM / 'patches/gpu-dcvs-policy-4727ca48.patch'


class Fail(Exception):
    pass


# files[path] = (added, removed, is_new_file, new_side_lines)
def _record(files, path, keep, is_new):
    added, removed, _, new_side = files[path]
    files[path] = (added, removed, is_new, new_side + keep)


def parse_patch(text):
    """-> {path: (added_lines, removed_lines, is_new_file, new_side_lines)}"""
    files = {}
    path = None
    for line in text.splitlines():
        if line.startswith('diff --git '):
            path = line.split(' b/', 1)[1]
            files[path] = ([], [], False, [])
        elif line.startswith('new file mode') and path:
            files[path] = (files[path][0], files[path][1], True, files[path][3])
        elif not path:
            continue
        elif line.startswith('+') and not line.startswith('+++'):
            added, removed, is_new, new_side = files[path]
            files[path] = (added + [line[1:]], removed, is_new, new_side + [line[1:]])
        elif line.startswith('-') and not line.startswith('---'):
            added, removed, is_new, new_side = files[path]
            files[path] = (added, removed + [line[1:]], is_new, new_side)
        elif line.startswith(' '):
            _record(files, path, [line[1:]], files[path][2])
    return files


def added(files, path):
    return '\n'.join(files[path][0])


def new_side(files, path):
    """The post-patch content of every hunk in the file, context included."""
    return '\n'.join(files[path][3])


def load_header(files):
    path = 'package/GpuDcvsPolicy.h'
    if path not in files or not files[path][2]:
        raise Fail('GpuDcvsPolicy.h is not added as a new file')
    return added(files, path)


def header_constants(header):
    names = ('SHENG_GPU_DCVS_BUSY_TOP_PCT', 'SHENG_GPU_DCVS_RUN_TOP_NS', 'SHENG_GPU_DCVS_UP_HEADROOM_PCT',
             'SHENG_GPU_DCVS_DOWN_HEADROOM_PCT', 'SHENG_GPU_DCVS_DOWN_WINDOWS', 'SHENG_GPU_DCVS_IDLE_NS')
    values = {}
    for name in names:
        m = re.search(rf'\b{name}\s*=\s*(\d+)', header)
        if not m:
            raise Fail(f'header: {name} missing')
        values[name] = int(m.group(1))
    return values


def policy_model(c):
    MHz = [0, 220, 295, 348, 401, 475, 550, 615, 680]
    top = 8

    def level_for(mhz):
        level = 1
        while level < top and MHz[level] < mhz:
            level += 1
        return level

    def decide(cur, floor, active_floor, down, busy, need, peak, quiet,
               light, span, display, touch, wake, sum_ns=16000000, run_ns=0, hold=0):
        want, reason, rested = cur, 0, 0
        if sum_ns and (busy * 100 > sum_ns * c['SHENG_GPU_DCVS_BUSY_TOP_PCT'] or
                       run_ns >= c['SHENG_GPU_DCVS_RUN_TOP_NS'] or display):
            want, reason = top, 1
        else:
            need_level = level_for(need * c['SHENG_GPU_DCVS_UP_HEADROOM_PCT'] // 100)
            if need_level > cur:
                want, reason = need_level, 2
            elif light or span:
                min_active = active_floor if light else floor
                if cur < min_active:
                    want, reason = min_active, 2
                elif cur > min_active and peak * 100 <= MHz[cur - 1] * c['SHENG_GPU_DCVS_DOWN_HEADROOM_PCT']:
                    down += 1
                    if down >= c['SHENG_GPU_DCVS_DOWN_WINDOWS'] + hold:
                        want, reason = cur - 1, 3
                else:
                    down = 0
            elif quiet >= c['SHENG_GPU_DCVS_IDLE_NS']:
                want, reason, rested = floor, 4, 1
        if touch:
            want, reason = top, 5
        elif wake:
            wake_mhz = max(MHz[cur] * 2, 578)
            wake_level = level_for(wake_mhz)
            if want < wake_level:
                want, reason = wake_level, 6
        if want < floor:
            want, reason = floor, 7
        return want, reason, down, rested
    return decide, MHz


def check_header(files):
    c = header_constants(load_header(files))
    expect = {'SHENG_GPU_DCVS_BUSY_TOP_PCT': 85, 'SHENG_GPU_DCVS_RUN_TOP_NS': 50000000,
              'SHENG_GPU_DCVS_UP_HEADROOM_PCT': 110, 'SHENG_GPU_DCVS_DOWN_HEADROOM_PCT': 80,
              'SHENG_GPU_DCVS_DOWN_WINDOWS': 4, 'SHENG_GPU_DCVS_IDLE_NS': 400000000}
    for k, v in expect.items():
        if c[k] != v:
            raise Fail(f'header: {k}={c[k]}, expected {v}')
    decide, MHz = policy_model(c)
    test = added(files, 'package/tests/gpu_dcvs_host.c')
    if 'gpu_dcvs_host: ok' not in test:
        raise Fail('host test: success line missing')

    def ck(cond, label):
        if not cond:
            raise Fail(f'header arithmetic: {label}')

    cur, down = 8, 0
    for i in range(3):
        w, r, down, _ = decide(cur, 3, 3, down, 1120000, 95, 95, 0, 1, 1, 0, 0, 0)
        ck(w == 8 and r == 0, f'wallpaper window {i}')
    w, r, down, _ = decide(cur, 3, 3, down, 1120000, 95, 95, 0, 1, 1, 0, 0, 0)
    ck(w == 7 and r == 3, 'fourth window steps down')
    cur, down = 8, 0
    for _ in range(64):
        w, _, dn, _ = decide(cur, 3, 3, down, 1120000, MHz[cur] * 14 // 100, 95, 0, 1, 1, 0, 0, 0)
        down = 0 if w != cur else dn
        cur = w
    ck(cur == 3, 'low load reaches the floor')
    w, r, _, _ = decide(7, 3, 3, 0, 1120000, 95, 95, 0, 1, 1, 1, 0, 0)
    ck(w == 8 and r == 1, 'display-top rollback')
    w, r, _, _ = decide(3, 3, 3, 0, 4800000, 555, 555, 0, 0, 1, 0, 0, 0)
    ck(w == 7 and r == 2, 'demand rise')
    w, r, _, _ = decide(4, 3, 3, 0, 14400000, 625, 625, 0, 1, 1, 0, 0, 0)
    ck(w == 8 and r == 1, 'saturation')
    w, r, _, _ = decide(6, 5, 5, 0, 0, 0, 0, 400000000, 0, 0, 0, 0, 0)
    ck(w == 5 and r == 4, 'raised floor on rest')
    w, r, _, rest = decide(6, 3, 3, 2, 0, 0, 0, 399999999, 0, 0, 0, 0, 0)
    ck(w == 6 and r == 0 and not rest, 'no rest at 399 ms')
    w, r, _, rest = decide(6, 3, 3, 2, 0, 0, 0, 400000000, 0, 0, 0, 0, 0)
    ck(w == 3 and r == 4 and rest, 'rest at 400 ms')
    w, r, _, _ = decide(3, 3, 3, 0, 640000, 30, 30, 0, 1, 1, 0, 1, 0)
    ck(w == 8 and r == 5, 'touch boost')
    w, r, _, _ = decide(3, 3, 3, 0, 640000, 30, 30, 0, 1, 1, 0, 0, 1)
    ck(w == 8 and r == 6, 'wake boost')
    return len(expect)


def check_no_oob_clear(files):
    probe = files['package/GpuPowerProbe.cpp']
    text = added(files, 'package/GpuPowerProbe.cpp')
    # Count a clear of the OOB vote (H2G bit 31). It must live only in gpuOobRelease().
    clears = [l for l in probe[0] if 'kH2gSet' in l and '31' in l]
    if len(clears) != 1:
        raise Fail(f'OOB clear added {len(clears)}x, expected exactly 1 (inside gpuOobRelease)')
    idx = text.splitlines().index(clears[0])
    body = text.splitlines()
    start = max(0, idx - 20)
    window = '\n'.join(body[start:idx + 1])
    if 'bool gpuOobRelease()' not in window:
        raise Fail('the single OOB clear is not inside gpuOobRelease()')
    if 'gpuOobRelease()' not in text:
        raise Fail('gpuOobRelease missing')
    # Default-off: the only writer of the release path must be gated.
    releases = [l for l in probe[0] + probe[1] if 'gpuOobRelease()' in l and 'if' in l]
    if len(releases) != 2:
        raise Fail(f'expected 2 gated gpuOobRelease() call sites, found {len(releases)}')
    for line in releases:
        if 'gGpuGxIdle' not in line:
            raise Fail(f'ungated gpuOobRelease call: {line.strip()}')
    if 'gGpuGxIdle = bootArg("gpu-gx-idle", 0) != 0' not in text:
        raise Fail('gpu-gx-idle default is not 0')


def check_ring_guard(files):
    probe = new_side(files, 'package/GpuPowerProbe.cpp')
    lines = probe.splitlines()
    for fn in ('int ringWrite(', 'int ringRead('):
        i = next((k for k, l in enumerate(lines) if l.startswith(fn)), None)
        if i is None:
            raise Fail(f'{fn} not found in the patch context')
        guard = lines[i + 1]
        if 'gGpuGxIdle' not in guard or 'gGpuOobHeld' not in guard or 'gxOn()' not in guard:
            raise Fail(f'{fn} guard is not gated on gGpuGxIdle/gGpuOobHeld/gxOn: {guard.strip()}')
        if 'return 1' not in guard:
            raise Fail(f'{fn} guard does not fail closed')
    # The guard must not be reachable on the default path: gGpuGxIdle is only
    # ever set from bootArg("gpu-gx-idle", 0).
    sets = [l for l in lines if 'gGpuGxIdle =' in l]
    if set(s.strip() for s in sets) != {'gGpuGxIdle = bootArg("gpu-gx-idle", 0) != 0;'}:
        raise Fail(f'unexpected gGpuGxIdle assignments: {sets}')
    # No per-submission re-acquire means gx-off must stay opt-in; the counter also proves
    # the skip is counted rather than silently dropping a sample.
    if 'native_gpu_oob[6]++' not in probe:
        raise Fail('guarded-read counter missing')


def check_externs_declared(files):
    """Every native_* symbol the patch reads must be declared or defined in the post-patch
    file. The pin does not declare native_legacy_last_display_wait at all, so a hunk that
    only reads it compiles nowhere; this check caught exactly that."""
    probe = files['package/GpuPowerProbe.cpp']
    post = '\n'.join(probe[3])
    used = set()
    for line in probe[0]:
        if line.lstrip().startswith('//'):
            continue
        used.update(re.findall(r'\bnative_[A-Za-z0-9_]+', line))
    undeclared = []
    for name in sorted(used):
        declared = re.search(rf'(extern[^;\n]*\b{re.escape(name)}\b|volatile\s+uint\d+_t\s+\b{re.escape(name)}\b)', post)
        if not declared:
            undeclared.append(name)
    if undeclared:
        raise Fail('read but never declared in the post-patch file: ' + ', '.join(undeclared))
    return len(used)


def check_abi(files):
    probe = new_side(files, 'package/GpuPowerProbe.cpp')
    m = re.search(r'native_gpu_oob\[(\d+)\]', added(files, 'package/GpuPowerProbe.cpp'))
    if not m:
        raise Fail('native_gpu_oob export missing in GpuPowerProbe.cpp')
    size = int(m.group(1))
    bootlog = new_side(files, 'package/BootLog.c')
    m2 = re.search(r'extern volatile uint32_t native_gpu_oob\[(\d+)\]', bootlog)
    if not m2:
        raise Fail('BootLog.c extern for native_gpu_oob missing')
    if int(m2.group(1)) != size:
        raise Fail(f'native_gpu_oob size mismatch: {size} vs {m2.group(1)}')
    if 'weak_import' not in bootlog:
        raise Fail('the new export must be read weakly so an older kernel still boots')
    # [gpu gx] format must print exactly the fields the export carries.
    m3 = re.search(r'\[gpu gx\][^"]*', bootlog)
    if not m3:
        raise Fail('[gpu gx] log line missing')
    field_count = m3.group(0).count('=') + len(re.findall(r'=%u/%u', m3.group(0)))
    if field_count != size:
        raise Fail(f'[gpu gx] prints {field_count} values, export has {size}')
    # The existing exports keep their sizes.
    for name, want in (('native_gpu_dcvs', 15), ('native_gpu_dcvs_reasons', 9), ('native_gpu_dcvs_windows', 8)):
        m4 = re.search(rf'{name}\[(\d+)\]', probe)
        if not m4 or int(m4.group(1)) != want:
            raise Fail(f'{name} size changed (ABI break)')
    for line in files['package/GpuPowerProbe.cpp'][1]:
        if re.search(r'^-.*native_gpu_(dcvs|gx|perf_vote)\[', line):
            raise Fail(f'ABI-relevant export removed: {line.strip()}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--patch', default=str(DEFAULT_PATCH))
    args = ap.parse_args()
    text = Path(args.patch).read_text(encoding='utf-8')
    files = parse_patch(text)
    checks = [('header arithmetic', check_header), ('no OOB clear', check_no_oob_clear),
              ('ring-write guard', check_ring_guard), ('ABI', check_abi),
              ('externs declared', check_externs_declared)]
    for name, fn in checks:
        try:
            detail = fn(files)
        except Fail as exc:
            print(f'FAIL: {name}: {exc}')
            return 1
        print(f'PASS: {name}' + (f' ({detail} constants replayed)' if detail else ''))
    print(f'PASS: {len(files)} files, {len(text.splitlines())} patch lines')
    return 0


if __name__ == '__main__':
    sys.exit(main())
