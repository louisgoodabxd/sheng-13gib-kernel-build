#!/usr/bin/env python3
"""Stage-3 XNU hot -O3 / cold -Oz object lists.

This module patches ``scripts/build-xnu-4k-baseline.sh`` (pinned core commit
137740473de6ce9026484f69eb3c5d1703cf77ee) to:

  * promote 54 verified hot XNU objects to
    ``-O3 -fno-vectorize -fno-slp-vectorize`` (keeping XNU's
    ``-DVM_UNSAFE_TYPES`` on the 10 VM objects and preserving the existing
    per-object flags on ubc_subr.o, zalloc.o, copyio.o and pcb.o);
  * compile 35 verified cold diagnostic/KDP/dtrace/audit/tests objects with
    ``-Oz -moutline``;
  * preserve the Stage-2 ``DEPLOYMENT_LINKER_FLAGS`` order-file plumbing.

Environment gates in the generated shell:
  SHENG_XNU_HOT_O3=1         hot objects -> -O3 flags (0 -> -O2 fallback)
  SHENG_COLD_OZ_MOUTLINE=1   cold objects -> -Oz -moutline
  SHENG_ENABLE_ORDER_FILE=1  -Wl,-order_file,<ci-root>/compiler-opt/kernel.order

The transform is pure Python 3 stdlib and idempotent on raw, Stage-1-prepared
(``prepare.py``) and already-Stage-3-patched inputs.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


XNU_ORDER_COMMIT = "137740473de6ce9026484f69eb3c5d1703cf77ee"
XNU_BUILD_SCRIPT = "scripts/build-xnu-4k-baseline.sh"


class PatchError(RuntimeError):
    """Raised when an expected exact anchor is missing or ambiguous."""


# ---------------------------------------------------------------------------
# Verified XNU object lists (89 unique objects: 54 hot + 35 cold)
# ---------------------------------------------------------------------------

HOT_VM_OBJECTS = (
    "vm_fault.o",
    "vm_map.o",
    "vm_object.o",
    "vm_pageout.o",
    "vm_compressor.o",
    "vm_resident.o",
    "vm_kern.o",
    "vm_compressor_backing_store.o",
    "vm_compressor_pager.o",
    "vm_compressor_algorithms.o",
)

HOT_EXISTING_SPECIAL = (
    "ubc_subr.o",
    "zalloc.o",
    "copyio.o",
    "pcb.o",
)

HOT_CLEAN_OBJECTS = (
    "pmap.o",
    "sched_prim.o",
    "sched_clutch.o",
    "sched_dualq.o",
    "thread.o",
    "thread_act.o",
    "task.o",
    "turnstile.o",
    "waitq.o",
    "timer.o",
    "timer_call.o",
    "thread_call.o",
    "pthread_shims.o",
    "locks_arm.o",
    "locks.o",
    "sleh.o",
    "ipc_kmsg.o",
    "ipc_mqueue.o",
    "ipc_right.o",
    "ipc_port.o",
    "ipc_space.o",
    "ipc_object.o",
    "ipc_kobject.o",
    "mach_msg.o",
    "syscall_subr.o",
    "kalloc.o",
    "clock.o",
    "rtclock.o",
    "vfs_subr.o",
    "vfs_cache.o",
    "vfs_vnops.o",
    "vfs_lookup.o",
    "vfs_syscalls.o",
    "vfs_bio.o",
    "vfs_attrlist.o",
    "sys_generic.o",
    "kern_event.o",
    "kern_descrip.o",
    "kern_sig.o",
    "kern_time.o",
)

COLD_OBJECTS = (
    "kdp.o",
    "kdp_common.o",
    "kdp_core.o",
    "kdp_machdep.o",
    "kdp_serial.o",
    "kdp_udp.o",
    "kdp_vm.o",
    "processor_core.o",
    "dtrace.o",
    "dtrace_glue.o",
    "dtrace_isa.o",
    "dtrace_ptss.o",
    "dtrace_subr.o",
    "dtrace_subr_arm.o",
    "fasttrap.o",
    "fasttrap_isa.o",
    "sdt.o",
    "sdt_arm.o",
    "sdt_subr.o",
    "systrace.o",
    "systrace_args.o",
    "audit.o",
    "kdebug.o",
    "kern_stackshot.o",
    "kernel_tests.o",
    "video_console.o",
    "vm_parameter_validation_kern.o",
    "telemetry.o",
    "bank.o",
    "pmap_tests.o",
    "callstack.o",
    "debug.o",
    "kern_debug.o",
    "stackshot.o",
    "ext_paniclog.o",
)

EXPECTED_XNU_MARKERS = (
    "SHENG_XNU_HOT_O3",
    "SHENG_COLD_OZ_MOUTLINE",
    "SHENG_ENABLE_ORDER_FILE",
    "SHENG_ORDER_FLAGS",
    "-Wl,-order_file,",
    "-DVM_UNSAFE_TYPES",
    "-O3 -fno-vectorize -fno-slp-vectorize",
    "-Oz -moutline",
    "for _hot_vm_obj in ",
    "for _hot_obj in ",
    "for _cold_obj in ",
    "ubc_subr.o_CFLAGS_ADD=-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE",
    "zalloc.o_CFLAGS_ADD=-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE",
    "-march=armv8.1-a",
)

_STAGE1_OLD_LOOP_CORE = (
    "for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do\n"
    '  EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
    "done"
)
_STAGE1_OLD_LOOP = _STAGE1_OLD_LOOP_CORE + "\n"

_STAGE2_BLOCK_START = (
    "# Stage-2: hot VM objects -> preserve XNU's -DVM_UNSAFE_TYPES + -O2\n"
)
_STAGE2_COLD_MARKER = (
    "# Stage-2: cold diagnostic/KDP/panic/dtrace objects -> -Oz -moutline "
    "(reclaim __TEXT_EXEC)\n"
)

_BOOT_LINE = 'EXTRA_CFLAGS="$EXTRA_CFLAGS -DXNU_BOOT_PROGRESS=$BOOT_PROGRESS"\n'
_LINKER_OLD = (
    '  DEPLOYMENT_LINKER_FLAGS="-Wl,-ios_version_min,$IOS_VERSION" \\\n'
)
_LINKER_NEW = (
    '  DEPLOYMENT_LINKER_FLAGS="-Wl,-ios_version_min,$IOS_VERSION'
    '${SHENG_ORDER_FLAGS:+ $SHENG_ORDER_FLAGS}" \\\n'
)

_STAGE3_HOT_MARKER = "# Stage-3: hot VM objects ->"
_STAGE3_COLD_MARKER = "# Stage-3: cold diagnostic/KDP/dtrace/audit/tests objects ->"


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------

def _replace_exact(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise PatchError(f"{label}: expected exactly 1 anchor, found {count}")
    return text.replace(old, new, 1)


def _hot_special_block(obj: str, base_flags: str, indent: str = "") -> str:
    existing = f"{base_flags} " if base_flags else ""
    return (
        f'{indent}if [ "${{SHENG_XNU_HOT_O3:-1}}" != "0" ]; then\n'
        f'{indent}  EXTRA_MAKE_ARGS+=("{obj}_CFLAGS_ADD={existing}-O3 -fno-vectorize -fno-slp-vectorize")\n'
        f"{indent}else\n"
        f'{indent}  EXTRA_MAKE_ARGS+=("{obj}_CFLAGS_ADD={existing}-O2")\n'
        f"{indent}fi\n"
    )


def _apply_hot_special(
    text: str,
    *,
    marker: str,
    anchors: list[tuple[str, str]],
    label: str,
) -> tuple[str, bool]:
    """Replace the first matching unique ``(anchor, replacement)`` pair unless marker exists.

    Anchors are evaluated in priority order so a larger wrapper block (for
    example Stage-2's full pcb.o conditional) wins over shorter 2-space
    indented lines that occur as substrings inside the wrapper.
    """
    if marker in text:
        return text, False
    for anchor, new in anchors:
        count = text.count(anchor)
        if count > 1:
            raise PatchError(
                f"{label}: anchor occurred {count} times: {anchor!r}"
            )
        if count == 1:
            return text.replace(anchor, new, 1), True
    counts = ", ".join(str(text.count(anchor)) for anchor, _ in anchors)
    raise PatchError(f"{label}: expected exactly 1 anchor, found counts [{counts}]" )


def _render_stage3_block() -> str:
    vm_list = " ".join(HOT_VM_OBJECTS)
    clean_list = " ".join(HOT_CLEAN_OBJECTS)
    cold_list = " ".join(COLD_OBJECTS)
    return (
        f"{_STAGE3_HOT_MARKER} -O3 -fno-vectorize -fno-slp-vectorize "
        "(preserve -DVM_UNSAFE_TYPES)\n"
        f"for _hot_vm_obj in {vm_list}; do\n"
        '  if [ "${SHENG_XNU_HOT_O3:-1}" != "0" ]; then\n'
        '    EXTRA_MAKE_ARGS+=("${_hot_vm_obj}_CFLAGS_ADD=-DVM_UNSAFE_TYPES '
        '-O3 -fno-vectorize -fno-slp-vectorize")\n'
        "  else\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_vm_obj}_CFLAGS_ADD=-DVM_UNSAFE_TYPES -O2")\n'
        "  fi\n"
        "done\n"
        "# Stage-3: collision-free hot XNU objects -> "
        "-O3 -fno-vectorize -fno-slp-vectorize\n"
        f"for _hot_obj in {clean_list}; do\n"
        '  if [ "${SHENG_XNU_HOT_O3:-1}" != "0" ]; then\n'
        '    EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O3 -fno-vectorize '
        '-fno-slp-vectorize")\n'
        "  else\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
        "  fi\n"
        "done\n"
        f"{_STAGE3_COLD_MARKER} -> -Oz -moutline\n"
        'if [ "${SHENG_COLD_OZ_MOUTLINE:-1}" != "0" ]; then\n'
        f"  for _cold_obj in {cold_list}; do\n"
        '    EXTRA_MAKE_ARGS+=("${_cold_obj}_CFLAGS_ADD=-Oz -moutline")\n'
        "  done\n"
        "fi\n"
    )


def _order_block(order_expr: str) -> str:
    return (
        f'if [ "${{SHENG_ENABLE_ORDER_FILE:-1}}" = "1" ] '
        f'&& [ -f "{order_expr}" ]; then\n'
        f'  SHENG_ORDER_FLAGS="-Wl,-order_file,{order_expr}"\n'
        "else\n"
        '  SHENG_ORDER_FLAGS=""\n'
        "fi\n"
    )


def _strip_legacy_stage2_block(text: str) -> tuple[str, bool]:
    """Remove the Stage-2 XNU hot/cold loop block if a Stage-2 output is supplied."""
    if _STAGE2_BLOCK_START not in text:
        return text, False
    if text.count(_STAGE2_BLOCK_START) != 1:
        raise PatchError("xnu: Stage-2 hot/cold block marker occurred more than once")
    start = text.index(_STAGE2_BLOCK_START)
    cold_idx = text.find(_STAGE2_COLD_MARKER, start)
    if cold_idx < 0:
        raise PatchError("xnu: Stage-2 block start found without cold marker")
    done_idx = text.find("done\n", cold_idx)
    if done_idx < 0:
        raise PatchError("xnu: Stage-2 cold loop terminator not found")
    end_idx = text.find("fi\n", done_idx)
    if end_idx < 0:
        raise PatchError("xnu: Stage-2 cold gate terminator not found")
    end_idx += len("fi\n")
    return text[:start] + text[end_idx:], True


# ---------------------------------------------------------------------------
# Patch and verification
# ---------------------------------------------------------------------------

def patch_xnu_stage3(text: str, order_expr: str) -> tuple[str, bool]:
    """Patch build-xnu-4k-baseline.sh for Stage-3 hot/cold object flags."""
    changed = False

    # Optional compatibility: strip a previous Stage-2 XNU loop block so the
    # Stage-3 block is not duplicated.
    text, did = _strip_legacy_stage2_block(text)
    changed |= did

    # Remove the old Stage-1 4-object loop.
    old_loop_count = text.count(_STAGE1_OLD_LOOP)
    if old_loop_count > 1:
        raise PatchError("xnu: old 4-object Stage-1 loop occurred more than once")
    if old_loop_count == 1:
        text = text.replace(_STAGE1_OLD_LOOP, "", 1)
        changed = True
    elif _STAGE1_OLD_LOOP_CORE in text:
        # Handle a loop at EOF without a trailing newline.
        text = text.replace(_STAGE1_OLD_LOOP_CORE, "", 1)
        changed = True

    # Special objects: preserve existing flags and gate -O3 vs -O2 fallback.
    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD='
            "-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE "
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            (
                'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD='
                '-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE")\n',
                _hot_special_block(
                    "ubc_subr.o",
                    "-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE",
                ),
            ),
            (
                'EXTRA_MAKE_ARGS+=("ubc_subr.o_CFLAGS_ADD='
                '-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE -O2")\n',
                _hot_special_block(
                    "ubc_subr.o",
                    "-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE",
                ),
            ),
        ],
        label="xnu: ubc_subr.o Stage-3 hot -O3",
    )
    changed |= did

    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD='
            "-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE "
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            (
                'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD='
                '-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE")\n',
                _hot_special_block(
                    "zalloc.o",
                    "-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE",
                ),
            ),
            (
                'EXTRA_MAKE_ARGS+=("zalloc.o_CFLAGS_ADD='
                '-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE -O2")\n',
                _hot_special_block(
                    "zalloc.o",
                    "-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE",
                ),
            ),
        ],
        label="xnu: zalloc.o Stage-3 hot -O3",
    )
    changed |= did

    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a '
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            (
                '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a")\n',
                _hot_special_block("copyio.o", "-march=armv8.1-a", "  "),
            ),
            (
                '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n',
                _hot_special_block("copyio.o", "-march=armv8.1-a", "  "),
            ),
        ],
        label="xnu: copyio.o Stage-3 hot -O3",
    )
    changed |= did

    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD='
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            (
                '  EXTRA_MAKE_ARGS+=("copyio.o_CFLAGS_ADD=")\n',
                _hot_special_block("copyio.o", "", "  "),
            ),
        ],
        label="xnu: copyio.o Stage-3 NATIVE_PAN=0 hot -O3",
    )
    changed |= did

    stage2_pcb_wrapper = (
        '  if [ "${SHENG_XNU_HOT_O2:-1}" = "1" ]; then\n'
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n'
        "  else\n"
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n'
        "  fi\n"
    )
    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a '
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            # Full Stage-2 wrapper must be checked FIRST: its 4-space-indented
            # body contains the 2-space raw/Stage-1 lines as substrings.
            (
                stage2_pcb_wrapper,
                _hot_special_block("pcb.o", "-march=armv8.1-a", "  "),
            ),
            (
                '  EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n',
                _hot_special_block("pcb.o", "-march=armv8.1-a", "  "),
            ),
            (
                '  EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n',
                _hot_special_block("pcb.o", "-march=armv8.1-a", "  "),
            ),
        ],
        label="xnu: pcb.o Stage-3 hot -O3",
    )
    changed |= did

    text, did = _apply_hot_special(
        text,
        marker=(
            'EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD='
            '-O3 -fno-vectorize -fno-slp-vectorize")'
        ),
        anchors=[
            (
                '  EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=")\n',
                _hot_special_block("pcb.o", "", "  "),
            ),
        ],
        label="xnu: pcb.o Stage-3 NATIVE_PAN=0 hot -O3",
    )
    changed |= did

    # Order-file plumbing (same semantics as Stage-2).
    if "SHENG_ENABLE_ORDER_FILE" not in text:
        text = _replace_exact(
            text,
            _BOOT_LINE,
            _BOOT_LINE + _order_block(order_expr),
            "xnu: Stage-3 order_file shell gate",
        )
        text = _replace_exact(
            text,
            _LINKER_OLD,
            _LINKER_NEW,
            "xnu: Stage-3 order_file linker flag",
        )
        changed = True

    # Hot/cold loops.
    if _STAGE3_HOT_MARKER not in text:
        text = _replace_exact(
            text,
            _BOOT_LINE,
            _BOOT_LINE + _render_stage3_block(),
            "xnu: Stage-3 hot/cold loops",
        )
        changed = True

    return text, changed


def _extract_loop(text: str, var: str) -> tuple[list[str], str]:
    pattern = re.compile(
        rf"for {re.escape(var)} in ([^;\n]+); do\n(.*?)\n[ \t]*done", re.DOTALL
    )
    match = pattern.search(text)
    if match is None:
        raise RuntimeError(f"xnu Stage-3: cannot parse loop for {var}")
    return match.group(1).split(), match.group(2)


def verify_xnu_stage3(text: str) -> None:
    """Validate all Stage-3 XNU markers and invariants; raises RuntimeError."""
    if "for _hot_obj in vm_fault.o pmap.o sched_prim.o ipc_kmsg.o; do" in text:
        raise RuntimeError("xnu Stage-3: old 4-object Stage-1 loop still present")
    if "panic_dialog.o" in text:
        raise RuntimeError("xnu Stage-3: nonexistent panic_dialog.o must not be referenced")
    if "SHENG_XNU_HOT_O2" in text:
        raise RuntimeError("xnu Stage-3: legacy Stage-2 SHENG_XNU_HOT_O2 marker still present")
    if "\r" in text:
        raise RuntimeError("xnu Stage-3: CR character present (expected LF only)")

    for marker in EXPECTED_XNU_MARKERS:
        if marker not in text:
            raise RuntimeError(f"xnu Stage-3: missing expected marker {marker!r}")

    for loop_marker in ("for _hot_vm_obj in ", "for _hot_obj in ", "for _cold_obj in "):
        count = text.count(loop_marker)
        if count != 1:
            raise RuntimeError(
                f"xnu Stage-3: expected exactly one {loop_marker!r}, found {count}"
            )

    if text.count(_STAGE3_HOT_MARKER) != 1:
        raise RuntimeError("xnu Stage-3: expected exactly one hot block marker")
    if text.count(_STAGE3_COLD_MARKER) != 1:
        raise RuntimeError("xnu Stage-3: expected exactly one cold block marker")
    if text.count('if [ "${SHENG_COLD_OZ_MOUTLINE:-1}" != "0" ]') != 1:
        raise RuntimeError("xnu Stage-3: expected exactly one SHENG_COLD_OZ_MOUTLINE gate")

    vm_names, vm_body = _extract_loop(text, "_hot_vm_obj")
    if len(vm_names) != len(HOT_VM_OBJECTS) or set(vm_names) != set(HOT_VM_OBJECTS):
        missing = sorted(set(HOT_VM_OBJECTS) - set(vm_names))
        raise RuntimeError(
            "xnu Stage-3: VM object list mismatch; missing/unexpected: "
            f"missing={missing} count={len(vm_names)}"
        )
    if "-DVM_UNSAFE_TYPES -O3 -fno-vectorize -fno-slp-vectorize" not in vm_body:
        raise RuntimeError("xnu Stage-3: VM hot loop missing -DVM_UNSAFE_TYPES with -O3")
    if "-DVM_UNSAFE_TYPES -O2" not in vm_body:
        raise RuntimeError("xnu Stage-3: VM hot loop fallback missing -DVM_UNSAFE_TYPES -O2")

    clean_names, clean_body = _extract_loop(text, "_hot_obj")
    if len(clean_names) != len(HOT_CLEAN_OBJECTS) or set(clean_names) != set(HOT_CLEAN_OBJECTS):
        missing = sorted(set(HOT_CLEAN_OBJECTS) - set(clean_names))
        raise RuntimeError(
            "xnu Stage-3: clean hot object list mismatch; missing/unexpected: "
            f"missing={missing} count={len(clean_names)}"
        )
    if "-O3 -fno-vectorize -fno-slp-vectorize" not in clean_body:
        raise RuntimeError("xnu Stage-3: clean hot loop missing -O3 promotion")
    if 'EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")' not in clean_body:
        raise RuntimeError("xnu Stage-3: clean hot loop missing -O2 fallback")

    cold_names, cold_body = _extract_loop(text, "_cold_obj")
    if len(cold_names) != len(COLD_OBJECTS) or set(cold_names) != set(COLD_OBJECTS):
        missing = sorted(set(COLD_OBJECTS) - set(cold_names))
        raise RuntimeError(
            "xnu Stage-3: cold object list mismatch; missing/unexpected: "
            f"missing={missing} count={len(cold_names)}"
        )
    if "-Oz -moutline" not in cold_body:
        raise RuntimeError("xnu Stage-3: cold loop missing -Oz -moutline")
    if "-fno-jump-tables" in text:
        raise RuntimeError("xnu Stage-3: unexpected -fno-jump-tables present")

    special_base_flags = {
        "ubc_subr.o": "-DXNU_NATIVE_CS_HASH_CACHE=$CS_HASH_CACHE_MODE",
        "zalloc.o": "-DXNU_ZONE_PGZ_ALIGNMENT_PROBE=$ZONE_PGZ_PROBE",
        "copyio.o": "-march=armv8.1-a",
        "pcb.o": "-march=armv8.1-a",
    }
    lines = text.splitlines()
    for obj, base_flags in special_base_flags.items():
        obj_lines = [line for line in lines if f"{obj}_CFLAGS_ADD=" in line]
        if not obj_lines:
            raise RuntimeError(f"xnu Stage-3: missing {obj} CFLAGS assignment")
        promoted = any(
            base_flags in line and "-O3 -fno-vectorize -fno-slp-vectorize" in line
            for line in obj_lines
        )
        if not promoted:
            raise RuntimeError(
                f"xnu Stage-3: {obj} missing preserved {base_flags!r} plus -O3 promotion"
            )
        fallback = any(f"{base_flags} -O2" in line for line in obj_lines)
        if not fallback:
            raise RuntimeError(
                f"xnu Stage-3: {obj} missing preserved {base_flags!r} plus -O2 fallback"
            )
        if any(f'EXTRA_MAKE_ARGS+=("{obj}_CFLAGS_ADD=")' in line for line in obj_lines):
            raise RuntimeError(f"xnu Stage-3: {obj} has an empty CFLAGS reset line")

    if text.count('if [ "${SHENG_ENABLE_ORDER_FILE:-1}"') != 1:
        raise RuntimeError("xnu Stage-3: expected exactly one SHENG_ENABLE_ORDER_FILE gate")
    if 'SHENG_ORDER_FLAGS="-Wl,-order_file,' not in text:
        raise RuntimeError("xnu Stage-3: missing SHENG_ORDER_FLAGS order-file assignment")
    if "${SHENG_ORDER_FLAGS:+ $SHENG_ORDER_FLAGS}" not in text:
        raise RuntimeError("xnu Stage-3: DEPLOYMENT_LINKER_FLAGS missing SHENG_ORDER_FLAGS plumbing")


# ---------------------------------------------------------------------------
# Stage-1 simulation and self-test / CLI
# ---------------------------------------------------------------------------

def _simulate_prepare_stage1_xnu(text: str) -> str:
    """Apply the prepare.py Stage-1 XNU replacements in memory."""
    t = _replace_exact(
        text,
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
        + _STAGE1_OLD_LOOP_CORE,
        "stage1 xnu hot loop",
    )
    return t


def _simulate_stage2_xnu(text: str, order_expr: str) -> str:
    """Simulate apply_stage2_compiler_opts.patch_xnu() on Stage-1 output."""
    t = text
    old_pcb = '  EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n'
    new_pcb = (
        '  if [ "${SHENG_XNU_HOT_O2:-1}" = "1" ]; then\n'
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a -O2")\n'
        "  else\n"
        '    EXTRA_MAKE_ARGS+=("pcb.o_CFLAGS_ADD=-march=armv8.1-a")\n'
        "  fi\n"
    )
    t = _replace_exact(t, old_pcb, new_pcb, "stage2 xnu pcb wrapper")

    stage2_hot_vm = (
        "vm_fault.o vm_map.o vm_object.o vm_pageout.o vm_compressor.o\\\n"
        "      vm_resident.o"
    )
    stage2_hot = (
        "pmap.o sched_prim.o ipc_kmsg.o vfs_subr.o vfs_cache.o vfs_vnops.o "
        "ipc_mqueue.o\\\n      ipc_right.o locks_arm.o sleh.o thread_act.o "
        "turnstile.o\\\n      mach_msg.o ipc_port.o syscall_subr.o"
    )
    stage2_cold = (
        "kdp.o kdp_machdep.o kdp_udp.o kdp_core.o dtrace.o debug.o kern_debug.o"
    )
    stage2_block = (
        "# Stage-2: hot VM objects -> preserve XNU's -DVM_UNSAFE_TYPES + -O2\n"
        'if [ "${SHENG_XNU_HOT_O2:-1}" = "1" ]; then\n'
        f"  for _hot_vm_obj in {stage2_hot_vm}; do\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_vm_obj}_CFLAGS_ADD=-DVM_UNSAFE_TYPES -O2")\n'
        "  done\n"
        "# Stage-2: other collision-free hot XNU objects -> -O2\n"
        f"  for _hot_obj in {stage2_hot}; do\n"
        '    EXTRA_MAKE_ARGS+=("${_hot_obj}_CFLAGS_ADD=-O2")\n'
        "  done\n"
        "fi\n"
        "# Stage-2: cold diagnostic/KDP/panic/dtrace objects -> -Oz -moutline "
        "(reclaim __TEXT_EXEC)\n"
        'if [ "${SHENG_COLD_OZ_MOUTLINE:-1}" = "1" ]; then\n'
        f"  for _cold_obj in {stage2_cold}; do\n"
        '    EXTRA_MAKE_ARGS+=("${_cold_obj}_CFLAGS_ADD=-Oz -moutline")\n'
        "  done\n"
        "fi\n"
    )
    t = _replace_exact(t, _STAGE1_OLD_LOOP, stage2_block, "stage2 xnu hot/cold block")

    if "SHENG_ENABLE_ORDER_FILE" not in t:
        t = _replace_exact(
            t,
            _BOOT_LINE,
            _BOOT_LINE + _order_block(order_expr),
            "stage2 xnu order gate",
        )
        t = _replace_exact(t, _LINKER_OLD, _LINKER_NEW, "stage2 xnu order linker")
    return t


def _load_raw_xnu(core: Path) -> str:
    if not core.is_dir():
        raise RuntimeError(f"core repo not found: {core}")
    result = subprocess.run(
        ["git", "-C", str(core), "show", f"{XNU_ORDER_COMMIT}:{XNU_BUILD_SCRIPT}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git show {XNU_ORDER_COMMIT}:{XNU_BUILD_SCRIPT} failed: "
            + result.stderr.decode("utf-8", errors="replace").strip()
        )
    return result.stdout.decode("utf-8")


def _bash_syntax_check(text: str, label: str) -> None:
    bash = shutil.which("bash")
    if not bash:
        raise RuntimeError("bash executable not found for syntax check")
    result = subprocess.run(
        [bash, "-n"],
        input=text.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if result.returncode != 0:
        output = result.stdout.decode("utf-8", errors="replace")
        raise RuntimeError(f"{label}: bash -n failed:\n{output}")


def _default_order_expr() -> str:
    ci_root = Path(__file__).resolve().parents[1]
    return (ci_root / "compiler-opt" / "kernel.order").resolve().as_posix()


def _self_test(core: Path) -> int:
    all_objects = (
        list(HOT_VM_OBJECTS)
        + list(HOT_CLEAN_OBJECTS)
        + list(HOT_EXISTING_SPECIAL)
        + list(COLD_OBJECTS)
    )
    assert len(HOT_VM_OBJECTS) == 10
    assert len(HOT_CLEAN_OBJECTS) == 40
    assert len(HOT_EXISTING_SPECIAL) == 4
    assert len(COLD_OBJECTS) == 35
    assert len(all_objects) == 89, len(all_objects)
    assert len(set(all_objects)) == 89, len(set(all_objects))
    print(
        "self-test lists: vm=10 special=4 clean=40 cold=35 total=89 unique=89 overlap=0"
    )

    order_expr = _default_order_expr()
    raw = _load_raw_xnu(core)
    stage1 = _simulate_prepare_stage1_xnu(raw)
    if stage1 == raw:
        raise RuntimeError("Stage-1 simulation produced identical text")
    stage2 = _simulate_stage2_xnu(stage1, order_expr)
    if stage2 == stage1 or "SHENG_XNU_HOT_O2" not in stage2:
        raise RuntimeError("Stage-2 simulation did not produce expected legacy markers")

    with tempfile.TemporaryDirectory(prefix="sheng-stage3-xnu-") as tmp:
        temp = Path(tmp)
        for label, source in (
            ("raw-13774047", raw),
            ("stage1-prepare", stage1),
            ("stage2-prepared", stage2),
        ):
            work = temp / label
            work.mkdir(parents=True)
            target = work / "build-xnu-4k-baseline.sh"
            target.write_bytes(source.encode("utf-8"))

            patched, changed = patch_xnu_stage3(source, order_expr)
            if not changed:
                raise RuntimeError(f"{label}: first patch reported changed=False")
            if patched == source:
                raise RuntimeError(f"{label}: first patch produced identical text")
            if "\r" in patched:
                raise RuntimeError(f"{label}: patched output contains CR characters")
            verify_xnu_stage3(patched)

            target.write_bytes(patched.encode("utf-8"))
            _bash_syntax_check(patched, label)

            again, changed_again = patch_xnu_stage3(patched, order_expr)
            if changed_again or again != patched:
                raise RuntimeError(
                    f"{label}: second pass not idempotent "
                    f"(changed={changed_again}, identical={again == patched})"
                )
            verify_xnu_stage3(again)
            print(
                f"self-test {label}: patch=ok bash-n=ok idempotent=ok "
                f"verify=ok bytes={len(patched.encode('utf-8'))} "
                f"lines={patched.count(chr(10))}"
            )

    cache = Path(__file__).resolve().parent / "__pycache__"
    if cache.exists():
        shutil.rmtree(cache, ignore_errors=True)
    print("self-test OK")
    return 0


def _check_file(path: Path) -> int:
    original = path.read_bytes().decode("utf-8")
    order_expr = _default_order_expr()
    patched, changed = patch_xnu_stage3(original, order_expr)
    if "\r" in patched:
        raise RuntimeError(f"{path}: patched output contains CR characters")
    verify_xnu_stage3(patched)
    _bash_syntax_check(patched, str(path))
    again, changed_again = patch_xnu_stage3(patched, order_expr)
    if changed_again or again != patched:
        raise RuntimeError(f"{path}: patch is not idempotent")
    print(
        f"check OK: {path} changed={changed} "
        f"bytes={len(patched.encode('utf-8'))} lines={patched.count(chr(10))}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        metavar="PATH",
        help="verify Stage-3 patching (in memory) against build-xnu-4k-baseline.sh",
    )
    parser.add_argument(
        "--core",
        default=str(Path(__file__).resolve().parents[2] / "core"),
        help="path to pinned UniXNU core repo for self-test (default: build-ref/core)",
    )
    args = parser.parse_args(argv)
    try:
        if args.check:
            return _check_file(Path(args.check))
        return _self_test(Path(args.core))
    except (PatchError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
