#!/usr/bin/env python3
"""Audited, deterministic patch generator for the Sheng DPU display-off gate
targeting GopFramebuffer (manifest pin 96c183498769aadd9af774ee71588570afb9b5e3,
also fixture-verified on local snapshot d711e8c).

Fixes ALL defects found during the 2026-12-11 red-team audit of the 2026-12-10 script:
1. C++ compile error: eliminated duplicate member function declarations inside class NativeLegacyDisplay.
2. Permanent-freeze wake race: displayWakeAction() now checks !panelDark and explicitly clears
   displayOff=false and offStopPending=false under the display work loop.
3. Unsynchronized off-edge fallback: noteDisplayPower(false) always dispatches onto the work loop
   and uses atomic loads/stores for panelDark and displayOff.
4. Broken level-3 scanout stop: moved maybeStopScanout() from pre-finishTransfer latchTick (where
   transferred was still true!) and fragile 1-line fenceTick anchor to post-kickSwapQueue (after
   kicking=false), covering direct flips, staged pipeline flips, GPU/CPU copies, and blank swaps.
5. Teardown safety: stop() atomically clears gDirectDisplay and re-enables INTF1 before
   directToBoot() if tearing down while scanStopped==true.
6. Telemetry & observability: exports `native_legacy_screenoff[8]` (non-static extern "C") for
   BootLog.c `[mfb screenoff]` and properly increments slot [7] (held swaps kicked on wake).
7. Strict LF line endings (never mixes CRLF from Windows checkouts into generated diffs).
8. Clean repo separation: emits a GopFramebuffer-repo `-p1` patch (`a/NativeLegacyDisplay.cpp`
   by default, or `--prefix drivers/GopFramebuffer/` for core-root). The companion backlight hook
   lives in its own zero-fuzz static patch `backlight-display-off-4727ca48.patch` for UniXNU-sheng.

Usage:
  python make-display-off-gate-patch.py \
      --display <gop-checkout>/NativeLegacyDisplay.cpp \
      --out display-off-gate-gop.patch \
      [--prefix ""] [--check-repo <gop-checkout>]
"""
from __future__ import annotations

import argparse
import difflib
import os
import subprocess
import sys
from pathlib import Path

# (anchor_substring, mode, block, rel_indent)
# Every anchor MUST match exactly once in both d711e8c and 96c18349.
DISPLAY_EDITS: list[tuple[str, str, str, int]] = [
    (
        "static NativeLegacyDisplay *gDirectDisplay=nullptr;",
        "after",
        """// Screen-off gate telemetry (display-off-gate, exported for BootLog.c [mfb screenoff]):
// [0] off entries, [1] wakes, [2] non-blank swaps held, [3] scanout stops,
// [4] scanout resumes, [5] watchdog re-enables, [6] watchdog live-counter passes,
// [7] held swaps kicked on wake.
extern "C" {volatile uint32_t native_legacy_screenoff[8];}""",
        0,
    ),
    (
        "IOTimerEventSource *vsyncTimer=nullptr;",
        "after",
        """// Screen-off gate state (boot argument display-off-gate, default 0):
// 0 off, 1 stops refresh tick, 2 also holds non-blank swaps (blank still passes),
// 3 also stops DPU INTF1 timing engine at a quiet boundary with a 2 s resume watchdog.
// Backlight driver calls sheng_display_power() (weak_import there). Data fields only here;
// member methods are defined once in the public section below.
unsigned screenOffLevel=0, screenOffDebounceMs=400;
volatile uint32_t panelDark=0, displayOff=0;
bool scanStopped=false, offStopPending=false, swapHeld=false;
unsigned wakeGrace=0;
IOTimerEventSource *offTimer=nullptr, *scanWatchdog=nullptr;
uint32_t scanWatchdogFrames=0;
static constexpr uint32_t kIntf1TimingEnable=0x3506c, kIntf1FrameCount=0x350ac;""",
        0,
    ),
    (
        "void armVsync() {",
        "after",
        """if(__atomic_load_n(&displayOff,__ATOMIC_ACQUIRE))return;""",
        4,
    ),
    (
        "void vsyncTick() {",
        "after",
        """if(__atomic_load_n(&displayOff,__ATOMIC_ACQUIRE)){vsyncArmed=false;native_legacy_vsync_observed(2,vsyncHz);return;}""",
        4,
    ),
    (
        "if(latchTimer){latchTimer->cancelTimeout();",
        "before",
        """if(__atomic_load_n(&gDirectDisplay,__ATOMIC_ACQUIRE)==this)__atomic_store_n(&gDirectDisplay,(NativeLegacyDisplay *)nullptr,__ATOMIC_RELEASE);
screenOffLevel=0;__atomic_store_n(&panelDark,0u,__ATOMIC_RELEASE);__atomic_store_n(&displayOff,0u,__ATOMIC_RELEASE);
offStopPending=false;swapHeld=false;wakeGrace=0;
if(scanStopped && mdp){mdp[kIntf1TimingEnable/4]=1;__asm__ volatile("dsb sy" ::: "memory");scanStopped=false;directToBoot();}
if(offTimer){offTimer->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(offTimer);OSSafeReleaseNULL(offTimer);}
if(scanWatchdog){scanWatchdog->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(scanWatchdog);OSSafeReleaseNULL(scanWatchdog);}""",
        0,
    ),
    (
        "if(!startDisplay(provider))return false;",
        "after",
        """// Publish display hook target before startDirect() so the gate works with any dpu-scanout mode.
__atomic_store_n(&gDirectDisplay,this,__ATOMIC_RELEASE);
{
    unsigned gate=0;PE_parse_boot_argn("display-off-gate",&gate,sizeof(gate));
    screenOffLevel=gate>3?3:gate;
    unsigned ms=400;PE_parse_boot_argn("display-off-ms",&ms,sizeof(ms));
    if(ms<50)ms=50;
    if(ms>5000)ms=5000;
    screenOffDebounceMs=ms;
    if(screenOffLevel) {
        unsigned irqMode=1;PE_parse_boot_argn("gop-fence-irq",&irqMode,sizeof(irqMode));
        if(irqMode==0)IOLog("NativeLegacyDisplay: warning: display-off-gate=%u with gop-fence-irq=0 polls every 200us\\n",screenOffLevel);
        IOWorkLoop *wl=getWorkLoop();
        if(wl) {
            if(!offTimer)offTimer=IOTimerEventSource::timerEventSource(this,&NativeLegacyDisplay::offFired);
            if(offTimer && wl->addEventSource(offTimer)!=kIOReturnSuccess)OSSafeReleaseNULL(offTimer);
            if(!scanWatchdog)scanWatchdog=IOTimerEventSource::timerEventSource(this,&NativeLegacyDisplay::watchdogFired);
            if(scanWatchdog && wl->addEventSource(scanWatchdog)!=kIOReturnSuccess)OSSafeReleaseNULL(scanWatchdog);
        }
        IOLog("NativeLegacyDisplay: display-off gate %u, debounce %u ms\\n",screenOffLevel,screenOffDebounceMs);
    }
}""",
        0,
    ),
    (
        "IOReturn setPowerState(unsigned long ordinal,IOService *device) override {",
        "before",
        """// --- display-off gate (public methods, defined once) ------------------------------
static void offFired(OSObject *o,IOTimerEventSource *){static_cast<NativeLegacyDisplay *>(o)->displayOffAction();}
static void watchdogFired(OSObject *o,IOTimerEventSource *){static_cast<NativeLegacyDisplay *>(o)->scanWatchdogFired();}
// Called from the backlight driver (any thread). Dark edge is debounced on the display
// work loop; lit edge clears displayOff atomically and runs displayWakeAction on the work loop.
void noteDisplayPower(bool on) {
    if(!screenOffLevel)return;
    if(on) {
        __atomic_store_n(&panelDark,0u,__ATOMIC_RELEASE);
        __atomic_store_n(&displayOff,0u,__ATOMIC_RELEASE);
        if(offTimer)offTimer->cancelTimeout();
        if(scanWatchdog)scanWatchdog->cancelTimeout();
        if(IOWorkLoop *loop=getWorkLoop()) {
            loop->runAction([](OSObject *owner,void *,void *,void *,void *)->IOReturn {
                static_cast<NativeLegacyDisplay *>(owner)->displayWakeAction();return kIOReturnSuccess;
            },this);
        } else {
            displayWakeAction();
        }
        return;
    }
    __atomic_store_n(&panelDark,1u,__ATOMIC_RELEASE);
    if(offTimer) {
        offTimer->setTimeoutMS(screenOffDebounceMs);
    } else if(IOWorkLoop *loop=getWorkLoop()) {
        loop->runAction([](OSObject *owner,void *,void *,void *,void *)->IOReturn {
            static_cast<NativeLegacyDisplay *>(owner)->displayOffAction();return kIOReturnSuccess;
        },this);
    }
}
void displayOffAction() {
    if(!__atomic_load_n(&panelDark,__ATOMIC_ACQUIRE))return;
    __atomic_store_n(&displayOff,1u,__ATOMIC_RELEASE);
    if(vsyncTimer){vsyncTimer->cancelTimeout();vsyncArmed=false;}
    if(screenOffLevel>=3){offStopPending=true;maybeStopScanout();}
    native_legacy_screenoff[0]=native_legacy_screenoff[0]+1;
    IOLog("NativeLegacyDisplay: display off, gate %u, tick %s\\n",screenOffLevel,vsyncTimer?"stopped":"absent");
}
void displayWakeAction() {
    // Re-check atomic panelDark on the work loop to close the offAction vs wake race.
    if(__atomic_load_n(&panelDark,__ATOMIC_ACQUIRE))return;
    __atomic_store_n(&displayOff,0u,__ATOMIC_RELEASE);
    offStopPending=false;
    wakeGrace=2;
    if(scanStopped) {
        if(mdp) {
            mdp[kIntf1TimingEnable/4]=1;
            __asm__ volatile("dsb sy" ::: "memory");
            directToBoot();
            scanWatchdogFrames=mdp[kIntf1FrameCount/4];
            if(scanWatchdog)scanWatchdog->setTimeoutMS(2000);
            native_legacy_screenoff[4]=native_legacy_screenoff[4]+1;
        }
        scanStopped=false;
    }
    armVsync();
    if(swapHeld){swapHeld=false;native_legacy_screenoff[7]=native_legacy_screenoff[7]+1;}
    kickSwapQueue();
    native_legacy_screenoff[1]=native_legacy_screenoff[1]+1;
}
// Stop DPU INTF1 timing engine only at a quiet boundary (no swap/latch/GPU copy in flight).
void maybeStopScanout() {
    if(!offStopPending || !__atomic_load_n(&displayOff,__ATOMIC_ACQUIRE) || screenOffLevel<3 || scanStopped)return;
    if(transferred || latchRequest || gpuRequest)return;
    offStopPending=false;
    if(!directOn || !mdp)return;
    mdp[kIntf1TimingEnable/4]=0;
    __asm__ volatile("dsb sy" ::: "memory");
    scanStopped=true;
    native_legacy_screenoff[3]=native_legacy_screenoff[3]+1;
    IOLog("NativeLegacyDisplay: interface 1 timing engine stopped\\n");
}
// 2 s post-wake watchdog: confirms INTF1 frame counter resumed; if stalled, re-enables once.
void scanWatchdogFired() {
    if(scanStopped || !mdp || __atomic_load_n(&displayOff,__ATOMIC_ACQUIRE))return;
    if(mdp[kIntf1FrameCount/4]!=scanWatchdogFrames){native_legacy_screenoff[6]=native_legacy_screenoff[6]+1;return;}
    mdp[kIntf1TimingEnable/4]=1;
    __asm__ volatile("dsb sy" ::: "memory");
    directToBoot();
    native_legacy_screenoff[5]=native_legacy_screenoff[5]+1;
    IOLog("NativeLegacyDisplay: scanout did not resume, interface 1 re-enabled\\n");
}""",
        0,
    ),
    (
        "kicking=false;",
        "after",
        """if(offStopPending)maybeStopScanout();""",
        0,
    ),
    (
        'if(!surface->metaCast("IOSurface"))return;',
        "before",
        """// Held, not dropped: validated head stays pending so compositor waits for real retirement.
// Blank swaps return above this check so black-fill frames still reach the panel.
if((__atomic_load_n(&displayOff,__ATOMIC_ACQUIRE) || scanStopped) && screenOffLevel>=2 && !wakeGrace) {
    swapHeld=true;native_legacy_screenoff[2]=native_legacy_screenoff[2]+1;return;
}
if(wakeGrace)wakeGrace=wakeGrace-1;""",
        0,
    ),
    (
        "OSDefineMetaClassAndStructors(NativeLegacyDisplay,IOMobileFramebufferLegacy)",
        "after",
        """extern "C" void sheng_display_power(bool on) {
    NativeLegacyDisplay *display=__atomic_load_n(&gDirectDisplay,__ATOMIC_ACQUIRE);
    if(display)display->noteDisplayPower(on);
}""",
        0,
    ),
]


def read_lf_lines(path: Path) -> list[str]:
    raw = path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return raw.decode("utf-8").split("\n")


def apply_edit(lines: list[str], anchor: str, mode: str, block: str, rel: int) -> list[str]:
    hits = [idx for idx, line in enumerate(lines) if anchor in line]
    if len(hits) != 1:
        raise SystemExit(f"anchor matched {len(hits)} times, expected 1: {anchor!r}")
    idx = hits[0]
    indent = lines[idx][: len(lines[idx]) - len(lines[idx].lstrip())]
    raw = block.split("\n")
    used = [len(entry) - len(entry.lstrip()) for entry in raw if entry.strip()]
    base = min(used) if used else 0
    prefix = indent + " " * rel
    block_lines = [prefix + entry[base:] if entry.strip() else "" for entry in raw]
    if mode == "before":
        return lines[:idx] + block_lines + lines[idx:]
    if mode == "after":
        return lines[: idx + 1] + block_lines + lines[idx + 1 :]
    if mode == "replace":
        return lines[:idx] + block_lines + lines[idx + 1 :]
    raise SystemExit(f"unknown mode {mode!r}")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--display", type=Path, required=True, help="Path to NativeLegacyDisplay.cpp")
    ap.add_argument("--out", type=Path, required=True, help="Output unified diff patch file (LF)")
    ap.add_argument(
        "--prefix",
        default="",
        help="Optional repo-relative directory prefix (e.g. 'drivers/GopFramebuffer/' for core root; default '' for GopFramebuffer submodule root)",
    )
    ap.add_argument(
        "--check-repo",
        type=Path,
        default=None,
        help="Optional git repo root to immediately run `git apply --check` against",
    )
    args = ap.parse_args(argv)

    prefix = args.prefix.lstrip("/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    rel_label = prefix + "NativeLegacyDisplay.cpp"

    original = read_lf_lines(args.display)
    if any("native_legacy_screenoff" in line or "display-off-gate" in line for line in original):
        raise SystemExit(f"{args.display} already carries display-off-gate; refusing to double-patch")

    edited = list(original)
    for anchor, mode, block, rel in DISPLAY_EDITS:
        edited = apply_edit(edited, anchor, mode, block, rel)

    orig_braces = sum(line.count("{") - line.count("}") for line in original)
    edit_braces = sum(line.count("{") - line.count("}") for line in edited)
    if orig_braces != edit_braces:
        raise SystemExit(f"brace balance mismatch in {args.display}: {orig_braces} != {edit_braces}")

    diff_lines = list(
        difflib.unified_diff(
            original,
            edited,
            fromfile="a/" + rel_label,
            tofile="b/" + rel_label,
            n=3,
            lineterm="",
        )
    )
    if not diff_lines:
        raise SystemExit("no diff produced")
    patch_text = f"diff --git a/{rel_label} b/{rel_label}\n" + "\n".join(diff_lines) + "\n"
    if "\r" in patch_text:
        raise SystemExit("CR byte detected in generated patch")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(patch_text.encode("utf-8"))
    print(f"wrote {args.out} ({os.path.getsize(args.out)} bytes, {len(DISPLAY_EDITS)} anchors, LF-only)")

    if args.check_repo:
        subprocess.run(
            ["git", "-C", str(args.check_repo), "apply", "--check", "--verbose", str(args.out.resolve())],
            check=True,
        )
        print(f"PASS: git apply --check in {args.check_repo}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
