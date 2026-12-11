#!/usr/bin/env python3
"""Generate canonical v2 single-variable A/B TOML matrix and 8-row deployable waves for Sheng.

Key guarantees:
  1. Baseline `macos` entry `args` is verified byte-for-byte identical to the
     deployed ESP entry (`triboot-20261209/unixnu-triboot.toml`, SHA-256 c65dd464e75b9559...).
  2. Never emits confounded multi-variable entries (e.g. legacy `macos-gpu` which
     bundled `gpu-dcvs-min=1` + `gpu-dcvs-boost-ms=200`).
  3. Fixes Debian kernel cmdline (`console=tty0 fbcon=map:0`, replacing broken
     `fbcon=map:1`) and supports `--firstboot` (`boot_splash = false`).
  4. Respects UniXNU `Ui.c:833` hard 8-row visible cap on 3048x2032 scale 3:
     - `--mode matrix` writes the canonical full single-variable catalog (source of truth).
     - `--mode wave --arm <id>` writes a deployable <=8-row TOML ready for ESP.

Usage:
  python make-unixnu-toml-v2.py --baseline triboot-20261209/unixnu-triboot.toml \
      --mode matrix -o adapt-20261211/01-catalog-boot/unixnu-triboot-v2.toml
  python make-unixnu-toml-v2.py --baseline triboot-20261209/unixnu-triboot.toml \
      --mode wave --arm macos-gpu-boost200 -o adapt-20261211/01-catalog-boot/waves/unixnu-wave-default.toml
"""
from __future__ import annotations

import argparse
import hashlib
import io
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

EXPECTED_BASELINE_ARGS_SHA256 = (
    "c65dd464e75b9559"  # prefix checked + exact byte check against --baseline
)

DEBIAN_ARGS_FIXED = (
    "udmabuf.size_limit_mb=256 root=PARTLABEL=debian rw rootwait rootfstype=ext4 "
    "loglevel=7 console=tty0 fbcon=map:0"
)

XNU_PATH = "Payloads/kernel.macho"
XNU_INITRD = "Payloads/scratch-data.img"
DEBIAN_PATH = "/EFI/Debian/Image"
DEBIAN_DTB = "/EFI/Debian/sm8550-xiaomi-sheng.dtb"


@dataclass(frozen=True)
class ArmSpec:
    arm_id: str
    title: str
    delta_kind: str  # "append" or "replace"
    token: str       # token appended, or "old->new" for replace
    group: str       # zero-build | ci-ready | cpu-thermal | gpu-display | power-io
    requires: str    # kernel build requirement
    notes: str


# Canonical single-variable A/B arms synchronized with swarm lanes:
#   - Zero-build: deployed 3f952862 + GopFramebuffer 96c18349
#   - CI-ready: CI 48481170865 (aae9317) Electron + TRIM
#   - @cpu-thermal (#9), @gpu-display (#17), @power-io (#14)
ARM_SPECS: List[ArmSpec] = [
    # --- Group A: Zero-build (valid on already-deployed 3f952862 kernel) ---
    ArmSpec(
        "macos-fence0", "macOS 27.3 fence-poll", "append", "gop-fence-irq=0",
        "zero-build", "deployed-3f952862",
        "Disable GOP fence IRQ (poll fallback). NEVER combine with display-off-gate.",
    ),
    ArmSpec(
        "macos-gpu-floor1", "macOS 27.3 GPU floor 220", "append", "gpu-dcvs-min=1",
        "zero-build", "deployed-3f952862",
        "Single-var GPU idle floor OPP=1 (220 MHz vs default OPP=3).",
    ),
    ArmSpec(
        "macos-gpu-boost200", "macOS 27.3 GPU boost 200ms", "append", "gpu-dcvs-boost-ms=200",
        "zero-build", "deployed-3f952862",
        "Single-var GPU boost hold 200 ms (vs default 1000 ms).",
    ),
    ArmSpec(
        "macos-cpu3", "macOS 27.3 CPU profile 3", "replace", "cpufreq=4->cpufreq=3",
        "zero-build", "deployed-3f952862",
        "Single-var CPU DVFS profile 3 vs baseline cpufreq=4.",
    ),
    # --- Group B: CI-ready (Electron 16 KiB + APFS TRIM kernel 48481170865 / aae9317) ---
    ArmSpec(
        "macos-vm16k-off", "macOS 27.3 VM 16K off", "append", "vm-anywhere-16k=0",
        "ci-ready", "ci-48481170865+",
        "Rollback toggle disabling 16 KiB VM_FLAGS_ANYWHERE alignment (default 1).",
    ),
    ArmSpec(
        "macos-trim1", "macOS 27.3 APFS TRIM", "append", "data-trim=1",
        "ci-ready", "ci-48481170865+",
        "Opt-in APFS TRIM (default 0; default budget 32 MB/s via data-trim-budget).",
    ),
    # --- Group C: @cpu-thermal (#9) ---
    ArmSpec(
        "macos-cpu-l3dyn", "macOS 27.3 CPU L3 dyn", "append", "cpufreq-l3-dyn=1",
        "cpu-thermal", "adapt-20261211",
        "Opt-in dynamic L3 bus frequency scaling (default 0).",
    ),
    ArmSpec(
        "macos-cpu-idle64", "macOS 27.3 CPU idle 64ms", "append", "cpufreq-idle-ms=64",
        "cpu-thermal", "adapt-20261211",
        "Opt-in 64 ms idle step-down grace window (default 0).",
    ),
    ArmSpec(
        "macos-cpu-memeco", "macOS 27.3 CPU mem eco", "append", "cpufreq-mem-eco=1",
        "cpu-thermal", "adapt-20261211",
        "Opt-in DDR/LLCC eco BCM floor at idle (default 0).",
    ),
    ArmSpec(
        "macos-cpu-midhs0", "macOS 27.3 mid hispeed off", "append", "cpufreq-mid-hispeed=0",
        "cpu-thermal", "adapt-20261211",
        "Rollback toggle disabling mid-cluster hispeed fix (default 1 in patched kernel).",
    ),
    # --- Group D: @gpu-display (#17) ---
    ArmSpec(
        "macos-gpu-gxidle", "macOS 27.3 GPU GX idle", "append", "gpu-gx-idle=1",
        "gpu-display", "adapt-20261211",
        "Opt-in Adreno 740 GX idle collapse with OOB re-acquire (default 0; idle-ms=500).",
    ),
    ArmSpec(
        "macos-gpu-actmin6", "macOS 27.3 GPU actmin 6", "append", "gpu-dcvs-active-min=6",
        "gpu-display", "adapt-20261211",
        "Rollback toggle restoring GPU active-min OPP=6.",
    ),
    ArmSpec(
        "macos-gpu-disptop1", "macOS 27.3 GPU disptop 1", "append", "gpu-dcvs-display-top=1",
        "gpu-display", "adapt-20261211",
        "Rollback toggle restoring GPU display-top pinning=1 (default 0 in patched kernel).",
    ),
    ArmSpec(
        "macos-dispoff1", "macOS 27.3 disp-off L1", "append", "display-off-gate=1",
        "gpu-display", "adapt-20261211",
        "Opt-in screen-off display gating level 1 (default 0; never combine with gop-fence-irq=0).",
    ),
    ArmSpec(
        "macos-dispoff2", "macOS 27.3 disp-off L2", "append", "display-off-gate=2",
        "gpu-display", "adapt-20261211",
        "Opt-in screen-off display gating level 2 (default 0; never combine with gop-fence-irq=0).",
    ),
    ArmSpec(
        "macos-dispoff3", "macOS 27.3 disp-off L3", "append", "display-off-gate=3",
        "gpu-display", "adapt-20261211",
        "Opt-in screen-off display gating level 3 (default 0; never combine with gop-fence-irq=0).",
    ),
    # --- Group E: @power-io (#14) ---
    ArmSpec(
        "macos-ufs1024", "macOS 27.3 UFS 1024KB", "append", "ufs-bounce-kb=1024",
        "power-io", "adapt-20261211",
        "Opt-in 1024 KiB UFS DMA bounce buffer (vs default 128 KiB).",
    ),
    ArmSpec(
        "macos-touchdoze", "macOS 27.3 touch doze", "append", "touch-lid-suppress=1",
        "power-io", "adapt-20261211",
        "Opt-in lid/screen-off touch suppression (default 0).",
    ),
    ArmSpec(
        "macos-wifips1", "macOS 27.3 Wi-Fi PS 1", "append", "wifi-ps=1",
        "power-io", "adapt-20261211",
        "Opt-in Wi-Fi power-save mode 1 (light PS, default 0).",
    ),
    ArmSpec(
        "macos-wifips2", "macOS 27.3 Wi-Fi PS 2", "append", "wifi-ps=2",
        "power-io", "adapt-20261211",
        "Opt-in Wi-Fi power-save mode 2 (deep PS, default 0).",
    ),
    ArmSpec(
        "macos-wififast", "macOS 27.3 Wi-Fi fastjoin", "append", "wifi-fast-join=1",
        "power-io", "adapt-20261211",
        "Opt-in Wi-Fi fast join optimization (default 0).",
    ),
    ArmSpec(
        "macos-audio200", "macOS 27.3 audio 200ms", "append", "audio-lead-ms=200",
        "power-io", "adapt-20261211",
        "Opt-in ADSP audio DMA lead time 200 ms (vs default 300 ms).",
    ),
    ArmSpec(
        "macos-audio60", "macOS 27.3 audio 60ms", "append", "audio-lead-ms=60",
        "power-io", "adapt-20261211",
        "Opt-in ADSP audio DMA lead time 60 ms (vs default 300 ms).",
    ),
    ArmSpec(
        "macos-psleep1", "macOS 27.3 plat-sleep", "append", "platform-sleep=1",
        "power-io", "adapt-20261211",
        "Stage-1 baseline for platform sleep; use --pair-sleep-guard for sleep-storm-guard=1 A/B.",
    ),
]

ARM_BY_ID: Dict[str, ArmSpec] = {spec.arm_id: spec for spec in ARM_SPECS}


def q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def load_baseline_macos_args(baseline_path: Path) -> str:
    raw = tomllib.loads(baseline_path.read_text(encoding="utf-8"))
    entries = raw.get("entry", [])
    macos = next((e for e in entries if e.get("id") == "macos"), None)
    if macos is None:
        macos = next((e for e in entries if e.get("id") == "xnu"), None)
    if macos is None or not isinstance(macos.get("args"), str):
        raise SystemExit(f"baseline {baseline_path} lacks id='macos' with string args")
    args = macos["args"]
    digest = hashlib.sha256(args.encode("utf-8")).hexdigest()
    if not digest.startswith(EXPECTED_BASELINE_ARGS_SHA256):
        raise SystemExit(
            f"baseline macOS args SHA-256 mismatch: got {digest[:16]}, "
            f"expected prefix {EXPECTED_BASELINE_ARGS_SHA256}"
        )
    return args


def apply_arm(base_args: str, spec: ArmSpec) -> str:
    tokens = base_args.split()
    if spec.delta_kind == "append":
        key = spec.token.split("=", 1)[0]
        if any(t == spec.token or t.startswith(key + "=") for t in tokens):
            raise SystemExit(f"arm {spec.arm_id}: key {key!r} already exists in baseline args")
        return base_args + " " + spec.token
    if spec.delta_kind == "replace":
        old_tok, new_tok = spec.token.split("->", 1)
        count = tokens.count(old_tok)
        if count != 1:
            raise SystemExit(f"arm {spec.arm_id}: expected 1 occurrence of {old_tok!r}, got {count}")
        idx = tokens.index(old_tok)
        tokens[idx] = new_tok
        return " ".join(tokens)
    raise SystemExit(f"unknown delta_kind {spec.delta_kind!r}")


def render_xnu_entry(
    entry_id: str,
    title: str,
    args: str,
    confirm: Optional[str] = None,
    comment: Optional[str] = None,
) -> List[str]:
    out: List[str] = []
    if comment:
        out.append(f"# {comment}")
    out.append("[[entry]]")
    out.append(f"id = {q(entry_id)}")
    out.append(f"title = {q(title)}")
    out.append('type = "xnu"')
    if confirm is not None:
        out.append(f"confirm = {q(confirm)}")
    out.append(f"path = {q(XNU_PATH)}")
    out.append(f"initrd = {q(XNU_INITRD)}")
    out.append(f"args = {q(args)}")
    out.append("")
    return out


def render_toml(
    base_args: str,
    mode: str,
    arm_id: Optional[str],
    pair_sleep_guard: bool,
    debian_args: str,
    boot_splash: bool,
) -> str:
    header = [
        "# SPDX-License-Identifier: BSD-2-Clause-Patent",
        "# Generated by adapt-20261211/01-catalog-boot/make-unixnu-toml-v2.py for Xiaomi Pad 6S Pro (sheng)",
    ]
    if mode == "matrix":
        header.extend([
            "# CANONICAL SINGLE-VARIABLE A/B MATRIX (source of truth; >8 entries).",
            "# DO NOT copy directly to ESP: Ui.c:833 only renders 8 visible rows on 3048x2032 scale 3.",
            "# Generate an 8-row deployable wave with: --mode wave --arm <id>",
        ])
    elif pair_sleep_guard:
        header.append(
            "# DEPLOYABLE 8-ROW SLEEP-STORM-GUARD A/B WAVE (A=platform-sleep=1, B=+sleep-storm-guard=1)."
        )
    else:
        header.append(
            f"# DEPLOYABLE <=8-ROW TRI-BOOT WAVE (arm={arm_id or 'none'}, boot_splash={str(boot_splash).lower()})."
        )

    lines: List[str] = header + [
        "version = 1",
        "",
        "[boot]",
        "timeout = 8",
        'default = "android"',
        "",
        "[ui]",
        "logo = true",
        'tag_style = "type"',
        f"boot_splash = {'true' if boot_splash else 'false'}",
        "",
        "[kits]",
        "autoload = false",
        "",
    ]

    if mode == "matrix":
        lines.extend(render_xnu_entry("macos", "macOS 27.3", base_args,
                                      comment="Baseline macOS entry (byte-identical to deployed c85f8e59)"))
        for spec in ARM_SPECS:
            arm_args = apply_arm(base_args, spec)
            lines.extend(render_xnu_entry(
                spec.arm_id, spec.title, arm_args,
                comment=f"[{spec.group} | req={spec.requires}] {spec.notes}",
            ))
    elif pair_sleep_guard:
        psleep_args = base_args + " platform-sleep=1"
        guard_args = psleep_args + " sleep-storm-guard=1"
        lines.extend(render_xnu_entry(
            "macos-psleep1", "macOS 27.3 plat-sleep A", psleep_args,
            comment="Stage-2 A/B control: platform-sleep=1 (single-token diff vs slot 2)",
        ))
        lines.extend(render_xnu_entry(
            "macos-psleep-guard", "macOS 27.3 sleep-guard B", guard_args,
            comment="Stage-2 A/B treatment: +sleep-storm-guard=1 (@power-io #14)",
        ))
    else:
        lines.extend(render_xnu_entry("macos", "macOS 27.3", base_args,
                                      comment="Baseline macOS entry (byte-identical to deployed c85f8e59)"))
        if arm_id and arm_id != "none":
            if arm_id not in ARM_BY_ID:
                raise SystemExit(
                    f"unknown --arm {arm_id!r}; choices: none, " + ", ".join(ARM_BY_ID)
                )
            spec = ARM_BY_ID[arm_id]
            lines.extend(render_xnu_entry(
                spec.arm_id, spec.title, apply_arm(base_args, spec),
                comment=f"Single-variable A/B arm [{spec.group} | req={spec.requires}]",
            ))

    # Fixed Debian entry (console=tty0 fbcon=map:0)
    lines.extend([
        "# Fixed Debian entry: console=tty0 fbcon=map:0 (replaces broken fbcon=map:1)",
        "[[entry]]",
        'id = "debian"',
        'title = "Debian Linux"',
        'type = "linux"',
        f"path = {q(DEBIAN_PATH)}",
        f"dtb = {q(DEBIAN_DTB)}",
        f"args = {q(debian_args)}",
        "",
        "[[entry]]",
        'id = "android"',
        'title = "HyperOS"',
        'type = "action"',
        'action = "android"',
        "",
    ])

    lines.extend(render_xnu_entry(
        "macos-install",
        "Initialize macOS Data and boot",
        base_args + " data-reset=1",
        confirm="ERASE all macOS Data and re-initialize from seed?",
    ))

    lines.extend([
        "[[entry]]",
        'id = "fastboot"',
        'title = "Fastboot"',
        'type = "action"',
        'action = "fastboot"',
        "",
        "[[entry]]",
        'id = "reset"',
        'title = "Restart"',
        'type = "action"',
        'action = "reset"',
        "",
        "[[entry]]",
        'id = "shutdown"',
        'title = "Power off"',
        'type = "action"',
        'action = "shutdown"',
        "",
    ])

    text = "\n".join(lines)
    # Self-parse check before writing
    parsed = tomllib.load(io.BytesIO(text.encode("utf-8")))
    entries = parsed.get("entry", [])
    if mode == "wave" and len(entries) > 8:
        raise SystemExit(f"wave mode exceeded 8 visible rows: {len(entries)}")
    return text


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", required=True, type=Path,
                    help="Deployed baseline TOML (e.g. triboot-20261209/unixnu-triboot.toml)")
    ap.add_argument("--mode", choices=["matrix", "wave"], default="matrix",
                    help="matrix = full catalog; wave = <=8-row deployable ESP file")
    ap.add_argument("--arm", default=None,
                    help="Single-var arm id for wave mode (or 'none' for 7-row clean tri-boot)")
    ap.add_argument("--pair-sleep-guard", action="store_true",
                    help="Wave mode: pair platform-sleep=1 (slot 1) vs +sleep-storm-guard=1 (slot 2)")
    ap.add_argument("--debian-args", default=DEBIAN_ARGS_FIXED,
                    help="Override Debian kernel cmdline")
    ap.add_argument("--firstboot", action="store_true",
                    help="Set ui.boot_splash = false for Debian first-boot diagnostics")
    ap.add_argument("--list-arms", action="store_true",
                    help="List all supported single-variable arm ids and exit")
    ap.add_argument("-o", "--output", type=Path, help="Output TOML path")
    ns = ap.parse_args(argv)

    if ns.list_arms:
        for spec in ARM_SPECS:
            print(f"{spec.arm_id:20s} [{spec.group:11s}] ({spec.delta_kind}: {spec.token}) -- {spec.notes}")
        return 0

    if not ns.output:
        ap.error("-o/--output is required unless --list-arms is set")
    if ns.pair_sleep_guard and ns.mode != "wave":
        ap.error("--pair-sleep-guard requires --mode wave")

    base_args = load_baseline_macos_args(ns.baseline)
    text = render_toml(
        base_args=base_args,
        mode=ns.mode,
        arm_id=ns.arm,
        pair_sleep_guard=ns.pair_sleep_guard,
        debian_args=ns.debian_args,
        boot_splash=not ns.firstboot,
    )
    ns.output.parent.mkdir(parents=True, exist_ok=True)
    with open(ns.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)

    parsed = tomllib.loads(text)
    ids = [e["id"] for e in parsed["entry"]]
    print(f"Wrote {ns.output} ({len(text.encode('utf-8'))} B, {len(ids)} entries): {', '.join(ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
