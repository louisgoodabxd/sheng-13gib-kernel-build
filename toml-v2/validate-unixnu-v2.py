#!/usr/bin/env python3
"""Offline validator for Sheng UniXNU v2 TOML matrix and deployable 8-row waves.

Checks enforced (derived from pinned UniXNULib Config.c / Ui.c / DarwinBoot BootArgs.h):
  1. LF-only encoding, valid UTF-8, valid TOML, `version == 1`.
  2. `[boot].default` matches a non-confirm entry id; `[ui].tag_style` in {action, type, hidden}.
  3. Non-empty unique entry ids; valid `type` in {efi, linux, xnu, action}; valid `action`.
  4. ASCII-only relative/absolute paths without `..`; optional `--esp-root` file existence check.
  5. Every entry's `args` length < 1000 B (DarwinBoot `CommandLine[1024]` margin) and no duplicate keys.
  6. First entry MUST NOT contain `data-reset=`.
  7. Baseline `macos` entry `args` MUST be byte-identical to deployed `--baseline` TOML (SHA-256 c65dd464e75b9559...).
  8. Strict single-variable attribution:
     - Every `macos-*` entry (except `macos-install`) MUST differ from baseline `macos` by
       EXACTLY ONE token (either 1 appended known token OR 1 single key=val substitution like cpufreq=4->3),
       UNLESS `--allow-sleep-pair` is passed for a dedicated 2-slot `macos-psleep1` / `macos-psleep-guard` wave
       (where slot 2 must differ from slot 1 by exactly `+sleep-storm-guard=1`).
     - Rejects legacy confounded `macos-gpu` (`gpu-dcvs-min=1` + `gpu-dcvs-boost-ms=200`).
     - Rejects illegal combinations (`display-off-gate=*` with `gop-fence-irq=0`).
  9. Debian entry check: verifies `console=tty0` and `fbcon=map:0`, rejects broken `fbcon=map:1`.
 10. Deployable wave capacity check (`--deployable`): enforces `len(entries) <= 8`
     (`Ui.c:833` VisibleRows = 8 at 3048x2032 scale 3, no scrolling).

Includes `--self-test` running positive + 10 negative mutation tests.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

VALID_TYPES = {"efi", "linux", "xnu", "action"}
CORE_ACTIONS = {"reset", "shutdown", "exit", "tools"}
BOOTFLAG_ACTIONS = {"android", "fastboot"}
VALID_TAG_STYLES = {"action", "type", "hidden"}
MAX_ARGS_BYTES = 1000
MAX_VISIBLE_ROWS = 8

# Allowed single-variable tokens synchronized with @cpu-thermal (#9), @gpu-display (#17), @power-io (#14)
ALLOWED_SINGLE_APPEND_TOKENS: Set[str] = {
    # Zero-build
    "gop-fence-irq=0",
    "gpu-dcvs-min=1",
    "gpu-dcvs-boost-ms=200",
    # CI Electron / TRIM
    "vm-anywhere-16k=0",
    "data-trim=1",
    # @cpu-thermal (#9)
    "cpufreq-l3-dyn=1",
    "cpufreq-idle-ms=64",
    "cpufreq-mem-eco=1",
    "cpufreq-mid-hispeed=0",
    # @gpu-display (#17)
    "gpu-gx-idle=1",
    "gpu-dcvs-active-min=6",
    "gpu-dcvs-display-top=1",
    "display-off-gate=1",
    "display-off-gate=2",
    "display-off-gate=3",
    # @power-io (#14)
    "ufs-bounce-kb=1024",
    "touch-lid-suppress=1",
    "wifi-ps=1",
    "wifi-ps=2",
    "wifi-fast-join=1",
    "audio-lead-ms=200",
    "audio-lead-ms=60",
    "platform-sleep=1",
}

ALLOWED_SINGLE_REPLACEMENTS: Set[Tuple[str, str]] = {
    ("cpufreq=4", "cpufreq=3"),
}


def token_diff(base_tokens: List[str], arm_tokens: List[str]) -> Tuple[List[str], List[str]]:
    """Compute exact (removed, added) multiset-aware token diff preserving order."""
    base_counts: Dict[str, int] = {}
    for t in base_tokens:
        base_counts[t] = base_counts.get(t, 0) + 1
    arm_counts: Dict[str, int] = {}
    for t in arm_tokens:
        arm_counts[t] = arm_counts.get(t, 0) + 1
    removed: List[str] = []
    added: List[str] = []
    for t in base_tokens:
        if arm_counts.get(t, 0) > 0:
            arm_counts[t] -= 1
        else:
            removed.append(t)
    # Recompute added cleanly
    base_counts2: Dict[str, int] = {}
    for t in base_tokens:
        base_counts2[t] = base_counts2.get(t, 0) + 1
    for t in arm_tokens:
        if base_counts2.get(t, 0) > 0:
            base_counts2[t] -= 1
        else:
            added.append(t)
    return removed, added


def check_duplicate_keys(tokens: List[str]) -> Optional[str]:
    seen: Set[str] = set()
    for t in tokens:
        if "=" in t:
            k = t.split("=", 1)[0]
            if k in seen:
                return k
            seen.add(k)
    return None


def validate_toml_file(
    toml_path: Path,
    baseline_path: Path,
    esp_root: Optional[Path] = None,
    deployable: bool = False,
    allow_sleep_pair: bool = False,
) -> Tuple[List[str], List[str]]:
    errors: List[str] = []
    notes: List[str] = []

    raw_bytes = toml_path.read_bytes()
    if b"\r\n" in raw_bytes or b"\r" in raw_bytes:
        errors.append(f"{toml_path}: contains CR/CRLF line endings (LF required)")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"{toml_path}: invalid UTF-8: {exc}"], notes

    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [f"{toml_path}: invalid TOML: {exc}"], notes

    # Load baseline macOS entry args
    base_doc = tomllib.loads(baseline_path.read_text(encoding="utf-8"))
    base_macos = next((e for e in base_doc.get("entry", []) if e.get("id") == "macos"), None)
    if base_macos is None or not isinstance(base_macos.get("args"), str):
        return [f"baseline {baseline_path}: missing id='macos'"], notes
    baseline_args: str = base_macos["args"]
    baseline_tokens = baseline_args.split()
    baseline_sha = hashlib.sha256(baseline_args.encode("utf-8")).hexdigest()

    # 1. Schema version
    if doc.get("version") != 1:
        errors.append(f"version must be 1, got {doc.get('version')!r}")

    # 2. UI section
    ui = doc.get("ui", {})
    tag_style = ui.get("tag_style")
    if tag_style not in VALID_TAG_STYLES:
        errors.append(f"ui.tag_style={tag_style!r} not in {sorted(VALID_TAG_STYLES)}")

    # 3. Entries
    entries = doc.get("entry", [])
    if not isinstance(entries, list) or not entries:
        errors.append("no [[entry]] tables present")
        return errors, notes

    if deployable and len(entries) > MAX_VISIBLE_ROWS:
        errors.append(
            f"deployable TOML has {len(entries)} entries > Ui.c VisibleRows ({MAX_VISIBLE_ROWS})"
        )

    ids: Set[str] = set()
    by_id: Dict[str, dict] = {}
    for idx, entry in enumerate(entries):
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid.strip():
            errors.append(f"entry[{idx}]: missing/empty id")
            continue
        if eid in ids:
            errors.append(f"entry[{idx}]: duplicate id {eid!r}")
        ids.add(eid)
        by_id[eid] = entry

        etype = entry.get("type")
        if etype not in VALID_TYPES:
            errors.append(f"entry {eid!r}: invalid type {etype!r}")

        if etype == "action":
            act = entry.get("action")
            if act in BOOTFLAG_ACTIONS:
                notes.append(f"entry {eid!r}: uses ShengBootFlag FD action {act!r}")
            elif act not in CORE_ACTIONS:
                errors.append(f"entry {eid!r}: invalid action {act!r}")
        else:
            for field in ("path", "initrd", "dtb"):
                val = entry.get(field)
                if field == "path" and not val:
                    errors.append(f"entry {eid!r}: non-action entry missing path")
                if val is not None:
                    if not isinstance(val, str):
                        errors.append(f"entry {eid!r}.{field}: must be string")
                    else:
                        if not val.isascii():
                            errors.append(f"entry {eid!r}.{field}: non-ASCII path {val!r}")
                        if ".." in val.split("/") or ".." in val.split("\\"):
                            errors.append(f"entry {eid!r}.{field}: '..' forbidden in {val!r}")
                        if esp_root is not None:
                            rel = val.lstrip("/") if val.startswith("/") else f"EFI/UniXNU/{val}"
                            target = esp_root / rel
                            if not target.is_file():
                                errors.append(f"entry {eid!r}.{field}: missing file {target}")

        args = entry.get("args", "")
        if args:
            args_bytes = len(args.encode("utf-8"))
            if args_bytes >= MAX_ARGS_BYTES:
                errors.append(f"entry {eid!r}: args length {args_bytes} B >= {MAX_ARGS_BYTES} B limit")
            if not args.isascii():
                errors.append(f"entry {eid!r}: non-ASCII args")
            toks = args.split()
            dup = check_duplicate_keys(toks)
            if dup is not None:
                errors.append(f"entry {eid!r}: duplicate key {dup!r} in args")
            # Illegal combination guard (@gpu-display #17)
            has_dispoff = any(t.startswith("display-off-gate=") and t != "display-off-gate=0" for t in toks)
            has_fence0 = "gop-fence-irq=0" in toks
            if has_dispoff and has_fence0:
                errors.append(f"entry {eid!r}: illegal combination display-off-gate + gop-fence-irq=0")

    # 4. Boot default check
    boot = doc.get("boot", {})
    default_id = boot.get("default")
    if default_id not in by_id:
        errors.append(f"boot.default={default_id!r} does not match any entry id")
    elif by_id[default_id].get("confirm"):
        errors.append(f"boot.default={default_id!r} cannot have confirm= (countdown skips it)")

    # 5. First entry must never contain data-reset=
    first_args = entries[0].get("args", "")
    if "data-reset=" in first_args.split():
        errors.append(f"first entry {entries[0].get('id')!r} must not contain data-reset=")
    if any(t.startswith("data-reset=") for t in first_args.split()):
        errors.append(f"first entry {entries[0].get('id')!r} must not contain data-reset=")

    # 6. Baseline macOS byte-identity & single-variable A/B checks
    if allow_sleep_pair:
        # Dedicated 2-arm sleep-guard wave: slot 1 = baseline+platform-sleep=1, slot 2 = slot1+sleep-storm-guard=1
        p1 = by_id.get("macos-psleep1")
        p2 = by_id.get("macos-psleep-guard")
        if not p1 or not p2:
            errors.append("sleep-pair mode requires both macos-psleep1 and macos-psleep-guard")
        else:
            r1, a1 = token_diff(baseline_tokens, p1.get("args", "").split())
            if r1 != [] or a1 != ["platform-sleep=1"]:
                errors.append(f"macos-psleep1 must be baseline + platform-sleep=1, got -{r1} +{a1}")
            r2, a2 = token_diff(p1.get("args", "").split(), p2.get("args", "").split())
            if r2 != [] or a2 != ["sleep-storm-guard=1"]:
                errors.append(f"macos-psleep-guard must be macos-psleep1 + sleep-storm-guard=1, got -{r2} +{a2}")
    else:
        mac = by_id.get("macos")
        if mac is None:
            errors.append("missing baseline id='macos' entry")
        else:
            if mac.get("args") != baseline_args:
                got_sha = hashlib.sha256(mac.get("args", "").encode("utf-8")).hexdigest()
                errors.append(
                    f"baseline 'macos' args NOT byte-identical to deployed {baseline_sha[:16]} (got {got_sha[:16]})"
                )
            else:
                notes.append(f"baseline 'macos' args verified byte-identical ({len(baseline_args)} B, sha256={baseline_sha[:16]})")

        for eid, entry in by_id.items():
            if not eid.startswith("macos-"):
                continue
            if eid == "macos-install":
                if not entry.get("confirm"):
                    errors.append("macos-install must define confirm= prompt")
                rem, add = token_diff(baseline_tokens, entry.get("args", "").split())
                if rem != [] or add != ["data-reset=1"]:
                    errors.append(f"macos-install must be baseline + data-reset=1, got -{rem} +{add}")
                continue

            if eid == "macos-gpu":
                errors.append("confounded legacy entry 'macos-gpu' is forbidden (use macos-gpu-floor1 / macos-gpu-boost200)")
                continue

            rem, add = token_diff(baseline_tokens, entry.get("args", "").split())
            if len(rem) == 0 and len(add) == 1:
                tok = add[0]
                if tok not in ALLOWED_SINGLE_APPEND_TOKENS:
                    errors.append(f"arm {eid!r}: unknown/unapproved single token +{tok!r}")
                else:
                    notes.append(f"arm {eid!r}: +{tok} ({len(entry.get('args', ''))} B)")
            elif len(rem) == 1 and len(add) == 1:
                pair = (rem[0], add[0])
                if pair not in ALLOWED_SINGLE_REPLACEMENTS:
                    errors.append(f"arm {eid!r}: unapproved substitution {rem[0]!r} -> {add[0]!r}")
                else:
                    notes.append(f"arm {eid!r}: {rem[0]} -> {add[0]} ({len(entry.get('args', ''))} B)")
            else:
                errors.append(
                    f"arm {eid!r}: NOT single-variable delta vs baseline (removed={rem}, added={add})"
                )

    # 7. Debian entry cmdline sanity
    deb = by_id.get("debian")
    if deb is not None:
        dtoks = deb.get("args", "").split()
        if "fbcon=map:1" in dtoks:
            errors.append("debian entry still has broken fbcon=map:1 (must be console=tty0 fbcon=map:0)")
        if "fbcon=map:0" not in dtoks or "console=tty0" not in dtoks:
            errors.append("debian entry must include both console=tty0 and fbcon=map:0")
        else:
            notes.append("debian entry verified: console=tty0 fbcon=map:0")

    return errors, notes


def run_self_test(baseline_path: Path, valid_matrix: Path, valid_wave: Path) -> int:
    print("Running validate-unixnu-v2.py --self-test ...")
    # Positive checks
    errs, _ = validate_toml_file(valid_matrix, baseline_path, deployable=False)
    assert not errs, f"expected valid matrix to pass, got {errs}"
    errs, _ = validate_toml_file(valid_wave, baseline_path, deployable=True)
    assert not errs, f"expected valid wave to pass, got {errs}"

    wave_text = valid_wave.read_text(encoding="utf-8")

    # 10 negative mutations that MUST fail
    mutations = [
        ("crlf", wave_text.replace("\n", "\r\n"), False, "CR/CRLF"),
        ("bad_version", wave_text.replace("version = 1", "version = 2", 1), False, "version must be 1"),
        ("bad_tag_style", wave_text.replace('tag_style = "type"', 'tag_style = "pretty"', 1), False, "tag_style"),
        ("bad_type", wave_text.replace('type = "linux"', 'type = "macho"', 1), False, "invalid type"),
        ("dup_id", wave_text.replace('id = "shutdown"', 'id = "reset"', 1), False, "duplicate id"),
        ("two_token_arm", wave_text.replace("gpu-dcvs-boost-ms=200", "gpu-dcvs-min=1 gpu-dcvs-boost-ms=200", 1), False, "NOT single-variable"),
        ("illegal_dispoff_fence0", wave_text.replace("gpu-dcvs-boost-ms=200", "display-off-gate=1 gop-fence-irq=0", 1), False, "illegal combination"),
        ("over_1000b_args", wave_text.replace("gpu-dcvs-boost-ms=200", "gpu-dcvs-boost-ms=200 " + "x=1 " * 40, 1), False, "args length"),
        ("broken_fbcon1", wave_text.replace('console=tty0 fbcon=map:0"', 'fbcon=map:1"', 1), False, "fbcon=map:1"),
        ("too_many_rows_deployable", wave_text + '\n[[entry]]\nid = "extra"\ntitle = "Extra"\ntype = "action"\naction = "reset"\n', True, "VisibleRows"),
        ("data_reset_first", wave_text.replace('log-video=1"', 'log-video=1 data-reset=1"', 1), False, "data-reset="),
        ("mutated_baseline", wave_text.replace("log-video=1", "log-video=2", 1), False, "NOT byte-identical"),
    ]

    with tempfile.TemporaryDirectory() as td:
        for name, content, deployable, expect_substr in mutations:
            p = Path(td) / f"{name}.toml"
            p.write_bytes(content.encode("utf-8"))
            m_errs, _ = validate_toml_file(p, baseline_path, deployable=deployable)
            if not m_errs or not any(expect_substr in e for e in m_errs):
                print(f"FAIL negative test {name}: expected {expect_substr!r}, got {m_errs}", file=sys.stderr)
                return 1
            print(f"  [PASS neg] {name:26s} -> caught: {m_errs[0]}")

    print(f"Self-test PASSED (2 positive + {len(mutations)} negative cases).")
    return 0


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("toml", nargs="?", type=Path, help="TOML file to validate")
    ap.add_argument("--baseline", required=True, type=Path, help="Deployed baseline TOML")
    ap.add_argument("--esp-root", type=Path, default=None, help="Optional ESP root to verify file existence")
    ap.add_argument("--deployable", action="store_true", help="Enforce <=8 visible menu rows")
    ap.add_argument("--allow-sleep-pair", action="store_true", help="Validate 2-arm sleep-guard wave")
    ap.add_argument("--self-test", action="store_true", help="Run built-in positive/negative self-tests")
    ap.add_argument("--wave", type=Path, default=None, help="Deployable wave TOML for --self-test")
    ns = ap.parse_args(argv)

    if ns.self_test:
        if not ns.toml or not ns.wave:
            ap.error("--self-test requires <matrix.toml> and --wave <wave.toml>")
        return run_self_test(ns.baseline, ns.toml, ns.wave)

    if not ns.toml:
        ap.error("toml path is required")

    errs, notes = validate_toml_file(
        ns.toml,
        ns.baseline,
        esp_root=ns.esp_root,
        deployable=ns.deployable,
        allow_sleep_pair=ns.allow_sleep_pair,
    )
    for n in notes:
        print(f"  [ok] {n}")
    if errs:
        for e in errs:
            print(f"  [ERR] {e}", file=sys.stderr)
        print(f"FAIL ({len(errs)} error(s))", file=sys.stderr)
        return 1
    print(f"PASS: {ns.toml}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
