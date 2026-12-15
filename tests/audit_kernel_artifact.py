#!/usr/bin/env python3
"""
Pre-flash safety and performance audit for Sheng macOS label kernel artifacts.

Zero-dependency (Python 3 standard library only). Read-only.

Checks:
  * Artifact completeness (kernel.macho, kernel.macho.vroot, kernel.json,
    capacity.txt, SHA256SUMS.txt) when an artifact directory is supplied.
  * SHA-256 verification of kernel.macho and kernel.macho.vroot against
    SHA256SUMS.txt.
  * kernel.macho.vroot byte equality against expected root-policies.bin.
  * capacity.txt bootstrap page-table capacity (ARM_PGBYTES * 48).
  * kernel.json XnuPrelink completeness (mapping_complete + empty missing/stubbed).
  * 64-bit Mach-O / MH_FILESET parsing (LC_SEGMENT_64, LC_FILESET_ENTRY),
    inner com.apple.kernel layout, __TEXT / __TEXT_EXEC tail slack, outer gap
    before __DATA / __DATA_CONST, overlap validation, and baseline deltas.
  * Binary string scan for required feature boot-args, the macOS partition
    label string, and UBSan minimal runtime handler symbols.

Exit codes:
  0  audit PASS
  1  audit FAIL (one or more hard failures)
  2  usage / input error
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Mach-O constants
# ---------------------------------------------------------------------------

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC_64_BE = 0xCFFAEDFE
MH_EXECUTE = 0x2
MH_FILESET = 0xC

LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035

SEGMENT_CMD_SIZE = 72
SECTION_64_SIZE = 80
FILESET_ENTRY_CMD_SIZE = 32

DEFAULT_ARTIFACT_DIR = (
    r"E:\desktop\Sheng Macos\triboot-20261209"
    r"\nas-out-kernel-20261215-a740pr37-clean"
)
DEFAULT_BASELINE = (
    r"E:\desktop\Sheng Macos\triboot-20261209"
    r"\nas-out-kernel-20261215-a740pr37-clean\kernel.macho"
)

# Required feature boot-arg markers (new audit specification).
REQUIRED_FEATURES = [
    "gpu-dcvs-min",
    "cpufreq-l3-dyn",
    "cpufreq-mem-eco",
    "display-off-gate",
    "data-trim",
    "keyboard-tap",
]

# Additional optimization markers reported for visibility only.
OPTIONAL_FEATURES = [
    "vm-anywhere-16k",
    "locationd-state-fix",
    "apfs-trim",
    "gpu-gx-idle",
    "ufs-bounce-kb",
    "wifi-ps",
    "touch-lid-suppress",
]

UBSAN_MARKERS = [
    "__ubsan_handle_add_overflow_minimal",
    "__ubsan_handle_sub_overflow_minimal",
    "__ubsan_handle_mul_overflow_minimal",
    "__ubsan_handle_divrem_overflow_minimal",
    "__ubsan_handle_negate_overflow_minimal",
    "__ubsan_handle_out_of_bounds",
    "__ubsan_handle_type_mismatch",
    "__ubsan_handle_",
]

UBSAN_TRAP_DIAGNOSTICS = [
    "UBSan: ",
    "ubsan: ",
    "runtime error:",
    "UndefinedBehaviorSanitizer",
]

MACOS_LABEL_MARKERS = [
    "macos",
    "macos\x00",
]

EXPECTED_SECTIONS = [
    "__text",
    "__cstring",
    "__os_log",
    "__const",
    "__fips_hmacs",
    "__hib_text",
    "__commpage_text",
]

SCAN_CHUNK_SIZE = 8 * 1024 * 1024


# ---------------------------------------------------------------------------
# Errors / reporting
# ---------------------------------------------------------------------------


class MachOError(Exception):
    """Raised when a Mach-O file cannot be parsed or is structurally invalid."""


class AuditReport:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []

    def add(
        self,
        name: str,
        status: str,
        detail: str,
        **extra: Any,
    ) -> None:
        entry: Dict[str, Any] = {
            "name": name,
            "status": status,
            "detail": detail,
        }
        entry.update(extra)
        self.checks.append(entry)

    def failures(self) -> List[Dict[str, Any]]:
        return [c for c in self.checks if c["status"] == "FAIL"]

    def warnings(self) -> List[Dict[str, Any]]:
        return [c for c in self.checks if c["status"] == "WARN"]


# ---------------------------------------------------------------------------
# Utility: hashing / string scan
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(SCAN_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan_markers(path: Path, markers: Iterable[bytes]) -> Dict[bytes, int]:
    """Stream-count byte-string occurrences (non-overlapping within each string)."""
    marker_list = list(dict.fromkeys(markers))
    counts: Dict[bytes, int] = {m: 0 for m in marker_list}
    if not marker_list:
        return counts

    max_len = max(len(m) for m in marker_list)
    keep = max(0, max_len - 1)
    tail = b""

    with path.open("rb") as f:
        while True:
            chunk = f.read(SCAN_CHUNK_SIZE)
            if not chunk:
                break
            buf = tail + chunk
            tail_len = len(tail)
            for m in marker_list:
                mlen = len(m)
                pos = 0
                while True:
                    idx = buf.find(m, pos)
                    if idx < 0:
                        break
                    # Ignore matches fully contained in the carried tail; they were
                    # already counted in the previous iteration.
                    if idx + mlen > tail_len:
                        counts[m] += 1
                    pos = idx + mlen
            tail = buf[-keep:] if keep else b""
    return counts


# ---------------------------------------------------------------------------
# Mach-O parser
# ---------------------------------------------------------------------------


def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def parse_macho_at(f, offset: int, file_size: int, label: str) -> Dict[str, Any]:
    if offset < 0 or offset + 28 > file_size:
        raise MachOError(
            f"{label}: Mach-O header offset {offset:#x} is outside file "
            f"(size {file_size:#x})"
        )

    f.seek(offset)
    head = f.read(32)
    if len(head) < 32:
        raise MachOError(f"{label}: truncated 64-bit Mach-O header at {offset:#x}")

    magic_le = struct.unpack_from("<I", head, 0)[0]
    if magic_le == MH_MAGIC_64:
        endian = "<"
    elif magic_le == MH_MAGIC_64_BE:
        endian = ">"
    else:
        raise MachOError(
            f"{label}: invalid 64-bit Mach-O magic {magic_le:#010x} at {offset:#x}"
        )

    (
        magic,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
        reserved,
    ) = struct.unpack_from(endian + "IIIIIIII", head, 0)

    if ncmds > 100000 or sizeofcmds > file_size:
        raise MachOError(
            f"{label}: implausible load command table "
            f"(ncmds={ncmds}, sizeofcmds={sizeofcmds:#x})"
        )

    commands_start = offset + 32
    commands_end = commands_start + sizeofcmds
    if commands_end > file_size:
        raise MachOError(
            f"{label}: load commands extend past end of file "
            f"({commands_end:#x} > {file_size:#x})"
        )

    segments: List[Dict[str, Any]] = []
    fileset_entries: List[Dict[str, Any]] = []

    f.seek(commands_start)
    for idx in range(ncmds):
        cmd_pos = f.tell()
        if cmd_pos + 8 > commands_end:
            raise MachOError(
                f"{label}: load command {idx} header exceeds sizeofcmds"
            )
        cmd, cmdsize = struct.unpack(endian + "II", f.read(8))
        if cmdsize < 8:
            raise MachOError(
                f"{label}: load command {idx} has invalid cmdsize {cmdsize}"
            )
        if cmd_pos + cmdsize > file_size or cmd_pos + cmdsize > commands_end:
            raise MachOError(
                f"{label}: load command {idx} ({cmd:#x}) at {cmd_pos:#x} "
                f"with cmdsize {cmdsize:#x} exceeds table/file bounds"
            )
        f.seek(cmd_pos)
        raw = f.read(cmdsize)

        if cmd == LC_SEGMENT_64:
            if cmdsize < SEGMENT_CMD_SIZE:
                raise MachOError(
                    f"{label}: LC_SEGMENT_64 command too small ({cmdsize})"
                )
            segname = _cstr(raw[8:24])
            (
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                sflags,
            ) = struct.unpack_from(endian + "QQQQIIII", raw, 24)
            required_size = SEGMENT_CMD_SIZE + nsects * SECTION_64_SIZE
            if cmdsize < required_size:
                raise MachOError(
                    f"{label}: segment {segname} declares {nsects} sections "
                    f"but cmdsize {cmdsize} < {required_size}"
                )
            sections: List[Dict[str, Any]] = []
            for s in range(nsects):
                so = SEGMENT_CMD_SIZE + s * SECTION_64_SIZE
                sectname = _cstr(raw[so : so + 16])
                sect_segname = _cstr(raw[so + 16 : so + 32])
                addr, size, sec_offset, align, reloff, nreloc, sflags2, r1, r2, r3 = (
                    struct.unpack_from(endian + "QQIIIIIIII", raw, so + 32)
                )
                sections.append(
                    {
                        "sectname": sectname,
                        "segname": sect_segname,
                        "addr": addr,
                        "size": size,
                        "offset": sec_offset,
                        "align": align,
                        "reloff": reloff,
                        "nreloc": nreloc,
                        "flags": sflags2,
                    }
                )
            segments.append(
                {
                    "segname": segname,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "nsects": nsects,
                    "flags": sflags,
                    "sections": sections,
                }
            )

        elif cmd == LC_FILESET_ENTRY:
            if cmdsize < FILESET_ENTRY_CMD_SIZE:
                raise MachOError(
                    f"{label}: LC_FILESET_ENTRY command too small ({cmdsize})"
                )
            vmaddr, fileoff, entry_id_off, reserved_entry = struct.unpack_from(
                endian + "QQII", raw, 8
            )
            if entry_id_off >= cmdsize:
                raise MachOError(
                    f"{label}: LC_FILESET_ENTRY entry_id offset {entry_id_off} "
                    f"out of command bounds ({cmdsize})"
                )
            entry_id = _cstr(raw[entry_id_off:])
            fileset_entries.append(
                {
                    "entry_id": entry_id,
                    "vmaddr": vmaddr,
                    "fileoff": fileoff,
                    "reserved": reserved_entry,
                }
            )

        # Note: all other load commands are intentionally ignored but their
        # sizes and bounds were validated above.

    # Basic file-range validation for segments.
    for seg in segments:
        if seg["filesize"] > 0:
            end = seg["fileoff"] + seg["filesize"]
            if end > file_size:
                raise MachOError(
                    f"{label}: segment {seg['segname']} file range "
                    f"{seg['fileoff']:#x}..{end:#x} exceeds file size {file_size:#x}"
                )

    return {
        "offset": offset,
        "endian": endian,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": flags,
        "segments": segments,
        "segments_by_name": {s["segname"]: s for s in segments},
        "fileset_entries": fileset_entries,
    }


def _segment_layout(seg: Dict[str, Any]) -> Dict[str, Any]:
    vmaddr = seg["vmaddr"]
    vmsize = seg["vmsize"]
    fileoff = seg["fileoff"]
    filesize = seg["filesize"]
    vm_end = vmaddr + vmsize
    file_end = fileoff + filesize
    sections = seg["sections"]

    last_vm_sec: Optional[Dict[str, Any]] = None
    last_vm_end: Optional[int] = None
    for sec in sections:
        sec_end = sec["addr"] + sec["size"]
        if last_vm_end is None or sec_end > last_vm_end:
            last_vm_end = sec_end
            last_vm_sec = sec

    last_file_end: Optional[int] = None
    last_file_sec: Optional[Dict[str, Any]] = None
    for sec in sections:
        if sec["size"] == 0 or sec["offset"] == 0:
            continue
        sec_end = sec["offset"] + sec["size"]
        if last_file_end is None or sec_end > last_file_end:
            last_file_end = sec_end
            last_file_sec = sec

    tail_slack = (vm_end - last_vm_end) if last_vm_end is not None else vmsize
    file_tail_slack = (
        file_end - last_file_end if last_file_end is not None else filesize
    )

    return {
        "segname": seg["segname"],
        "vmaddr": vmaddr,
        "vmsize": vmsize,
        "vm_end": vm_end,
        "fileoff": fileoff,
        "filesize": filesize,
        "file_end": file_end,
        "tail_slack": tail_slack,
        "file_tail_slack": file_tail_slack,
        "last_section": last_vm_sec["sectname"] if last_vm_sec else None,
        "last_section_end": last_vm_end,
        "last_file_section": last_file_sec["sectname"] if last_file_sec else None,
        "last_file_section_end": last_file_end,
        "sections": [
            {
                "sectname": s["sectname"],
                "addr": s["addr"],
                "size": s["size"],
                "offset": s["offset"],
                "end": s["addr"] + s["size"],
                "file_end": s["offset"] + s["size"] if s["size"] > 0 else s["offset"],
            }
            for s in sections
        ],
    }


def _next_segment_vm_gap(
    inner_segments: List[Dict[str, Any]], target: Dict[str, Any]
) -> Tuple[Optional[str], Optional[int]]:
    target_end = target["vmaddr"] + target["vmsize"]
    candidates = [
        s
        for s in inner_segments
        if s["vmsize"] > 0 and s["vmaddr"] > target["vmaddr"]
    ]
    if not candidates:
        return None, None
    nxt = min(candidates, key=lambda s: s["vmaddr"])
    return nxt["segname"], nxt["vmaddr"] - target_end


def _ranges_overlap(
    a_start: int, a_end: int, b_start: int, b_end: int
) -> bool:
    if a_end <= a_start or b_end <= b_start:
        return False
    return a_start < b_end and b_start < a_end


def analyze_macho_file(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise MachOError(f"file not found: {path}")
    file_size = path.stat().st_size
    with path.open("rb") as f:
        outer = parse_macho_at(f, 0, file_size, "outer")

        is_fileset = outer["filetype"] == MH_FILESET
        if is_fileset:
            kernel_entry = None
            for entry in outer["fileset_entries"]:
                if entry["entry_id"] == "com.apple.kernel":
                    kernel_entry = entry
                    break
            if kernel_entry is None:
                raise MachOError(
                    "outer MH_FILESET has no LC_FILESET_ENTRY for "
                    "com.apple.kernel"
                )
            inner_offset = kernel_entry["fileoff"]
            if inner_offset < 32 or inner_offset >= file_size:
                raise MachOError(
                    f"com.apple.kernel fileset fileoff {inner_offset:#x} is "
                    f"outside file (size {file_size:#x})"
                )
            inner = parse_macho_at(f, inner_offset, file_size, "com.apple.kernel")
        else:
            # Allow single-file inner MH_EXECUTE audits (e.g. --kernel on an
            # extracted kernel), but record that this was not an MH_FILESET.
            kernel_entry = None
            inner_offset = 0
            inner = outer

    inner_segments = inner["segments"]
    inner_by_name = inner["segments_by_name"]

    layout_errors: List[str] = []

    if is_fileset:
        if inner["filetype"] != MH_EXECUTE:
            layout_errors.append(
                f"com.apple.kernel filetype is {inner['filetype']} "
                f"(expected MH_EXECUTE={MH_EXECUTE})"
            )
    else:
        layout_errors.append(
            f"kernel binary filetype is {outer['filetype']} "
            f"(expected MH_FILESET={MH_FILESET})"
        )

    required_inner_segments = ["__TEXT", "__TEXT_EXEC"]
    for name in required_inner_segments:
        if name not in inner_by_name or inner_by_name[name]["vmsize"] == 0:
            layout_errors.append(f"missing/empty inner segment {name}")

    text_layout = (
        _segment_layout(inner_by_name["__TEXT"])
        if "__TEXT" in inner_by_name
        else None
    )
    text_exec_layout = (
        _segment_layout(inner_by_name["__TEXT_EXEC"])
        if "__TEXT_EXEC" in inner_by_name
        else None
    )

    # Tail slack to next segment (VM address order).
    if "__TEXT" in inner_by_name:
        text_layout["next_segment"], text_layout["vm_gap_to_next_segment"] = (
            _next_segment_vm_gap(inner_segments, inner_by_name["__TEXT"])
        )
    if "__TEXT_EXEC" in inner_by_name:
        (
            text_exec_layout["next_segment"],
            text_exec_layout["vm_gap_to_next_segment"],
        ) = _next_segment_vm_gap(inner_segments, inner_by_name["__TEXT_EXEC"])

    # Overlap validation: inner __TEXT_EXEC must not overlap __KLD / __DATA.
    overlaps: List[Dict[str, Any]] = []
    if "__TEXT_EXEC" in inner_by_name:
        te = inner_by_name["__TEXT_EXEC"]
        for other_name in ("__KLD", "__DATA"):
            other = inner_by_name.get(other_name)
            if other is None:
                continue
            vm_overlap = _ranges_overlap(
                te["vmaddr"],
                te["vmaddr"] + te["vmsize"],
                other["vmaddr"],
                other["vmaddr"] + other["vmsize"],
            )
            file_overlap = _ranges_overlap(
                te["fileoff"],
                te["fileoff"] + te["filesize"],
                other["fileoff"],
                other["fileoff"] + other["filesize"],
            )
            if vm_overlap or file_overlap:
                overlaps.append(
                    {
                        "segment_a": "__TEXT_EXEC",
                        "segment_b": other_name,
                        "vm_overlap": vm_overlap,
                        "file_overlap": file_overlap,
                    }
                )

    # Outer gap before __DATA / __DATA_CONST.
    outer_gap: Dict[str, Any] = {
        "text_exec_file_end": None,
        "next_data_segment": None,
        "next_data_fileoff": None,
        "gap_bytes": None,
    }
    outer_by_name = outer["segments_by_name"]
    if "__TEXT_EXEC" in outer_by_name:
        ote = outer_by_name["__TEXT_EXEC"]
        ote_end = ote["fileoff"] + ote["filesize"]
        outer_gap["text_exec_file_end"] = ote_end
        data_candidates = []
        for seg in outer["segments"]:
            if seg["segname"] in ("__DATA", "__DATA_CONST"):
                if seg["fileoff"] >= ote_end or seg["fileoff"] > ote["fileoff"]:
                    if seg["fileoff"] >= ote["fileoff"]:
                        data_candidates.append(seg)
        if data_candidates:
            nxt = min(data_candidates, key=lambda s: s["fileoff"])
            outer_gap["next_data_segment"] = nxt["segname"]
            outer_gap["next_data_fileoff"] = nxt["fileoff"]
            outer_gap["gap_bytes"] = nxt["fileoff"] - ote_end

    # Section inventory across inner __TEXT & __TEXT_EXEC.
    section_inventory: Dict[str, Dict[str, Any]] = {}
    for segname, layout in (
        ("__TEXT", text_layout),
        ("__TEXT_EXEC", text_exec_layout),
    ):
        if not layout:
            continue
        for sec in layout["sections"]:
            key = f"{segname}.{sec['sectname']}"
            entry = dict(sec)
            entry["segname"] = segname
            entry["sectname"] = sec["sectname"]
            section_inventory[key] = entry

    found_section_names = {s["sectname"] for s in section_inventory.values()}
    missing_expected_sections = [
        s for s in EXPECTED_SECTIONS if s not in found_section_names
    ]

    return {
        "path": str(path),
        "file_size": file_size,
        "is_fileset": is_fileset,
        "outer_filetype": outer["filetype"],
        "outer_segments": [
            {
                "segname": s["segname"],
                "vmaddr": s["vmaddr"],
                "vmsize": s["vmsize"],
                "fileoff": s["fileoff"],
                "filesize": s["filesize"],
                "nsects": s["nsects"],
            }
            for s in outer["segments"]
        ],
        "fileset_count": len(outer["fileset_entries"]),
        "fileset_entries": [
            {
                "entry_id": e["entry_id"],
                "vmaddr": e["vmaddr"],
                "fileoff": e["fileoff"],
            }
            for e in outer["fileset_entries"]
        ],
        "kernel_entry": kernel_entry,
        "inner_offset": inner_offset,
        "inner_filetype": inner["filetype"],
        "inner_segments": [
            {
                "segname": s["segname"],
                "vmaddr": s["vmaddr"],
                "vmsize": s["vmsize"],
                "fileoff": s["fileoff"],
                "filesize": s["filesize"],
                "nsects": s["nsects"],
            }
            for s in inner_segments
        ],
        "inner_segments_by_name": inner_by_name,
        "__TEXT": text_layout,
        "__TEXT_EXEC": text_exec_layout,
        "outer_gap": outer_gap,
        "overlaps": overlaps,
        "section_inventory": section_inventory,
        "missing_expected_sections": missing_expected_sections,
        "layout_errors": layout_errors,
    }


# ---------------------------------------------------------------------------
# Baseline delta helpers
# ---------------------------------------------------------------------------


def _delta_entry(
    label: str,
    artifact: Optional[int],
    baseline: Optional[int],
    unit: str = "bytes",
) -> Dict[str, Any]:
    if artifact is None or baseline is None:
        return {
            "label": label,
            "artifact": artifact,
            "baseline": baseline,
            "delta": None,
            "unit": unit,
        }
    delta = artifact - baseline
    return {
        "label": label,
        "artifact": artifact,
        "baseline": baseline,
        "delta": delta,
        "unit": unit,
    }


def build_delta_rows(
    artifact_layout: Dict[str, Any], baseline_layout: Dict[str, Any]
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    rows.append(
        _delta_entry(
            "file_size",
            artifact_layout["file_size"],
            baseline_layout["file_size"],
        )
    )
    rows.append(
        _delta_entry(
            "outer_gap_before_DATA",
            artifact_layout["outer_gap"]["gap_bytes"],
            baseline_layout["outer_gap"]["gap_bytes"],
        )
    )

    for segname in ("__TEXT", "__TEXT_EXEC"):
        a = artifact_layout.get(segname)
        b = baseline_layout.get(segname)
        if not a or not b:
            continue
        for key in ("vmaddr", "vmsize", "filesize", "tail_slack", "file_tail_slack"):
            unit = "address" if key == "vmaddr" else "bytes"
            rows.append(_delta_entry(f"{segname}.{key}", a[key], b[key], unit))
        if a.get("vm_gap_to_next_segment") is not None and b.get(
            "vm_gap_to_next_segment"
        ) is not None:
            rows.append(
                _delta_entry(
                    f"{segname}.vm_gap_to_next_segment",
                    a["vm_gap_to_next_segment"],
                    b["vm_gap_to_next_segment"],
                )
            )

    a_secs = {
        (v["segname"], v["sectname"]): v["size"]
        for v in artifact_layout["section_inventory"].values()
    }
    b_secs = {
        (v["segname"], v["sectname"]): v["size"]
        for v in baseline_layout["section_inventory"].values()
    }
    for key in sorted(set(a_secs) | set(b_secs)):
        rows.append(
            _delta_entry(
                f"section.{key[0]}.{key[1]}",
                a_secs.get(key),
                b_secs.get(key),
            )
        )
    return rows


def _fmt_signed_delta(row: Dict[str, Any]) -> str:
    delta = row["delta"]
    if delta is None:
        return "n/a"
    if row["unit"] == "address":
        if delta == 0:
            return "same"
        return f"{delta:+#x}"
    if delta == 0:
        return "0 B (unchanged)"
    if delta < 0:
        return f"{delta:+,d} B (saved {-delta:,d} B)"
    return f"{delta:+,d} B (grown +{delta:,d} B)"


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def check_sha256sums(
    artifact_dir: Path,
    report: AuditReport,
    hashes: Dict[str, str],
    allow_missing_meta: bool,
) -> None:
    sums_path = artifact_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        status = "WARN" if allow_missing_meta else "FAIL"
        report.add(
            "artifact.sha256sums",
            status,
            "SHA256SUMS.txt not found in artifact directory",
        )
        return

    entries: Dict[str, str] = {}
    try:
        for lineno, raw_line in enumerate(
            sums_path.read_text(encoding="utf-8", errors="replace").splitlines(),
            start=1,
        ):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                report.add(
                    "artifact.sha256sums.parse",
                    "FAIL",
                    f"SHA256SUMS.txt:{lineno}: malformed line {raw_line!r}",
                )
                return
            digest, name = parts
            name = name.lstrip("*").strip()
            entries[name] = digest.lower()
    except OSError as exc:
        report.add(
            "artifact.sha256sums.parse",
            "FAIL",
            f"cannot read SHA256SUMS.txt: {exc}",
        )
        return

    problems: List[str] = []
    checked: List[str] = []

    for required_name in ("kernel.macho", "kernel.macho.vroot"):
        file_path = artifact_dir / required_name
        if not file_path.is_file():
            if allow_missing_meta and required_name == "kernel.macho.vroot":
                report.add(
                    "artifact.sha256sums",
                    "WARN",
                    f"{required_name} missing; skipped hash verification",
                )
                continue
            problems.append(f"{required_name} missing from artifact directory")
            continue
        if required_name not in entries:
            problems.append(f"{required_name} not listed in SHA256SUMS.txt")
            continue
        actual = hashes.get(required_name)
        if actual is None:
            actual = sha256_file(file_path)
            hashes[required_name] = actual
        expected = entries[required_name]
        checked.append(required_name)
        if actual != expected:
            problems.append(
                f"{required_name} mismatch: expected {expected}, actual {actual}"
            )

    # Also verify any other SHA256SUMS entries that exist in the artifact dir.
    for name, expected in entries.items():
        if name in ("kernel.macho", "kernel.macho.vroot"):
            continue
        file_path = artifact_dir / name
        if not file_path.is_file():
            continue
        actual = hashes.get(name)
        if actual is None:
            actual = sha256_file(file_path)
            hashes[name] = actual
        if actual != expected:
            problems.append(
                f"{name} mismatch: expected {expected}, actual {actual}"
            )
        else:
            checked.append(name)

    if problems:
        report.add(
            "artifact.sha256sums",
            "FAIL",
            "; ".join(problems),
            checked=checked,
        )
    else:
        report.add(
            "artifact.sha256sums",
            "PASS",
            f"SHA-256 verified for {len(checked)} file(s): {', '.join(checked)}",
            checked=checked,
        )


def check_vroot(
    artifact_dir: Path,
    expected_vroot: Optional[Path],
    report: AuditReport,
    allow_missing_meta: bool,
) -> None:
    vroot_path = artifact_dir / "kernel.macho.vroot"
    if not vroot_path.is_file():
        status = "WARN" if allow_missing_meta else "FAIL"
        report.add(
            "artifact.vroot_exists",
            status,
            "kernel.macho.vroot not found in artifact directory",
        )
        return

    if expected_vroot is None:
        report.add(
            "artifact.vroot_equality",
            "SKIP",
            "no --expected-vroot/root-policies.bin supplied or found",
        )
        return

    if not expected_vroot.is_file():
        report.add(
            "artifact.vroot_equality",
            "FAIL",
            f"expected vroot file not found: {expected_vroot}",
        )
        return

    try:
        actual_bytes = vroot_path.read_bytes()
        expected_bytes = expected_vroot.read_bytes()
    except OSError as exc:
        report.add(
            "artifact.vroot_equality",
            "FAIL",
            f"failed reading vroot files: {exc}",
        )
        return

    if actual_bytes == expected_bytes:
        report.add(
            "artifact.vroot_equality",
            "PASS",
            f"kernel.macho.vroot == {expected_vroot} "
            f"({len(actual_bytes)} bytes, byte-for-byte identical)",
            bytes=len(actual_bytes),
            sha256=hashlib.sha256(actual_bytes).hexdigest(),
        )
    else:
        report.add(
            "artifact.vroot_equality",
            "FAIL",
            f"kernel.macho.vroot ({len(actual_bytes)} B) differs from "
            f"{expected_vroot} ({len(expected_bytes)} B)",
        )


def check_capacity(artifact_dir: Path, report: AuditReport, allow_missing_meta: bool) -> None:
    cap_path = artifact_dir / "capacity.txt"
    if not cap_path.is_file():
        status = "WARN" if allow_missing_meta else "FAIL"
        report.add(
            "artifact.capacity",
            status,
            "capacity.txt not found in artifact directory",
        )
        return

    text = cap_path.read_text(encoding="utf-8", errors="replace")
    pattern = re.compile(
        r"#define\s+BOOTSTRAP_TABLE_SIZE\s+\(\s*ARM_PGBYTES\s*\*\s*48\s*\)"
    )
    match = pattern.search(text)
    if match:
        line = next(
            (ln.strip() for ln in text.splitlines() if "BOOTSTRAP_TABLE_SIZE" in ln),
            match.group(0),
        )
        report.add(
            "artifact.capacity",
            "PASS",
            f"found 16 GiB bootstrap capacity macro: {line}",
        )
    else:
        report.add(
            "artifact.capacity",
            "FAIL",
            "capacity.txt does not contain "
            "'#define BOOTSTRAP_TABLE_SIZE (ARM_PGBYTES * 48)'",
        )


def _parse_int_offset(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def verify_sealed_hmac(
    artifact_dir: Path,
    kernel_path: Path,
    kernel_sha256: Optional[str],
) -> Dict[str, Any]:
    report_path = artifact_dir / "kernel.macho.crypto-hmac.json"
    result: Dict[str, Any] = {
        "present": report_path.is_file(),
        "path": str(report_path),
        "verified": False,
        "kernel_sha256_match": False,
        "hmac_sha256_match": False,
        "stored_hmac_match": False,
        "problems": [],
        "report": None,
    }
    if not result["present"]:
        return result

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["problems"].append(
            f"cannot parse kernel.macho.crypto-hmac.json: {exc}"
        )
        return result

    if not isinstance(data, dict):
        result["problems"].append(
            "kernel.macho.crypto-hmac.json top-level is not an object"
        )
        return result

    result["report"] = data
    problems: List[str] = result["problems"]

    sealed_kernel_sha = data.get("kernel_sha256")
    if not isinstance(sealed_kernel_sha, str) or not sealed_kernel_sha:
        problems.append(
            "kernel.macho.crypto-hmac.json missing kernel_sha256"
        )
    elif not kernel_sha256:
        problems.append(
            "actual kernel.macho SHA-256 unavailable for sealed comparison"
        )
    elif sealed_kernel_sha.lower() != kernel_sha256.lower():
        problems.append(
            "kernel.macho.crypto-hmac.json kernel_sha256 "
            f"{sealed_kernel_sha} != actual kernel.macho SHA-256 "
            f"{kernel_sha256}"
        )
    else:
        result["kernel_sha256_match"] = True

    code_off = _parse_int_offset(data.get("code_file_offset"))
    code_len = data.get("code_bytes")
    hmac_off = _parse_int_offset(data.get("hmac_file_offset"))
    hmac_sha = data.get("hmac_sha256")

    if code_off is None:
        problems.append("invalid/missing code_file_offset in crypto-hmac json")
    if (
        not isinstance(code_len, int)
        or isinstance(code_len, bool)
        or code_len < 0
    ):
        problems.append("invalid/missing code_bytes in crypto-hmac json")
        code_len = None
    if hmac_off is None:
        problems.append("invalid/missing hmac_file_offset in crypto-hmac json")
    if not isinstance(hmac_sha, str) or not hmac_sha:
        problems.append("invalid/missing hmac_sha256 in crypto-hmac json")

    if (
        code_off is not None
        and code_len is not None
        and hmac_off is not None
        and kernel_path.is_file()
        and not any(
            "code_file_offset" in p
            or "code_bytes" in p
            or "hmac_file_offset" in p
            for p in problems
        )
    ):
        file_size = kernel_path.stat().st_size
        bounds_ok = True
        if code_off < 0 or code_off + code_len > file_size:
            problems.append(
                f"crypto-hmac code range {code_off:#x}..{code_off + code_len:#x} "
                f"exceeds kernel size {file_size:#x}"
            )
            bounds_ok = False
        if hmac_off < 0 or hmac_off + 32 > file_size:
            problems.append(
                f"crypto-hmac hmac range {hmac_off:#x}..{hmac_off + 32:#x} "
                f"exceeds kernel size {file_size:#x}"
            )
            bounds_ok = False
        if bounds_ok:
            try:
                with kernel_path.open("rb") as f:
                    f.seek(code_off)
                    code_bytes = f.read(code_len)
                    f.seek(hmac_off)
                    stored_hmac = f.read(32)
            except OSError as exc:
                problems.append(f"cannot read kernel.macho for HMAC check: {exc}")
                code_bytes = None
                stored_hmac = None

            if code_bytes is not None and len(code_bytes) != code_len:
                problems.append(
                    f"short read for crypto-hmac code range: got "
                    f"{len(code_bytes)} of {code_len} bytes"
                )
                code_bytes = None
            if stored_hmac is not None and len(stored_hmac) != 32:
                problems.append(
                    f"short read for crypto-hmac stored HMAC: got "
                    f"{len(stored_hmac)} of 32 bytes"
                )
                stored_hmac = None

            if code_bytes is not None and stored_hmac is not None:
                computed = hmac.digest(b"\x00", code_bytes, "sha256").hex()
                if isinstance(hmac_sha, str) and computed == hmac_sha.lower():
                    result["hmac_sha256_match"] = True
                else:
                    problems.append(
                        f"crypto-hmac computed POST HMAC {computed} != "
                        f"json hmac_sha256 {hmac_sha!r}"
                    )
                if stored_hmac.hex() == computed:
                    result["stored_hmac_match"] = True
                else:
                    problems.append(
                        f"crypto-hmac stored bytes {stored_hmac.hex()} != "
                        f"computed POST HMAC {computed}"
                    )

    result["verified"] = (
        not problems
        and result["kernel_sha256_match"]
        and result["hmac_sha256_match"]
        and result["stored_hmac_match"]
    )
    return result


def check_kernel_json(
    artifact_dir: Path,
    report: AuditReport,
    allow_missing_meta: bool,
    kernel_sha256: Optional[str],
) -> Dict[str, Any]:
    json_path = artifact_dir / "kernel.json"
    summary: Dict[str, Any] = {}
    if not json_path.is_file():
        status = "WARN" if allow_missing_meta else "FAIL"
        report.add(
            "artifact.kernel_json",
            status,
            "kernel.json not found in artifact directory",
        )
        return summary

    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.add(
            "artifact.kernel_json.parse",
            "FAIL",
            f"cannot parse kernel.json: {exc}",
        )
        return summary

    if not isinstance(data, dict):
        report.add(
            "artifact.kernel_json.parse",
            "FAIL",
            f"kernel.json top-level is {type(data).__name__}, expected object",
        )
        return summary

    stats = data.get("statistics") if isinstance(data.get("statistics"), dict) else {}
    native_branches_raw = data.get("native_original_branches")
    native_branches_count = (
        len(native_branches_raw)
        if isinstance(native_branches_raw, (list, dict))
        else native_branches_raw
    )
    native_chain_sites = stats.get("native_chain_sites")
    kext_chain_sites = stats.get(
        "kext_chain_sites", stats.get("kext_chain_sites_kept")
    )

    summary = {
        "format": data.get("format"),
        "mapping_complete": data.get("mapping_complete"),
        "missing": len(data.get("missing") or {}),
        "stubbed": len(data.get("stubbed") or {}),
        "native_original_branches": native_branches_count,
        "native_original_branches_rebound": stats.get(
            "native_original_branches_rebound"
        ),
        "native_chain_sites": native_chain_sites,
        "kext_chain_sites": kext_chain_sites,
        "kext_chain_sites_kept": stats.get("kext_chain_sites_kept"),
        "candidate_sha256": data.get("candidate_sha256"),
        "candidate_bytes": data.get("candidate_bytes"),
        "runtime_qualified": data.get("runtime_qualified"),
        "loadable": data.get("loadable"),
        "missing_address_space": data.get("missing_address_space"),
    }

    problems: List[str] = []
    if data.get("mapping_complete") is not True:
        problems.append(
            f"mapping_complete is {data.get('mapping_complete')!r}, expected true"
        )
    missing_obj = data.get("missing")
    if missing_obj not in ({}, [], None):
        problems.append(f"missing is non-empty ({missing_obj!r})")
    stubbed_obj = data.get("stubbed")
    if stubbed_obj not in ({}, [], None):
        problems.append(f"stubbed is non-empty ({stubbed_obj!r})")
    if data.get("format") not in (None, "MH_FILESET"):
        problems.append(f"format is {data.get('format')!r}, expected 'MH_FILESET'")

    kernel_path = artifact_dir / "kernel.macho"
    actual_size = kernel_path.stat().st_size if kernel_path.is_file() else None
    candidate_bytes = data.get("candidate_bytes")
    if (
        candidate_bytes is not None
        and actual_size is not None
        and candidate_bytes != actual_size
    ):
        problems.append(
            f"candidate_bytes {candidate_bytes} does not match actual "
            f"kernel.macho size {actual_size}"
        )

    sealed = verify_sealed_hmac(artifact_dir, kernel_path, kernel_sha256)
    summary["sealed"] = sealed["present"]
    summary["sealed_hmac_verified"] = sealed["verified"]
    summary["sealed_hmac"] = {
        "kernel_sha256_match": sealed["kernel_sha256_match"],
        "hmac_sha256_match": sealed["hmac_sha256_match"],
        "stored_hmac_match": sealed["stored_hmac_match"],
        "problems": sealed["problems"],
    }

    notes: List[str] = []
    candidate_sha = data.get("candidate_sha256")
    if sealed["present"]:
        problems.extend(sealed["problems"])
        if (
            candidate_sha
            and kernel_sha256
            and candidate_sha.lower() != kernel_sha256.lower()
        ):
            notes.append(
                f"pre-seal candidate_sha256 {candidate_sha} differs from "
                f"post-seal actual SHA-256 {kernel_sha256} (expected for "
                f"sealed artifact; crypto-hmac.json verified)"
            )
    else:
        if (
            candidate_sha
            and kernel_sha256
            and candidate_sha.lower() != kernel_sha256.lower()
        ):
            problems.append(
                f"candidate_sha256 {candidate_sha} does not match actual "
                f"kernel.macho SHA-256 {kernel_sha256} (unsealed artifact)"
            )

    detail = (
        f"mapping_complete={data.get('mapping_complete')}, "
        f"missing={summary['missing']}, stubbed={summary['stubbed']}, "
        f"native_original_branches={native_branches_count}, "
        f"native_chain_sites={native_chain_sites}, "
        f"kext_chain_sites={kext_chain_sites}, "
        f"candidate_bytes={candidate_bytes}, sealed={sealed['present']}"
    )
    if sealed["present"]:
        detail += (
            f", sealed_hmac_verified={sealed['verified']} "
            f"(kernel_sha256_match={sealed['kernel_sha256_match']}, "
            f"hmac_sha256_match={sealed['hmac_sha256_match']}, "
            f"stored_hmac_match={sealed['stored_hmac_match']})"
        )
    if notes:
        detail += " | notes: " + "; ".join(notes)
    if problems:
        report.add(
            "artifact.kernel_json",
            "FAIL",
            detail + " | problems: " + "; ".join(problems),
            summary=summary,
        )
    else:
        report.add("artifact.kernel_json", "PASS", detail, summary=summary)
    return summary


def scan_and_report_markers(
    kernel_path: Path,
    baseline_path: Optional[Path],
    report: AuditReport,
) -> Dict[str, Any]:
    marker_labels: List[Tuple[str, bytes]] = []
    for label in REQUIRED_FEATURES:
        marker_labels.append((f"feature:{label}", label.encode("ascii")))
    for label in OPTIONAL_FEATURES:
        marker_labels.append((f"feature:{label}", label.encode("ascii")))
    for label in UBSAN_MARKERS:
        marker_labels.append((f"ubsan:{label}", label.encode("ascii")))
    for label in UBSAN_TRAP_DIAGNOSTICS:
        marker_labels.append((f"diag:{label}", label.encode("utf-8")))
    for label in MACOS_LABEL_MARKERS:
        marker_labels.append((f"label:{label!r}", label.encode("utf-8")))

    marker_bytes = [b for _, b in marker_labels]
    artifact_counts = scan_markers(kernel_path, marker_bytes)

    baseline_counts: Optional[Dict[bytes, int]] = None
    if baseline_path is not None and baseline_path.is_file():
        try:
            same = os.path.samefile(kernel_path, baseline_path)
        except OSError:
            same = os.path.realpath(kernel_path) == os.path.realpath(baseline_path)
        if same:
            baseline_counts = artifact_counts
        else:
            baseline_counts = scan_markers(baseline_path, marker_bytes)

    # Feature report.
    feature_rows: List[Dict[str, Any]] = []
    missing_required: List[str] = []
    for label in REQUIRED_FEATURES:
        key = f"feature:{label}"
        count = artifact_counts[label.encode("ascii")]
        base_count = (
            baseline_counts[label.encode("ascii")] if baseline_counts is not None else None
        )
        present = count > 0
        if not present:
            missing_required.append(label)
        feature_rows.append(
            {
                "name": label,
                "required": True,
                "count": count,
                "baseline_count": base_count,
                "present": present,
            }
        )
    for label in OPTIONAL_FEATURES:
        count = artifact_counts[label.encode("ascii")]
        base_count = (
            baseline_counts[label.encode("ascii")] if baseline_counts is not None else None
        )
        feature_rows.append(
            {
                "name": label,
                "required": False,
                "count": count,
                "baseline_count": base_count,
                "present": count > 0,
            }
        )

    if missing_required:
        report.add(
            "features.required",
            "FAIL",
            "missing required feature boot-arg string(s): "
            + ", ".join(missing_required),
            missing=missing_required,
            rows=feature_rows,
        )
    else:
        report.add(
            "features.required",
            "PASS",
            "all required feature boot-arg strings present: "
            + ", ".join(REQUIRED_FEATURES),
            rows=feature_rows,
        )

    # UBSan report.
    ubsan_by_symbol: Dict[str, Dict[str, Any]] = {}
    for label in UBSAN_MARKERS:
        key = label.encode("ascii")
        count = artifact_counts[key]
        base_count = baseline_counts[key] if baseline_counts is not None else None
        ubsan_by_symbol[label] = {
            "count": count,
            "baseline_count": base_count,
            "delta_vs_baseline": (
                count - base_count if base_count is not None else None
            ),
        }

    total_ubsan = artifact_counts[b"__ubsan_handle_"]
    baseline_total_ubsan = (
        baseline_counts[b"__ubsan_handle_"] if baseline_counts is not None else None
    )
    trap_diag: Dict[str, Dict[str, Any]] = {}
    for label in UBSAN_TRAP_DIAGNOSTICS:
        key = label.encode("utf-8")
        trap_diag[label] = {
            "count": artifact_counts[key],
            "baseline_count": (
                baseline_counts[key] if baseline_counts is not None else None
            ),
        }

    if total_ubsan == 0:
        report.add(
            "ubsan.handlers",
            "PASS",
            "no __ubsan_handle_ binary strings found"
            + (
                f" (baseline: {baseline_total_ubsan})"
                if baseline_total_ubsan is not None
                else ""
            ),
            total=total_ubsan,
            baseline_total=baseline_total_ubsan,
            by_symbol=ubsan_by_symbol,
        )
    else:
        non_zero = {
            k: v["count"] for k, v in ubsan_by_symbol.items() if v["count"] > 0
        }
        report.add(
            "ubsan.handlers",
            "FAIL",
            f"found {total_ubsan} occurrence(s) of __ubsan_handle_ binary "
            f"strings (baseline: {baseline_total_ubsan}): {non_zero}",
            total=total_ubsan,
            baseline_total=baseline_total_ubsan,
            by_symbol=ubsan_by_symbol,
        )

    diag_hits = {k: v["count"] for k, v in trap_diag.items() if v["count"] > 0}
    if diag_hits:
        report.add(
            "ubsan.trap_diagnostics",
            "FAIL",
            f"UBSan runtime trap diagnostic strings present: {diag_hits}",
            hits=diag_hits,
        )
    else:
        report.add(
            "ubsan.trap_diagnostics",
            "PASS",
            "no UBSan runtime trap diagnostic strings found",
            hits=diag_hits,
        )

    # macOS partition label string.
    macos_count = artifact_counts[b"macos"]
    macos_nul_count = artifact_counts[b"macos\x00"]
    baseline_macos_nul = (
        baseline_counts[b"macos\x00"] if baseline_counts is not None else None
    )
    if macos_nul_count > 0:
        report.add(
            "label.macos",
            "PASS",
            f"macOS partition label string present: "
            f"'macos\\0' x{macos_nul_count}, 'macos' x{macos_count} "
            f"(baseline 'macos\\0' x{baseline_macos_nul})",
            count=macos_count,
            nul_count=macos_nul_count,
            baseline_nul_count=baseline_macos_nul,
        )
    else:
        report.add(
            "label.macos",
            "FAIL",
            f"macOS partition label string 'macos\\0' not found "
            f"('macos' count={macos_count})",
            count=macos_count,
            nul_count=macos_nul_count,
            baseline_nul_count=baseline_macos_nul,
        )

    return {
        "features": feature_rows,
        "ubsan": {
            "total": total_ubsan,
            "baseline_total": baseline_total_ubsan,
            "by_symbol": ubsan_by_symbol,
            "trap_diagnostics": trap_diag,
        },
        "macos_label": {
            "count": macos_count,
            "nul_count": macos_nul_count,
            "baseline_nul_count": baseline_macos_nul,
        },
    }


def report_layout(
    layout: Dict[str, Any],
    baseline_layout: Optional[Dict[str, Any]],
    report: AuditReport,
) -> Dict[str, Any]:
    # Structural validity.
    struct_problems = list(layout["layout_errors"])
    if layout["overlaps"]:
        struct_problems.append(
            "__TEXT_EXEC overlaps: "
            + ", ".join(
                f"{o['segment_b']} (vm={o['vm_overlap']}, file={o['file_overlap']})"
                for o in layout["overlaps"]
            )
        )
    if struct_problems:
        report.add(
            "macho.layout",
            "FAIL",
            "; ".join(struct_problems),
            errors=layout["layout_errors"],
            overlaps=layout["overlaps"],
        )
    else:
        report.add(
            "macho.layout",
            "PASS",
            f"valid 64-bit MH_FILESET with {layout['fileset_count']} fileset "
            f"entries; com.apple.kernel inner MH_EXECUTE at "
            f"{layout['inner_offset']:#x}; no __TEXT_EXEC overlap with "
            f"__KLD/__DATA",
            fileset_count=layout["fileset_count"],
            inner_offset=layout["inner_offset"],
            overlaps=layout["overlaps"],
        )

    if layout["missing_expected_sections"]:
        report.add(
            "macho.sections",
            "WARN",
            "expected section(s) not found: "
            + ", ".join(layout["missing_expected_sections"]),
        )
    else:
        report.add(
            "macho.sections",
            "PASS",
            "all expected sections found: " + ", ".join(EXPECTED_SECTIONS),
        )

    for segname in ("__TEXT", "__TEXT_EXEC"):
        seg = layout.get(segname)
        if not seg:
            continue
        detail = (
            f"{segname}: vmaddr={seg['vmaddr']:#x} vmsize={seg['vmsize']:,d} "
            f"({seg['vmsize']:#x}) filesize={seg['filesize']:,d} "
            f"({seg['filesize']:#x}) last_section={seg['last_section']} "
            f"tail_slack={seg['tail_slack']:,d} B ({seg['tail_slack']:#x}) "
            f"file_tail_slack={seg['file_tail_slack']:,d} B "
            f"next_segment={seg['next_segment']} "
            f"vm_gap_to_next_segment={seg['vm_gap_to_next_segment']}"
        )
        report.add(f"macho.{segname}", "PASS", detail)

    gap = layout["outer_gap"]
    if gap["gap_bytes"] is None:
        report.add(
            "macho.outer_gap",
            "WARN",
            "could not locate outer __DATA/__DATA_CONST after __TEXT_EXEC",
        )
    else:
        report.add(
            "macho.outer_gap",
            "PASS",
            f"outer __TEXT_EXEC file end {gap['text_exec_file_end']:#x}; "
            f"next data segment {gap['next_data_segment']} at "
            f"{gap['next_data_fileoff']:#x}; gap={gap['gap_bytes']:,d} B",
            gap_bytes=gap["gap_bytes"],
        )

    delta_rows: List[Dict[str, Any]] = []
    if baseline_layout is not None:
        delta_rows = build_delta_rows(layout, baseline_layout)
        report.add(
            "macho.baseline_delta",
            "PASS",
            f"computed {len(delta_rows)} field deltas vs baseline",
            rows=delta_rows,
        )
    else:
        report.add(
            "macho.baseline_delta",
            "SKIP",
            "no baseline kernel provided/found",
        )

    return {
        "macho": layout,
        "delta_rows": delta_rows,
    }


# ---------------------------------------------------------------------------
# Human-readable output
# ---------------------------------------------------------------------------


def fmt_int_hex(value: Optional[int]) -> str:
    return "n/a" if value is None else f"{value:,d} ({value:#x})"


def print_report(
    report: AuditReport,
    kernel_path: Path,
    baseline_path: Optional[Path],
    artifact_dir: Optional[Path],
    expected_vroot: Optional[Path],
    layout: Optional[Dict[str, Any]],
    baseline_layout: Optional[Dict[str, Any]],
    delta_rows: List[Dict[str, Any]],
    kernel_json_summary: Dict[str, Any],
    marker_summary: Optional[Dict[str, Any]],
) -> None:
    print("=== Sheng macOS Kernel Artifact Audit ===")
    if artifact_dir is not None:
        print(f"Artifact dir: {artifact_dir}")
    print(f"Kernel:       {kernel_path}")
    if baseline_path is not None:
        print(f"Baseline:     {baseline_path}")
    else:
        print("Baseline:     (none)")
    if expected_vroot is not None:
        print(f"Expected vroot: {expected_vroot}")
    else:
        print("Expected vroot: (none)")
    print()

    for check in report.checks:
        print(f"[{check['status']:4}] {check['name']}: {check['detail']}")

    if layout is not None:
        print()
        print("--- Mach-O Layout ---")
        print(
            f"File size: {layout['file_size']:,d} B "
            f"({layout['file_size']:#x}); fileset entries: "
            f"{layout['fileset_count']}; outer filetype: "
            f"{layout['outer_filetype']} (MH_FILESET={MH_FILESET})"
        )
        print("Outer segments:")
        for seg in layout["outer_segments"]:
            print(
                f"  {seg['segname']:<18} vm={seg['vmaddr']:#018x} "
                f"vmsize={seg['vmsize']:#x} fileoff={seg['fileoff']:#x} "
                f"filesize={seg['filesize']:#x} sects={seg['nsects']}"
            )
        print(
            f"Inner com.apple.kernel: offset={layout['inner_offset']:#x}, "
            f"filetype={layout['inner_filetype']} "
            f"(MH_EXECUTE={MH_EXECUTE})"
        )
        print("Inner segments:")
        for seg in layout["inner_segments"]:
            print(
                f"  {seg['segname']:<18} vm={seg['vmaddr']:#018x} "
                f"vmsize={seg['vmsize']:#x} fileoff={seg['fileoff']:#x} "
                f"filesize={seg['filesize']:#x} sects={seg['nsects']}"
            )
        for segname in ("__TEXT", "__TEXT_EXEC"):
            seg = layout.get(segname)
            if not seg:
                continue
            print()
            print(
                f"{segname} budget: vmaddr={seg['vmaddr']:#018x} "
                f"vmsize={seg['vmsize']:,d} B ({seg['vmsize']:#x}) "
                f"filesize={seg['filesize']:,d} B ({seg['filesize']:#x})"
            )
            print(
                f"  seg_end={seg['vm_end']:#018x} "
                f"last_section={seg['last_section']} "
                f"last_section_end={seg['last_section_end']:#018x}"
            )
            print(
                f"  tail_slack (seg_end - last_section_end) = "
                f"{seg['tail_slack']:,d} B ({seg['tail_slack']:#x})"
            )
            print(
                f"  file_tail_slack = {seg['file_tail_slack']:,d} B "
                f"({seg['file_tail_slack']:#x}); next_segment="
                f"{seg['next_segment']}; vm_gap_to_next_segment="
                f"{seg['vm_gap_to_next_segment']}"
            )
            for sec in seg["sections"]:
                print(
                    f"    {sec['sectname']:<18} addr={sec['addr']:#018x} "
                    f"size={sec['size']:,d} B ({sec['size']:#x}) "
                    f"end={sec['end']:#018x} off={sec['offset']:#x}"
                )
        gap = layout["outer_gap"]
        print()
        print(
            f"Outer gap before __DATA/__DATA_CONST: "
            f"{gap['gap_bytes']} B "
            f"(text_exec_end={gap['text_exec_file_end']}, "
            f"next={gap['next_data_segment']}@{gap['next_data_fileoff']})"
        )
        if not layout["overlaps"]:
            print("Overlap check __TEXT_EXEC vs __KLD/__DATA: PASS")
        else:
            print(f"Overlap check __TEXT_EXEC vs __KLD/__DATA: FAIL {layout['overlaps']}")

        if baseline_layout is not None and delta_rows:
            print()
            print("--- Delta vs baseline (artifact - baseline) ---")
            print(f"Baseline file size: {baseline_layout['file_size']:,d} B")
            for row in delta_rows:
                art = row["artifact"]
                base = row["baseline"]
                if row["unit"] == "address":
                    art_s = "n/a" if art is None else f"{art:#x}"
                    base_s = "n/a" if base is None else f"{base:#x}"
                else:
                    art_s = "n/a" if art is None else f"{art:,d}"
                    base_s = "n/a" if base is None else f"{base:,d}"
                print(
                    f"  {row['label']:<36} artifact={art_s:>22} "
                    f"baseline={base_s:>22} delta={_fmt_signed_delta(row)}"
                )

    if kernel_json_summary:
        print()
        print("--- kernel.json Summary ---")
        for key in (
            "format",
            "mapping_complete",
            "missing",
            "stubbed",
            "native_original_branches",
            "native_original_branches_rebound",
            "native_chain_sites",
            "kext_chain_sites",
            "kext_chain_sites_kept",
            "candidate_sha256",
            "candidate_bytes",
            "sealed",
            "sealed_hmac_verified",
        ):
            if key in kernel_json_summary:
                print(f"  {key}: {kernel_json_summary[key]}")

    if marker_summary:
        print()
        print("--- Marker / Symbol Scan ---")
        print("Feature boot-args:")
        for row in marker_summary["features"]:
            base = row["baseline_count"]
            base_s = "n/a" if base is None else str(base)
            req = "required" if row["required"] else "optional"
            print(
                f"  {row['name']:<22} [{req:8}] count={row['count']:<6} "
                f"baseline={base_s:<6} present={row['present']}"
            )
        print("UBSan __ubsan_handle_ counts:")
        for name, info in marker_summary["ubsan"]["by_symbol"].items():
            print(
                f"  {name:<46} count={info['count']:<4} "
                f"baseline={info['baseline_count']} "
                f"delta={info['delta_vs_baseline']}"
            )
        print(
            f"  TOTAL __ubsan_handle_ = {marker_summary['ubsan']['total']} "
            f"(baseline={marker_summary['ubsan']['baseline_total']})"
        )
        print("UBSan trap diagnostics:")
        for name, info in marker_summary["ubsan"]["trap_diagnostics"].items():
            print(
                f"  {name!r:<28} count={info['count']} "
                f"baseline={info['baseline_count']}"
            )
        print(
            f"macOS partition label: 'macos' x{marker_summary['macos_label']['count']}, "
            f"'macos\\0' x{marker_summary['macos_label']['nul_count']} "
            f"(baseline 'macos\\0' x{marker_summary['macos_label']['baseline_nul_count']})"
        )

    failures = report.failures()
    warnings = report.warnings()
    print()
    print(
        f"Summary: {len(report.checks)} checks, {len(failures)} FAIL, "
        f"{len(warnings)} WARN"
    )
    if failures:
        print("Failed checks:")
        for c in failures:
            print(f"  - {c['name']}: {c['detail']}")
    print(f"OVERALL: {'PASS' if not failures else 'FAIL'}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Pre-flash safety and performance audit for Sheng macOS "
            "kernel artifacts (read-only, stdlib only)."
        )
    )
    parser.add_argument(
        "--artifact-dir",
        default=None,
        help="Directory containing kernel.macho and CI metadata files.",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="Single kernel.macho file to audit (Mach-O audit only unless "
        "--artifact-dir is also supplied).",
    )
    parser.add_argument(
        "--baseline",
        "--baseline-kernel",
        dest="baseline",
        default=None,
        help="Baseline kernel.macho for Mach-O layout delta comparison.",
    )
    parser.add_argument(
        "--expected-vroot",
        "--root-policies",
        dest="expected_vroot",
        default=None,
        help="Expected root-policies.bin to compare with kernel.macho.vroot.",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Write machine-readable JSON audit result to this path.",
    )
    parser.add_argument(
        "--allow-missing-meta",
        action="store_true",
        help="Treat absent metadata files (kernel.json, capacity.txt, "
        "SHA256SUMS.txt, kernel.macho.vroot) as warnings instead of failures.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    artifact_dir: Optional[Path] = None
    kernel_path: Optional[Path] = None

    if args.kernel:
        kernel_path = Path(args.kernel)
        if args.artifact_dir:
            artifact_dir = Path(args.artifact_dir)
    elif args.artifact_dir:
        artifact_dir = Path(args.artifact_dir)
        kernel_path = artifact_dir / "kernel.macho"
    else:
        parser.error("one of --artifact-dir or --kernel is required")

    if not kernel_path.is_file():
        print(f"ERROR: kernel file not found: {kernel_path}", file=sys.stderr)
        return 2

    # Resolve baseline: explicit path, else default if it exists.
    baseline_path: Optional[Path] = None
    if args.baseline:
        baseline_path = Path(args.baseline)
        if not baseline_path.is_file():
            print(
                f"ERROR: baseline kernel not found: {baseline_path}",
                file=sys.stderr,
            )
            return 2
    else:
        candidate = Path(DEFAULT_BASELINE)
        if candidate.is_file() and os.path.realpath(candidate) != os.path.realpath(
            kernel_path
        ):
            baseline_path = candidate
        elif candidate.is_file():
            # Same file still accepted as baseline; self-test reports 0 deltas.
            baseline_path = candidate

    # Resolve expected vroot: explicit path, else default repo input if present.
    expected_vroot: Optional[Path] = None
    if args.expected_vroot:
        expected_vroot = Path(args.expected_vroot)
        if not expected_vroot.is_file():
            print(
                f"ERROR: expected vroot not found: {expected_vroot}",
                file=sys.stderr,
            )
            return 2
    else:
        candidate_vroot = (
            Path(__file__).resolve().parent.parent
            / "inputs"
            / "root-policies.bin"
        )
        if candidate_vroot.is_file():
            expected_vroot = candidate_vroot

    report = AuditReport()
    hashes: Dict[str, str] = {}

    # Metadata checks when auditing a full artifact directory.
    if artifact_dir is not None:
        if not artifact_dir.is_dir():
            print(
                f"ERROR: artifact directory not found: {artifact_dir}",
                file=sys.stderr,
            )
            return 2

        required_core = artifact_dir / "kernel.macho"
        if required_core.is_file():
            report.add(
                "artifact.kernel_exists",
                "PASS",
                f"kernel.macho present ({required_core.stat().st_size:,d} B)",
                bytes=required_core.stat().st_size,
            )
        else:
            report.add(
                "artifact.kernel_exists",
                "FAIL",
                "kernel.macho missing from artifact directory",
            )

        meta_files = [
            "kernel.macho.vroot",
            "kernel.json",
            "capacity.txt",
            "SHA256SUMS.txt",
        ]
        missing_meta = [
            name for name in meta_files if not (artifact_dir / name).is_file()
        ]
        if missing_meta:
            status = "WARN" if args.allow_missing_meta else "FAIL"
            report.add(
                "artifact.metadata_files",
                status,
                "missing metadata file(s): " + ", ".join(missing_meta),
                missing=missing_meta,
            )
        else:
            report.add(
                "artifact.metadata_files",
                "PASS",
                "all expected metadata files present: "
                + ", ".join(meta_files),
            )

        if (artifact_dir / "kernel.macho").is_file():
            hashes["kernel.macho"] = sha256_file(artifact_dir / "kernel.macho")

        check_sha256sums(artifact_dir, report, hashes, args.allow_missing_meta)
        check_vroot(
            artifact_dir,
            expected_vroot,
            report,
            args.allow_missing_meta,
        )
        check_capacity(artifact_dir, report, args.allow_missing_meta)
        kernel_json_summary = check_kernel_json(
            artifact_dir,
            report,
            args.allow_missing_meta,
            hashes.get("kernel.macho"),
        )
    else:
        kernel_json_summary = {}
        if kernel_path.is_file():
            hashes["kernel.macho"] = sha256_file(kernel_path)

    # Mach-O layout audit.
    layout: Optional[Dict[str, Any]] = None
    baseline_layout: Optional[Dict[str, Any]] = None
    delta_rows: List[Dict[str, Any]] = []

    try:
        layout = analyze_macho_file(kernel_path)
    except MachOError as exc:
        report.add("macho.parse", "FAIL", f"failed to parse kernel Mach-O: {exc}")

    if baseline_path is not None:
        try:
            baseline_layout = analyze_macho_file(baseline_path)
        except MachOError as exc:
            report.add(
                "macho.baseline_parse",
                "FAIL",
                f"failed to parse baseline Mach-O: {exc}",
            )

    if layout is not None:
        layout_result = report_layout(layout, baseline_layout, report)
        delta_rows = layout_result["delta_rows"]
    else:
        report.add("macho.layout", "FAIL", "Mach-O layout unavailable")

    # Binary marker / UBSan scan.
    marker_summary: Optional[Dict[str, Any]] = None
    try:
        marker_summary = scan_and_report_markers(
            kernel_path,
            baseline_path,
            report,
        )
    except OSError as exc:
        report.add(
            "scan.markers",
            "FAIL",
            f"failed scanning kernel binary markers: {exc}",
        )

    print_report(
        report=report,
        kernel_path=kernel_path,
        baseline_path=baseline_path,
        artifact_dir=artifact_dir,
        expected_vroot=expected_vroot,
        layout=layout,
        baseline_layout=baseline_layout,
        delta_rows=delta_rows,
        kernel_json_summary=kernel_json_summary,
        marker_summary=marker_summary,
    )

    if args.json_out:
        result = {
            "status": "PASS" if not report.failures() else "FAIL",
            "artifact_dir": str(artifact_dir) if artifact_dir else None,
            "kernel": str(kernel_path),
            "baseline": str(baseline_path) if baseline_path else None,
            "expected_vroot": str(expected_vroot) if expected_vroot else None,
            "checks": report.checks,
            "layout": layout,
            "baseline_layout": baseline_layout,
            "delta_rows": delta_rows,
            "kernel_json": kernel_json_summary,
            "markers": marker_summary,
            "counts": {
                "checks": len(report.checks),
                "failures": len(report.failures()),
                "warnings": len(report.warnings()),
            },
        }
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8", newline="\n") as f:
            json.dump(result, f, indent=2, sort_keys=False)
            f.write("\n")

    return 0 if not report.failures() else 1


if __name__ == "__main__":
    sys.exit(main())
