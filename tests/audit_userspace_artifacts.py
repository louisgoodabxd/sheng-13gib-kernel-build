#!/usr/bin/env python3
"""Audit the macOS 27 arm64e userspace GPU/Shader/Audio stack.

Read-only, stdlib-only Mach-O/plist/archive checks with optional macOS
codesign/nm CLI verification.  Intended for CI artifacts built by
core scripts/build-boot-runtime.py for sheng macOS 27.3 (26C5035r).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import posixpath
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_MASK = 0x00FFFFFF
CPU_SUBTYPE_ARM64E = 2
MH_MAGIC_64 = 0xFEEDFACF
MH_FILE_OBJECT = 1
MH_FILE_EXECUTE = 2
MH_FILE_DYLIB = 6
MH_FILE_BUNDLE = 8
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x18
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_RPATH = 0x1C
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x1F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1
MACOS_27_0 = 27 << 16
DYLIB_CMDS = {
    LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
    LC_LAZY_LOAD_DYLIB: "LC_LAZY_LOAD_DYLIB",
    LC_LOAD_UPWARD_DYLIB: "LC_LOAD_UPWARD_DYLIB",
}
FORBIDDEN_DYLIB_TOKENS = (
    "libmoltenvk.dylib",
    "/usr/local/lib/libvulkan",
    "/users/",
)
SANITIZER_TOKENS = (b"__ubsan_handle_", b"__asan_", b"__tsan_")
BITCODE_PREFIXES = (
    b"BC\xc0\xde",
    b"\xde\x43\xc0\x17",  # 0xDE43C017 big-endian bytes
    b"\x17\xc0\x43\xde",  # 0xDE43C017 little-endian bytes
    b"\x0b\x17\xc0\xde",  # LLVM bitcode wrapper (0x0B17C0DE) big-endian
    b"\xde\xc0\x17\x0b",  # LLVM bitcode wrapper little-endian
)


class MachOError(Exception):
    """Malformed or unsupported Mach-O / archive input."""


@dataclass
class Section:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int


@dataclass
class Segment:
    segname: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    flags: int
    sections: List[Section] = field(default_factory=list)


@dataclass
class BuildVersion:
    platform: int
    minos: int
    sdk: int
    ntools: int


@dataclass
class CodeSignature:
    dataoff: int
    datasize: int


@dataclass
class MachOInfo:
    magic: int
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    flags: int
    raw: bytes
    is_fat: bool = False
    slice_offset: int = 0
    slice_size: int = 0
    fat_archs: List[Dict[str, int]] = field(default_factory=list)
    segments: List[Segment] = field(default_factory=list)
    id_dylib: Optional[str] = None
    dylibs: List[str] = field(default_factory=list)
    rpaths: List[str] = field(default_factory=list)
    uuid: Optional[str] = None
    build_versions: List[BuildVersion] = field(default_factory=list)
    code_signatures: List[CodeSignature] = field(default_factory=list)

    @property
    def build_version(self) -> Optional[BuildVersion]:
        return self.build_versions[0] if self.build_versions else None

    @property
    def code_signature(self) -> Optional[CodeSignature]:
        return self.code_signatures[0] if self.code_signatures else None

    def segment(self, name: str) -> Optional[Segment]:
        for seg in self.segments:
            if seg.segname == name:
                return seg
        return None


class Auditor:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []
        self.artifacts: Dict[str, Any] = {}
        self.trust_json: List[Dict[str, Any]] = []
        self.baseline_deltas: Dict[str, Any] = {}
        self.codesign_cdhashes: Dict[str, str] = {}

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({
            "name": name,
            "status": "pass" if ok else "fail",
            "ok": bool(ok),
            "detail": str(detail)[:4000],
        })
        return bool(ok)

    def skip(self, name: str, detail: str = "") -> None:
        self.checks.append({
            "name": name,
            "status": "skip",
            "ok": None,
            "detail": str(detail)[:4000],
        })

    def fail(self, name: str, detail: str) -> None:
        self.add(name, False, detail)

    def counts(self) -> Dict[str, int]:
        total = len(self.checks)
        passed = sum(1 for c in self.checks if c["status"] == "pass")
        failed = sum(1 for c in self.checks if c["status"] == "fail")
        skipped = sum(1 for c in self.checks if c["status"] == "skip")
        return {
            "total": total,
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
        }


# ---------------------------------------------------------------------------
# Pure-Python Mach-O parser
# ---------------------------------------------------------------------------

def _cstr(buf: bytes, start: int = 0) -> str:
    end = buf.find(b"\0", start)
    if end < 0:
        end = len(buf)
    return buf[start:end].decode("utf-8", "replace")


def _fixed_string(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii", "replace")


def is_bitcode_magic(data: bytes) -> bool:
    if len(data) < 4:
        return False
    head = data[:4]
    if head in BITCODE_PREFIXES:
        return True
    value_le = struct.unpack_from("<I", head)[0]
    value_be = struct.unpack_from(">I", head)[0]
    return value_le == 0xDE43C017 or value_be == 0xDE43C017 or value_le == 0x0B17C0DE


def format_version(packed: int) -> str:
    return "%d.%d.%d" % ((packed >> 16) & 0xFFFF, (packed >> 8) & 0xFF, packed & 0xFF)


def _read_cstr_command(data: bytes, cmd_off: int, cmdsize: int, field_off: int,
                       min_header: int) -> str:
    if cmdsize < min_header:
        raise MachOError("dylib/rpath command too short")
    name_off = struct.unpack_from("<I", data, cmd_off + field_off)[0]
    if name_off < min_header or name_off >= cmdsize:
        raise MachOError("invalid string offset in load command")
    raw = data[cmd_off + name_off: cmd_off + cmdsize]
    return _cstr(raw)


def _parse_thin_slice(slice_data: bytes, *, is_fat: bool, slice_offset: int,
                      fat_archs: Optional[List[Dict[str, int]]] = None) -> MachOInfo:
    if len(slice_data) < 32:
        raise MachOError("Mach-O slice shorter than 32-byte header")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        "<IIIIIIII", slice_data, 0
    )
    if magic != MH_MAGIC_64:
        raise MachOError("not a little-endian 64-bit Mach-O (magic 0x%08x)" % magic)
    if ncmds > 4096 or sizeofcmds > len(slice_data) - 32:
        raise MachOError("invalid Mach-O load command count/size")

    info = MachOInfo(
        magic=magic,
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        flags=flags,
        raw=slice_data,
        is_fat=is_fat,
        slice_offset=slice_offset,
        slice_size=len(slice_data),
        fat_archs=list(fat_archs or []),
    )

    off = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > end:
            raise MachOError("load command header extends past sizeofcmds")
        cmd, cmdsize = struct.unpack_from("<II", slice_data, off)
        if cmdsize < 8 or off + cmdsize > end:
            raise MachOError("invalid load command size %d for cmd 0x%x" % (cmdsize, cmd))
        cmd_end = off + cmdsize

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise MachOError("LC_SEGMENT_64 shorter than 72 bytes")
            segname = _fixed_string(slice_data[off + 8:off + 24])
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from(
                "<QQQQiiII", slice_data, off + 24
            )
            if nsects > 4096 or 72 + nsects * 80 > cmdsize:
                raise MachOError("invalid section count in LC_SEGMENT_64")
            seg = Segment(
                segname=segname,
                vmaddr=vmaddr,
                vmsize=vmsize,
                fileoff=fileoff,
                filesize=filesize,
                maxprot=maxprot,
                initprot=initprot,
                flags=segflags,
            )
            if filesize and fileoff + filesize > len(slice_data):
                raise MachOError("segment %s exceeds file bounds" % segname)
            for j in range(nsects):
                sbase = off + 72 + j * 80
                sectname = _fixed_string(slice_data[sbase:sbase + 16])
                ssegname = _fixed_string(slice_data[sbase + 16:sbase + 32])
                addr, size, sec_off, align, reloff, nreloc, sec_flags = struct.unpack_from(
                    "<QQIIIII", slice_data, sbase + 32
                )
                seg.sections.append(Section(
                    sectname=sectname,
                    segname=ssegname,
                    addr=addr,
                    size=size,
                    offset=sec_off,
                    align=align,
                    flags=sec_flags,
                ))
            info.segments.append(seg)

        elif cmd == LC_ID_DYLIB:
            if info.id_dylib is not None:
                raise MachOError("duplicate LC_ID_DYLIB")
            info.id_dylib = _read_cstr_command(slice_data, off, cmdsize, 8, 24)

        elif cmd in DYLIB_CMDS:
            info.dylibs.append(_read_cstr_command(slice_data, off, cmdsize, 8, 24))

        elif cmd == LC_RPATH:
            info.rpaths.append(_read_cstr_command(slice_data, off, cmdsize, 8, 12))

        elif cmd == LC_UUID:
            if cmdsize < 24:
                raise MachOError("LC_UUID shorter than 24 bytes")
            if info.uuid is None:
                info.uuid = slice_data[off + 8:off + 24].hex()

        elif cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                raise MachOError("LC_BUILD_VERSION shorter than 24 bytes")
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", slice_data, off + 8)
            if 24 + ntools * 8 > cmdsize:
                raise MachOError("LC_BUILD_VERSION tool count exceeds command")
            info.build_versions.append(BuildVersion(platform, minos, sdk, ntools))

        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise MachOError("LC_CODE_SIGNATURE shorter than 16 bytes")
            dataoff, datasize = struct.unpack_from("<II", slice_data, off + 8)
            info.code_signatures.append(CodeSignature(dataoff, datasize))

        off += cmdsize

    return info


def parse_macho_bytes(data: bytes) -> MachOInfo:
    """Parse a thin 64-bit Mach-O or select the arm64e slice of a fat Mach-O."""
    if len(data) < 4:
        raise MachOError("file too short for Mach-O magic")
    if is_bitcode_magic(data):
        raise MachOError("LLVM bitcode is not a Mach-O object")

    head = data[:4]
    if head == b"\xcf\xfa\xed\xfe":
        return _parse_thin_slice(data, is_fat=False, slice_offset=0)

    if head in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        is_fat64 = head == b"\xca\xfe\xba\xbf"
        if len(data) < 8:
            raise MachOError("truncated fat header")
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > 64:
            raise MachOError("invalid fat architecture count %d" % nfat)
        entry_size = 32 if is_fat64 else 20
        table_end = 8 + nfat * entry_size
        if table_end > len(data):
            raise MachOError("fat architecture table truncated")
        archs: List[Dict[str, int]] = []
        for i in range(nfat):
            at = 8 + i * entry_size
            if is_fat64:
                cputype, cpusubtype, offset, size, align, _reserved = struct.unpack_from(">iiQQII", data, at)
            else:
                cputype, cpusubtype, offset, size, align = struct.unpack_from(">iiIII", data, at)
            if size < 32 or offset < table_end or offset + size > len(data):
                raise MachOError("invalid fat arch bounds at index %d" % i)
            archs.append({
                "cputype": cputype,
                "cpusubtype": cpusubtype,
                "offset": offset,
                "size": size,
                "align": align,
            })
        selected = None
        for arch in archs:
            if arch["cputype"] == CPU_TYPE_ARM64 and (arch["cpusubtype"] & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E:
                selected = arch
                break
        if selected is None:
            selected = archs[0]
        sl = data[selected["offset"]:selected["offset"] + selected["size"]]
        return _parse_thin_slice(sl, is_fat=True, slice_offset=selected["offset"], fat_archs=archs)

    raise MachOError("unsupported file magic %s" % head.hex())


# ---------------------------------------------------------------------------
# Metrics / binary scans
# ---------------------------------------------------------------------------

def debug_sections(info: MachOInfo) -> List[str]:
    hits: List[str] = []
    for seg in info.segments:
        if seg.segname == "__DWARF":
            hits.append("segment __DWARF")
        for sec in seg.sections:
            if sec.segname == "__DWARF" or sec.sectname.startswith("__debug_"):
                hits.append("%s,%s" % (sec.segname, sec.sectname))
    return sorted(set(hits))


def sanitizer_counts(raw: bytes) -> Dict[str, int]:
    return {tok.decode("ascii"): raw.count(tok) for tok in SANITIZER_TOKENS}


def segment_metrics(info: MachOInfo) -> Tuple[Dict[str, Any], Dict[str, int]]:
    segments: Dict[str, Any] = {}
    for seg in info.segments:
        segments[seg.segname] = {
            "vmaddr": seg.vmaddr,
            "vmsize": seg.vmsize,
            "fileoff": seg.fileoff,
            "filesize": seg.filesize,
            "initprot": seg.initprot,
            "maxprot": seg.maxprot,
            "section_count": len(seg.sections),
            "sections": [
                {
                    "name": sec.sectname,
                    "size": sec.size,
                    "offset": sec.offset,
                }
                for sec in seg.sections
            ],
        }
    text = info.segment("__TEXT")
    text_exec = info.segment("__TEXT_EXEC")
    data = info.segment("__DATA")
    cs = info.code_signature
    metrics = {
        "file_size": len(info.raw),
        "text_vmsize": text.vmsize if text else 0,
        "text_filesize": text.filesize if text else 0,
        "text_exec_vmsize": text_exec.vmsize if text_exec else 0,
        "text_exec_filesize": text_exec.filesize if text_exec else 0,
        "data_vmsize": data.vmsize if data else 0,
        "data_filesize": data.filesize if data else 0,
        "code_signature_size": cs.datasize if cs else 0,
        "segment_count": len(info.segments),
        "section_count": sum(len(s.sections) for s in info.segments),
    }
    for seg in info.segments:
        for sec in seg.sections:
            key = "section.%s.%s.size" % (seg.segname, sec.sectname)
            metrics[key] = metrics.get(key, 0) + sec.size
    return segments, metrics


def record_artifact(audit: Auditor, key: str, path: Path, info: MachOInfo,
                    raw_hash: Optional[str] = None) -> None:
    segments, metrics = segment_metrics(info)
    entry: Dict[str, Any] = {
        "path": str(path),
        "file_size": len(info.raw),
        "file_sha256": raw_hash or hashlib.sha256(info.raw).hexdigest(),
        "slice_sha256": hashlib.sha256(info.raw).hexdigest(),
        "format": "fat" if info.is_fat else "thin",
        "slice_offset": info.slice_offset,
        "slice_size": info.slice_size,
        "cputype": info.cputype,
        "cpusubtype": info.cpusubtype,
        "subtype_low24": info.cpusubtype & CPU_SUBTYPE_MASK,
        "filetype": info.filetype,
        "uuid": info.uuid,
        "build_version": (
            {
                "platform": info.build_version.platform,
                "minos": format_version(info.build_version.minos),
                "minos_raw": info.build_version.minos,
                "sdk": format_version(info.build_version.sdk),
                "ntools": info.build_version.ntools,
            }
            if info.build_version else None
        ),
        "id_dylib": info.id_dylib,
        "dylibs": info.dylibs,
        "rpaths": info.rpaths,
        "segments": segments,
        "metrics": metrics,
        "debug_sections": debug_sections(info),
        "sanitizer_counts": sanitizer_counts(info.raw),
    }
    if info.is_fat:
        entry["fat_archs"] = info.fat_archs
    audit.artifacts[key] = entry


# ---------------------------------------------------------------------------
# Mach-O audit checks
# ---------------------------------------------------------------------------

def audit_macho_file(audit: Auditor, key: str, label: str, path: Path,
                     expected_filetype: int, *, require_id_dylib: bool = False,
                     bundle_executable: bool = False,
                     require_build_version: bool = True,
                     require_code_signature: bool = True) -> Optional[MachOInfo]:
    if not path.is_file():
        audit.fail("%s.exists" % label, "missing file: %s" % path)
        return None
    try:
        data = path.read_bytes()
    except OSError as exc:
        audit.fail("%s.read" % label, str(exc))
        return None
    audit.add("%s.exists" % label, True, str(path))

    try:
        info = parse_macho_bytes(data)
    except (MachOError, struct.error, ValueError) as exc:
        audit.fail("%s.parse" % label, str(exc))
        return None
    audit.add(
        "%s.parse" % label,
        True,
        "%s magic=0x%08x filetype=%d ncmds=%d cputype=0x%08x subtype=0x%08x" % (
            "fat->arm64e slice" if info.is_fat else "thin",
            info.magic, info.filetype, info.ncmds, info.cputype, info.cpusubtype,
        ),
    )

    arm64e_ok = (
        info.cputype == CPU_TYPE_ARM64
        and (info.cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E
    )
    audit.add(
        "%s.arm64e" % label,
        arm64e_ok,
        "cputype=0x%08x subtype_low24=%d expected cputype=0x0100000c subtype=2" % (
            info.cputype, info.cpusubtype & CPU_SUBTYPE_MASK,
        ),
    )
    audit.add(
        "%s.filetype" % label,
        info.filetype == expected_filetype,
        "got %d expected %d" % (info.filetype, expected_filetype),
    )

    if require_build_version:
        bv = info.build_version
        if bv is None:
            audit.fail(
                "%s.lc_build_version" % label,
                "missing LC_BUILD_VERSION (expected platform MACOS=1 minos>=27.0)",
            )
        else:
            ok = bv.platform == PLATFORM_MACOS and bv.minos >= MACOS_27_0
            audit.add(
                "%s.lc_build_version" % label,
                ok,
                "platform=%d expected=%d minos=%s expected>=27.0 sdk=%s" % (
                    bv.platform, PLATFORM_MACOS, format_version(bv.minos), format_version(bv.sdk),
                ),
            )

    if require_code_signature:
        if not info.code_signatures:
            audit.fail("%s.lc_code_signature" % label, "missing LC_CODE_SIGNATURE")
        else:
            bad: List[str] = []
            for cs in info.code_signatures:
                if cs.datasize < 8:
                    bad.append("datasize=%d < 8" % cs.datasize)
                if cs.dataoff < 0 or cs.dataoff + cs.datasize > len(info.raw):
                    bad.append("bounds [%d,%d) exceed slice %d" % (
                        cs.dataoff, cs.dataoff + cs.datasize, len(info.raw),
                    ))
            audit.add(
                "%s.lc_code_signature" % label,
                not bad,
                "; ".join(bad) if bad else "present dataoff=%d datasize=%d" % (
                    info.code_signatures[0].dataoff, info.code_signatures[0].datasize,
                ),
            )

    if require_id_dylib:
        name = info.id_dylib
        if not name:
            audit.fail("%s.lc_id_dylib" % label, "missing LC_ID_DYLIB")
        else:
            base = posixpath.basename(name)
            forbidden = [tok for tok in ("/Users/", "build/", ".cache/") if tok in name]
            ok = base == "libvulkan_freedreno.dylib" and not forbidden
            audit.add(
                "%s.lc_id_dylib" % label,
                ok,
                "name=%r basename=%r forbidden=%r" % (name, base, forbidden),
            )

    if bundle_executable:
        audit.add(
            "%s.no_lc_id_dylib" % label,
            info.id_dylib is None,
            "LC_ID_DYLIB=%r (must be absent on MH_BUNDLE)" % (info.id_dylib,),
        )

    refs = list(info.dylibs) + list(info.rpaths)
    bad_refs = []
    for ref in refs:
        low = ref.lower()
        for token in FORBIDDEN_DYLIB_TOKENS:
            if token in low:
                bad_refs.append("forbidden %r in %r" % (token, ref))
    audit.add(
        "%s.lc_dylib_rpath_policy" % label,
        not bad_refs,
        "; ".join(bad_refs) if bad_refs else "checked %d dylib/rpath entries" % len(refs),
    )

    audit.add(
        "%s.lc_uuid" % label,
        bool(info.uuid and re.fullmatch(r"[0-9a-f]{32}", info.uuid)),
        "uuid=%s" % (info.uuid,),
    )

    dbg = debug_sections(info)
    audit.add(
        "%s.no_debug_sections" % label,
        not dbg,
        "debug sections: %s" % (", ".join(dbg) if dbg else "none"),
    )

    counts = sanitizer_counts(info.raw)
    sanitizer_total = sum(counts.values())
    audit.add(
        "%s.no_sanitizer_strings" % label,
        sanitizer_total == 0,
        "counts=%r" % counts,
    )

    record_artifact(audit, key, path, info, hashlib.sha256(data).hexdigest())
    return info


# ---------------------------------------------------------------------------
# Bundle / plist checks
# ---------------------------------------------------------------------------

def audit_plugin_bundle(audit: Auditor, plugin_dir: Path) -> Optional[Dict[str, Any]]:
    if not plugin_dir.is_dir():
        audit.fail("plugin.bundle", "not a directory: %s" % plugin_dir)
        return None
    audit.add("plugin.bundle", True, str(plugin_dir))

    plist_path = plugin_dir / "Contents" / "Info.plist"
    if not plist_path.is_file():
        audit.fail("plugin.plist.exists", "missing %s" % plist_path)
        plist = None
    else:
        audit.add("plugin.plist.exists", True, str(plist_path))
        try:
            plist = plistlib.loads(plist_path.read_bytes())
            if not isinstance(plist, dict):
                raise ValueError("Info.plist root is not a dict")
            audit.add("plugin.plist.parse", True, "keys=%d" % len(plist))
        except Exception as exc:
            audit.fail("plugin.plist.parse", str(exc))
            plist = None

    if plist is not None:
        audit.add(
            "plugin.plist.CFBundleIdentifier",
            plist.get("CFBundleIdentifier") == "org.blu-sharky.NativeAdrenoMetal",
            "got %r" % (plist.get("CFBundleIdentifier"),),
        )
        audit.add(
            "plugin.plist.CFBundleExecutable",
            plist.get("CFBundleExecutable") == "NativeAdrenoMetal",
            "got %r" % (plist.get("CFBundleExecutable"),),
        )
        audit.add(
            "plugin.plist.NSPrincipalClass",
            plist.get("NSPrincipalClass") == "NativeAdrenoMetalDevice",
            "got %r" % (plist.get("NSPrincipalClass"),),
        )

    exe_name = "NativeAdrenoMetal"
    if plist is not None and isinstance(plist.get("CFBundleExecutable"), str) and plist["CFBundleExecutable"]:
        exe_name = plist["CFBundleExecutable"]
    exe_path = plugin_dir / "Contents" / "MacOS" / exe_name
    if not exe_path.is_file():
        audit.fail("plugin.executable.exists", "missing %s" % exe_path)
    else:
        audit.add("plugin.executable.exists", True, str(exe_path))

    gpu_build_path = plugin_dir / "Contents" / "Resources" / "gpu-build.json"
    gpu_build = None
    if not gpu_build_path.is_file():
        audit.skip("plugin.gpu_build_json", "not present: %s" % gpu_build_path)
    else:
        try:
            loaded = json.loads(gpu_build_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("gpu-build.json root is not an object")
            gpu_build = loaded
            audit.add("plugin.gpu_build_json.parse", True, str(gpu_build_path))
        except Exception as exc:
            audit.fail("plugin.gpu_build_json.parse", str(exc))

    return {
        "dir": plugin_dir,
        "plist": plist,
        "executable": exe_path,
        "gpu_build": gpu_build,
        "gpu_build_path": gpu_build_path,
    }


def audit_audio_bundle(audit: Auditor, audio_dir: Path) -> Optional[Dict[str, Any]]:
    if not audio_dir.is_dir():
        audit.fail("audio.bundle", "not a directory: %s" % audio_dir)
        return None
    audit.add("audio.bundle", True, str(audio_dir))

    plist_path = audio_dir / "Contents" / "Info.plist"
    if not plist_path.is_file():
        audit.fail("audio.plist.exists", "missing %s" % plist_path)
        plist = None
    else:
        audit.add("audio.plist.exists", True, str(plist_path))
        try:
            plist = plistlib.loads(plist_path.read_bytes())
            if not isinstance(plist, dict):
                raise ValueError("Info.plist root is not a dict")
            audit.add("audio.plist.parse", True, "keys=%d" % len(plist))
        except Exception as exc:
            audit.fail("audio.plist.parse", str(exc))
            plist = None

    if plist is not None:
        audit.add(
            "audio.plist.CFBundleIdentifier",
            plist.get("CFBundleIdentifier") == "org.unixnu.sheng.audio",
            "got %r" % (plist.get("CFBundleIdentifier"),),
        )
        audit.add(
            "audio.plist.CFBundleExecutable",
            plist.get("CFBundleExecutable") == "ShengAudio",
            "got %r" % (plist.get("CFBundleExecutable"),),
        )
        platforms = plist.get("CFBundleSupportedPlatforms")
        platform_ok = isinstance(platforms, (list, tuple)) and "MacOSX" in platforms
        audit.add(
            "audio.plist.supported_platforms",
            platform_ok,
            "CFBundleSupportedPlatforms=%r expected list containing 'MacOSX'" % (platforms,),
        )
        audit.add(
            "audio.plist.no_minimum_os_version",
            "MinimumOSVersion" not in plist,
            "MinimumOSVersion=%r (must be absent)" % (plist.get("MinimumOSVersion"),),
        )
        factories = plist.get("CFPlugInFactories")
        factory_ok = isinstance(factories, dict) and any(
            value == "ShengAudio_Create" for value in factories.values()
        )
        audit.add(
            "audio.plist.factory",
            factory_ok,
            "CFPlugInFactories=%r expected value 'ShengAudio_Create'" % (factories,),
        )

    exe_name = "ShengAudio"
    if plist is not None and isinstance(plist.get("CFBundleExecutable"), str) and plist["CFBundleExecutable"]:
        exe_name = plist["CFBundleExecutable"]
    exe_path = audio_dir / "Contents" / "MacOS" / exe_name
    if not exe_path.is_file():
        audit.fail("audio.executable.exists", "missing %s" % exe_path)
    else:
        audit.add("audio.executable.exists", True, str(exe_path))

    return {"dir": audio_dir, "plist": plist, "executable": exe_path}


# ---------------------------------------------------------------------------
# ar archive / bridge static archive
# ---------------------------------------------------------------------------

AR_SYMDEF_NAMES = {
    "__.SYMDEF",
    "__.SYMDEF SORTED",
    "__.SYMDEF_64",
    "__.SYMDEF_64 SORTED",
}


def is_ar_symdef_name(name: str) -> bool:
    """Return True for BSD/Mach-O archive symbol-table pseudo-members."""
    stripped = name.strip()
    return stripped in AR_SYMDEF_NAMES or stripped.startswith("__.SYMDEF")


def _iter_ar_records(data: bytes) -> Iterator[Tuple[str, str, bytes]]:
    if not data.startswith(b"!<arch>\n"):
        raise MachOError("not a Unix ar archive")
    pos = 8
    longnames: Optional[bytes] = None

    def resolve_long(offset: int) -> str:
        if longnames is None or offset < 0 or offset >= len(longnames):
            raise MachOError("invalid GNU long-name offset %d" % offset)
        end = longnames.find(b"\n", offset)
        if end < 0:
            end = len(longnames)
        entry = longnames[offset:end]
        if entry.endswith(b"/"):
            entry = entry[:-1]
        return entry.rstrip(b"\0").decode("utf-8", "replace")

    while pos < len(data):
        if pos + 60 > len(data):
            raise MachOError("truncated ar member header at %d" % pos)
        hdr = data[pos:pos + 60]
        pos += 60
        if hdr[58:60] != b"`\n":
            raise MachOError("invalid ar header terminator at %d" % (pos - 60))
        raw_name = hdr[:16].decode("ascii", "replace").strip()
        try:
            size = int(hdr[48:58].decode("ascii").strip() or "0")
        except ValueError as exc:
            raise MachOError("invalid ar member size: %s" % exc)
        if size < 0 or pos + size > len(data):
            raise MachOError("ar member %r exceeds archive bounds" % raw_name)
        body = data[pos:pos + size]
        pos += size
        if pos < len(data) and size % 2:
            pos += 1

        if raw_name == "//":
            longnames = body
            continue
        if raw_name in ("/", "/SYM64/"):
            yield ("symdef", raw_name, body)
            continue
        if raw_name.startswith("/") and raw_name[1:].isdigit():
            name = resolve_long(int(raw_name[1:]))
        elif raw_name.startswith("#1/"):
            try:
                nlen = int(raw_name[3:])
            except ValueError as exc:
                raise MachOError("invalid BSD long name: %s" % exc)
            if nlen < 0 or nlen > len(body):
                raise MachOError("BSD long name exceeds member")
            name = body[:nlen].rstrip(b"\0").decode("utf-8", "replace")
            body = body[nlen:]
        else:
            name = raw_name.rstrip("/")
        if is_ar_symdef_name(name):
            yield ("symdef", name, body)
        else:
            yield ("member", name, body)


def iter_ar_members(data: bytes) -> List[Tuple[str, bytes]]:
    """Return real archive members, skipping symbol-table pseudo-members."""
    return [
        (name, body)
        for kind, name, body in _iter_ar_records(data)
        if kind == "member"
    ]


def parse_ar_archive(data: bytes) -> Tuple[List[Tuple[str, bytes]], List[str]]:
    """Return (real members, symdef pseudo-member names)."""
    members: List[Tuple[str, bytes]] = []
    symdef_names: List[str] = []
    for kind, name, body in _iter_ar_records(data):
        if kind == "symdef":
            symdef_names.append(name)
        else:
            members.append((name, body))
    return members, symdef_names


def audit_bridge_archive(audit: Auditor, bridge_path: Path) -> Dict[str, Any]:
    result: Dict[str, Any] = {"path": str(bridge_path)}
    if not bridge_path.is_file():
        audit.fail("bridge.exists", "missing archive: %s" % bridge_path)
        return result
    if bridge_path.suffix != ".a":
        audit.add("bridge.suffix", False, "expected .a archive, got %s" % bridge_path.suffix)
    else:
        audit.add("bridge.suffix", True, "archive suffix .a")
    try:
        data = bridge_path.read_bytes()
    except OSError as exc:
        audit.fail("bridge.read", str(exc))
        return result
    audit.add("bridge.exists", True, "%s (%d bytes)" % (bridge_path, len(data)))

    try:
        members, symdef_names = parse_ar_archive(data)
    except (MachOError, struct.error, ValueError) as exc:
        audit.fail("bridge.parse", str(exc))
        return result
    symdef_detail = " symdef_members=%d" % len(symdef_names)
    if symdef_names:
        symdef_detail += " (%s)" % ", ".join(symdef_names[:4])
    audit.add("bridge.parse", True, "members=%d%s" % (len(members), symdef_detail))
    audit.add("bridge.nonempty", bool(members),
              "member_count=%d symdef_members=%d" % (len(members), len(symdef_names)))
    if not members:
        return result

    member_reports: List[Dict[str, Any]] = []
    all_debug: List[str] = []
    total_sanitizers = {tok.decode("ascii"): 0 for tok in SANITIZER_TOKENS}
    total_member_bytes = 0
    valid_objects = 0

    for index, (name, body) in enumerate(members):
        mlabel = "bridge.member[%d:%s]" % (index, name)
        total_member_bytes += len(body)
        if is_bitcode_magic(body):
            audit.fail("%s.macho" % mlabel, "LLVM bitcode magic rejected")
            member_reports.append({
                "name": name, "size": len(body), "bitcode": True,
                "sha256": hashlib.sha256(body).hexdigest(),
            })
            continue
        try:
            info = parse_macho_bytes(body)
        except (MachOError, struct.error, ValueError) as exc:
            audit.fail("%s.macho" % mlabel, str(exc))
            member_reports.append({
                "name": name, "size": len(body), "bitcode": False,
                "error": str(exc), "sha256": hashlib.sha256(body).hexdigest(),
            })
            continue

        valid_objects += 1
        arm64e_ok = (
            info.cputype == CPU_TYPE_ARM64
            and (info.cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E
        )
        audit.add("%s.arm64e" % mlabel, arm64e_ok,
                  "cputype=0x%08x subtype_low24=%d" % (
                      info.cputype, info.cpusubtype & CPU_SUBTYPE_MASK))
        audit.add("%s.filetype" % mlabel, info.filetype == MH_FILE_OBJECT,
                  "got %d expected %d (MH_OBJECT)" % (info.filetype, MH_FILE_OBJECT))
        bv = info.build_version
        if bv is None:
            audit.fail("%s.lc_build_version" % mlabel,
                       "missing LC_BUILD_VERSION (expected platform MACOS=1 minos>=27.0)")
        else:
            audit.add("%s.lc_build_version" % mlabel,
                      bv.platform == PLATFORM_MACOS and bv.minos >= MACOS_27_0,
                      "platform=%d minos=%s" % (bv.platform, format_version(bv.minos)))
        dbg = debug_sections(info)
        all_debug.extend("%s:%s" % (name, hit) for hit in dbg)
        audit.add("%s.no_debug_sections" % mlabel, not dbg,
                  "debug sections: %s" % (", ".join(dbg) if dbg else "none"))
        counts = sanitizer_counts(body)
        for k, v in counts.items():
            total_sanitizers[k] += v
        audit.add("%s.no_sanitizer_strings" % mlabel, sum(counts.values()) == 0,
                  "counts=%r" % counts)
        member_reports.append({
            "name": name,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "bitcode": False,
            "cputype": info.cputype,
            "cpusubtype": info.cpusubtype,
            "filetype": info.filetype,
            "uuid": info.uuid,
            "build_version": (
                {"platform": info.build_version.platform,
                 "minos": format_version(info.build_version.minos)}
                if info.build_version else None
            ),
            "debug_sections": dbg,
            "sanitizer_counts": counts,
        })

    audit.add("bridge.objects_are_macho", valid_objects == len(members),
              "valid Mach-O objects=%d/%d" % (valid_objects, len(members)))
    audit.add("bridge.no_debug_sections", not all_debug,
              "debug sections: %s" % (", ".join(all_debug[:8]) if all_debug else "none"))
    audit.add("bridge.no_sanitizer_strings", sum(total_sanitizers.values()) == 0,
              "counts=%r" % total_sanitizers)

    result.update({
        "file_size": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "member_count": len(members),
        "symdef_members": len(symdef_names),
        "symdef_member_names": symdef_names,
        "valid_object_count": valid_objects,
        "members": member_reports,
        "metrics": {
            "file_size": len(data),
            "member_count": len(members),
            "symdef_members": len(symdef_names),
            "member_bytes": total_member_bytes,
        },
        "debug_sections": all_debug,
        "sanitizer_counts": total_sanitizers,
    })
    audit.artifacts["bridge"] = result

    metadata = bridge_path.with_suffix(".a.json")
    if metadata.is_file():
        try:
            meta = json.loads(metadata.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                raise ValueError("root is not an object")
            audit.add("bridge.metadata.parse", True, str(metadata))
            digest = meta.get("sha256")
            if isinstance(digest, str):
                audit.add("bridge.metadata.sha256", digest.lower() == hashlib.sha256(data).hexdigest(),
                          "metadata=%s actual=%s" % (digest, hashlib.sha256(data).hexdigest()))
            identity = meta.get("identity")
            if isinstance(identity, dict) and "target" in identity:
                audit.add("bridge.metadata.target", identity.get("target") == "macos27",
                          "identity.target=%r expected 'macos27'" % (identity.get("target"),))
            result["metadata"] = meta
        except Exception as exc:
            audit.fail("bridge.metadata.parse", str(exc))
    else:
        audit.skip("bridge.metadata", "sibling %s not present" % metadata)

    return result


# ---------------------------------------------------------------------------
# Optional macOS CLI checks: codesign / nm / lipo
# ---------------------------------------------------------------------------

def run_command(cmd: Sequence[str], timeout: int = 60) -> Tuple[Optional[int], str, str, Optional[str]]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "", "", str(exc)


def audit_codesign(audit: Auditor, label: str, path: Path, expected_identifier: str,
                   cli_enabled: bool, reason: str) -> Optional[str]:
    if not cli_enabled:
        audit.skip("%s.codesign" % label,
                   "codesign skipped (%s): %s" % (reason, path))
        # NM is also a subprocess and is skipped with the same CLI gate.
        audit.skip("%s.nm" % label, "nm skipped (%s): %s" % (reason, path))
        return None

    rc, out, err, exc = run_command(["codesign", "--verify", "--strict", str(path)])
    audit.add(
        "%s.codesign.verify" % label,
        rc == 0,
        exc or (err.strip() or out.strip() or "rc=%d" % (rc if rc is not None else -1)),
    )

    rc, out, err, exc = run_command(["codesign", "--display", "--verbose=4", str(path)])
    text = (out or "") + "\n" + (err or "")
    audit.add(
        "%s.codesign.display" % label,
        rc == 0,
        exc or "rc=%s" % rc,
    )
    if rc == 0:
        page_match = re.search(r"^Page size=(\d+)\s*$", text, re.M)
        page = int(page_match.group(1)) if page_match else None
        audit.add(
            "%s.codesign.page_size" % label,
            page == 4096,
            "Page size=%r expected 4096" % (page,),
        )
        ident_match = re.search(r"^Identifier=(.+?)\s*$", text, re.M)
        ident = ident_match.group(1).strip() if ident_match else None
        audit.add(
            "%s.codesign.identifier" % label,
            ident == expected_identifier,
            "Identifier=%r expected %r" % (ident, expected_identifier),
        )
        cdhash_match = re.search(r"^CDHash=([0-9a-fA-F]{40})\s*$", text, re.M)
        cdhash = cdhash_match.group(1).lower() if cdhash_match else None
        audit.add(
            "%s.codesign.cdhash" % label,
            bool(cdhash and re.fullmatch(r"[0-9a-f]{40}", cdhash)),
            "CDHash=%r" % (cdhash,),
        )
        if cdhash:
            audit.codesign_cdhashes[label] = cdhash
        return cdhash
    return None


def parse_nm_symbols(text: str) -> Set[str]:
    symbols: Set[str] = set()
    for line in text.splitlines():
        match = re.match(r"^\s*([0-9a-fA-F]{8,16})\s+(\S)\s+(.+?)\s*$", line)
        if not match:
            continue
        kind = match.group(2)
        if kind in ("U", "u", "w", "?"):
            continue
        symbols.add(match.group(3).strip())
    return symbols


def get_nm_symbols(audit: Auditor, label: str, path: Path, cli_enabled: bool,
                   reason: str, is_fat: bool = False) -> Optional[Set[str]]:
    if not cli_enabled:
        return None  # skip already recorded by audit_codesign
    if not shutil.which("xcrun"):
        audit.fail("%s.nm.tool" % label, "xcrun not found")
        return None
    cmd = ["xcrun", "nm", "-gU", str(path)]
    rc, out, err, exc = run_command(cmd, timeout=120)
    if rc != 0 and is_fat:
        cmd = ["xcrun", "nm", "-arch", "arm64e", "-gU", str(path)]
        rc, out, err, exc = run_command(cmd, timeout=120)
    if rc != 0:
        audit.fail("%s.nm" % label, exc or err.strip() or "rc=%s" % rc)
        return None
    symbols = parse_nm_symbols(out)
    audit.add("%s.nm" % label, bool(symbols), "defined global symbols=%d" % len(symbols))
    return symbols


def audit_lipo_for_fat(audit: Auditor, label: str, path: Path, info: MachOInfo,
                       cli_enabled: bool) -> None:
    if not info.is_fat:
        return
    if not cli_enabled:
        return
    if not shutil.which("xcrun"):
        audit.fail("%s.lipo.tool" % label, "xcrun not found for fat binary")
        return
    rc, out, err, exc = run_command(["xcrun", "lipo", "-verify_arch", "arm64e", str(path)])
    audit.add("%s.lipo_arm64e" % label, rc == 0,
              exc or err.strip() or out.strip() or "rc=%s" % rc)


# ---------------------------------------------------------------------------
# Trust JSON / baseline handling
# ---------------------------------------------------------------------------

def normalize_cdhash(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", value).lower()
    return cleaned if re.fullmatch(r"[0-9a-f]{40}", cleaned) else None


def load_trust_json(audit: Auditor, label: str, path: Path) -> Optional[Dict[str, str]]:
    if not path.is_file():
        audit.fail("%s.exists" % label, "missing trust json: %s" % path)
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("root is not an object")
        audit.add("%s.parse" % label, True, str(path))
    except Exception as exc:
        audit.fail("%s.parse" % label, str(exc))
        return None

    cdhashes: Dict[str, str] = {}
    malformed: List[str] = []

    def walk(prefix: str, node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                full = "%s.%s" % (prefix, key) if prefix else str(key)
                if isinstance(value, str) and "cdhash" in str(key).lower():
                    norm = normalize_cdhash(value)
                    if norm:
                        cdhashes[str(key).lower()] = norm
                    else:
                        malformed.append("%s=%r" % (full, value))
                elif isinstance(value, (dict, list)):
                    walk(full, value)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk("%s[%d]" % (prefix, i), value)

    walk("", obj)
    audit.add(
        "%s.cdhash_values" % label,
        not malformed,
        "malformed=%r values=%r" % (malformed, cdhashes),
    )
    audit.trust_json.append({
        "label": label,
        "path": str(path),
        "cdhashes": cdhashes,
        "raw_keys": sorted(obj.keys()),
        "bundle": obj.get("bundle"),
    })
    return cdhashes


def audit_trust_matches(audit: Auditor, role: str, expected_values: List[Tuple[str, str]],
                        cli_enabled: bool, reason: str) -> None:
    if not expected_values:
        audit.skip("trust.%s" % role, "no matching cdhash key in detected trust json")
        return
    actual = audit.codesign_cdhashes.get(role)
    if not cli_enabled or actual is None:
        audit.skip("trust.%s" % role,
                   "codesign CDHash unavailable (%s)" % reason)
        return
    for label, expected in expected_values:
        audit.add(
            "trust.%s.%s" % (role, label),
            actual == expected,
            "actual=%s expected=%s (%s)" % (actual, expected, label),
        )


def flatten_numeric_metrics(entry: Dict[str, Any]) -> Dict[str, float]:
    out: Dict[str, float] = {}
    if isinstance(entry, dict):
        for key in ("file_size", "member_count", "valid_object_count"):
            value = entry.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                out[key] = value
        metrics = entry.get("metrics")
        if isinstance(metrics, dict):
            for key, value in metrics.items():
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    out["metrics.%s" % key] = value
    return out


def audit_baseline(audit: Auditor, baseline_path: Optional[Path]) -> None:
    if baseline_path is None:
        return
    if not baseline_path.is_file():
        audit.fail("baseline.exists", "missing baseline json: %s" % baseline_path)
        return
    try:
        data = json.loads(baseline_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("root is not an object")
        audit.add("baseline.parse", True, str(baseline_path))
    except Exception as exc:
        audit.fail("baseline.parse", str(exc))
        return

    base_artifacts = data.get("artifacts")
    if not isinstance(base_artifacts, dict):
        # Accept a bare artifact-keyed mapping as a fallback baseline format.
        if any(key in data and isinstance(data[key], dict) for key in audit.artifacts):
            base_artifacts = {
                key: value for key, value in data.items()
                if key in audit.artifacts and isinstance(value, dict)
            }
        else:
            audit.fail("baseline.schema", "baseline JSON has no 'artifacts' object")
            return

    deltas: Dict[str, Any] = {}
    comparisons = 0
    for key, current in audit.artifacts.items():
        base_entry = base_artifacts.get(key)
        if not isinstance(base_entry, dict):
            continue
        old_metrics = flatten_numeric_metrics(base_entry)
        new_metrics = flatten_numeric_metrics(current)
        keys = sorted(set(old_metrics) & set(new_metrics))
        if not keys:
            continue
        key_deltas: Dict[str, Any] = {}
        for metric in keys:
            old = old_metrics[metric]
            new = new_metrics[metric]
            key_deltas[metric] = {
                "baseline": old,
                "current": new,
                "delta": new - old,
            }
            comparisons += 1
        deltas[key] = key_deltas
    audit.baseline_deltas = deltas
    audit.add(
        "baseline.compare",
        comparisons > 0,
        "compared_metrics=%d artifacts=%r" % (comparisons, sorted(deltas)),
    )


# ---------------------------------------------------------------------------
# Main orchestration
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit macOS 27 arm64e Turnip/AdrenoMetal bridge+plugin/ShengAudio "
                    "runtime artifacts before flashing or deploying."
    )
    parser.add_argument(
        "--turnip",
        type=Path,
        help="Path to libvulkan_freedreno.dylib; if omitted, auto-locate "
             "<plugin>/Contents/MacOS/libvulkan_freedreno.dylib",
    )
    parser.add_argument(
        "--plugin",
        type=Path,
        required=True,
        help="Path to NativeAdrenoMetal.bundle",
    )
    parser.add_argument(
        "--bridge",
        type=Path,
        help="Optional path to libadreno_metal_bridge.a",
    )
    parser.add_argument(
        "--audio",
        type=Path,
        required=True,
        help="Path to ShengAudio.driver",
    )
    parser.add_argument(
        "--trust-json",
        type=Path,
        help="Optional trust.json (if omitted, auto-detect sibling trust.json "
             "next to plugin/audio)",
    )
    parser.add_argument(
        "--baseline-json",
        type=Path,
        help="Optional previous JSON report for size/section deltas",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional path to write structured JSON report",
    )
    parser.add_argument(
        "--no-codesign-cli",
        action="store_true",
        help="Skip codesign/nm/lipo subprocesses (pure-Python checks only)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    audit = Auditor()

    cli_enabled = (sys.platform == "darwin") and not args.no_codesign_cli
    if args.no_codesign_cli:
        cli_reason = "--no-codesign-cli"
    elif sys.platform != "darwin":
        cli_reason = "non-macOS host (%s)" % sys.platform
    else:
        cli_reason = "macOS CLI"

    # --- Turnip resolution -------------------------------------------------
    turnip_path = args.turnip
    if turnip_path is None:
        turnip_path = args.plugin / "Contents" / "MacOS" / "libvulkan_freedreno.dylib"
        audit.add("turnip.auto_locate", True, str(turnip_path))
    else:
        audit.add("turnip.path", True, str(turnip_path))

    turnip_info = audit_macho_file(
        audit, "turnip", "turnip", turnip_path,
        expected_filetype=MH_FILE_DYLIB,
        require_id_dylib=True,
        bundle_executable=False,
        require_build_version=True,
        require_code_signature=True,
    )
    if turnip_info is not None:
        audit_lipo_for_fat(audit, "turnip", turnip_path, turnip_info, cli_enabled)
    turnip_cdhash = audit_codesign(
        audit, "turnip", turnip_path,
        expected_identifier="org.blu-sharky.turnip",
        cli_enabled=cli_enabled, reason=cli_reason,
    )
    turnip_symbols = get_nm_symbols(
        audit, "turnip", turnip_path, cli_enabled, cli_reason,
        is_fat=bool(turnip_info and turnip_info.is_fat),
    )
    if turnip_symbols is not None:
        for sym in ("_vk_icdGetInstanceProcAddr", "_vkGetInstanceProcAddr"):
            audit.add(
                "turnip.symbol.%s" % sym,
                sym in turnip_symbols,
                "%s present=%s" % (sym, sym in turnip_symbols),
            )
    elif cli_enabled:
        audit.fail("turnip.symbols", "could not obtain symbols from xcrun nm")

    # --- Plugin bundle -----------------------------------------------------
    plugin_info = audit_plugin_bundle(audit, args.plugin)
    plugin_executable_info = None
    plugin_cdhash = None
    if plugin_info is not None:
        exe = plugin_info["executable"]
        plugin_executable_info = audit_macho_file(
            audit, "plugin_executable", "plugin.executable", exe,
            expected_filetype=MH_FILE_BUNDLE,
            require_id_dylib=False,
            bundle_executable=True,
            require_build_version=True,
            require_code_signature=True,
        )
        if plugin_executable_info is not None:
            audit_lipo_for_fat(audit, "plugin", args.plugin, plugin_executable_info, cli_enabled)
        plugin_cdhash = audit_codesign(
            audit, "plugin", args.plugin,
            expected_identifier="org.blu-sharky.NativeAdrenoMetal",
            cli_enabled=cli_enabled, reason=cli_reason,
        )
        plugin_symbols = get_nm_symbols(
            audit, "plugin", exe, cli_enabled, cli_reason,
            is_fat=bool(plugin_executable_info and plugin_executable_info.is_fat),
        )
        if plugin_symbols is not None:
            nmb = sorted(s for s in plugin_symbols if "_nmb_" in s)
            audit.add(
                "plugin.symbol.nmb",
                bool(nmb),
                "matches=%r" % (nmb[:8],),
            )
            plugin_bytes = b""
            try:
                plugin_bytes = exe.read_bytes()
            except OSError:
                pass
            principal_evidence = (
                any("NativeAdrenoMetalDevice" in s for s in plugin_symbols)
                or b"NativeAdrenoMetalDevice" in plugin_bytes
            )
            audit.add(
                "plugin.symbol.NativeAdrenoMetalDevice",
                principal_evidence,
                "symbol=%s bytes=%s" % (
                    any("NativeAdrenoMetalDevice" in s for s in plugin_symbols),
                    b"NativeAdrenoMetalDevice" in plugin_bytes,
                ),
            )
        elif cli_enabled:
            audit.fail("plugin.symbols", "could not obtain symbols from xcrun nm")

        # gpu-build.json turnip UUID cross-check
        gpu_build = plugin_info.get("gpu_build")
        if isinstance(gpu_build, dict) and "turnip_uuid" in gpu_build:
            raw_uuid = gpu_build.get("turnip_uuid")
            norm = None
            if isinstance(raw_uuid, str):
                cleaned = re.sub(r"[^0-9a-fA-F]", "", raw_uuid).lower()
                if re.fullmatch(r"[0-9a-f]{32}", cleaned):
                    norm = cleaned
            if norm is None:
                audit.fail("plugin.gpu_build_json.turnip_uuid",
                           "turnip_uuid=%r is not a 32-hex UUID" % (raw_uuid,))
            elif turnip_info is None:
                audit.fail("plugin.gpu_build_json.turnip_uuid",
                           "turnip UUID unavailable because Turnip parse failed")
            else:
                audit.add(
                    "plugin.gpu_build_json.turnip_uuid",
                    norm == turnip_info.uuid,
                    "gpu-build turnip_uuid=%s turnip LC_UUID=%s" % (norm, turnip_info.uuid),
                )
        elif isinstance(gpu_build, dict):
            audit.skip("plugin.gpu_build_json.turnip_uuid",
                       "turnip_uuid not present in gpu-build.json")

    # --- Audio bundle ------------------------------------------------------
    audio_info = audit_audio_bundle(audit, args.audio)
    audio_executable_info = None
    audio_cdhash = None
    if audio_info is not None:
        audio_exe = audio_info["executable"]
        audio_executable_info = audit_macho_file(
            audit, "audio_executable", "audio.executable", audio_exe,
            expected_filetype=MH_FILE_BUNDLE,
            require_id_dylib=False,
            bundle_executable=True,
            require_build_version=True,
            require_code_signature=True,
        )
        if audio_executable_info is not None:
            audit_lipo_for_fat(audit, "audio", args.audio, audio_executable_info, cli_enabled)
        audio_cdhash = audit_codesign(
            audit, "audio", args.audio,
            expected_identifier="org.unixnu.sheng.audio",
            cli_enabled=cli_enabled, reason=cli_reason,
        )
        audio_symbols = get_nm_symbols(
            audit, "audio", audio_exe, cli_enabled, cli_reason,
            is_fat=bool(audio_executable_info and audio_executable_info.is_fat),
        )
        if audio_symbols is not None:
            audit.add(
                "audio.symbol.ShengAudio_Create",
                "_ShengAudio_Create" in audio_symbols,
                "present=%s" % ("_ShengAudio_Create" in audio_symbols),
            )
        elif cli_enabled:
            audit.fail("audio.symbols", "could not obtain symbols from xcrun nm")

    # --- Bridge archive ----------------------------------------------------
    if args.bridge is not None:
        audit_bridge_archive(audit, args.bridge)
    else:
        audit.skip("bridge", "no --bridge archive supplied")

    # --- Trust JSON auto-detection / explicit ------------------------------
    trust_sources: List[Dict[str, Any]] = []
    seen_trust_paths: Set[str] = set()

    def add_trust_source(label: str, path: Path, tag: str) -> None:
        if not path.is_file():
            return
        resolved = str(path.resolve())
        if resolved in seen_trust_paths:
            return
        seen_trust_paths.add(resolved)
        hashes = load_trust_json(audit, label, path)
        if hashes is not None:
            trust_sources.append({"label": label, "path": path, "tag": tag, "hashes": hashes})

    if args.trust_json is not None:
        if not args.trust_json.is_file():
            audit.fail("trust.explicit.exists", "missing --trust-json: %s" % args.trust_json)
        else:
            parent = args.trust_json.parent.resolve()
            tag = "plugin" if parent == args.plugin.parent.resolve() else (
                "audio" if parent == args.audio.parent.resolve() else "any"
            )
            hashes = load_trust_json(audit, "trust.explicit", args.trust_json)
            if hashes is not None:
                seen_trust_paths.add(str(args.trust_json.resolve()))
                if tag == "any":
                    bundle_name = ""
                    raw_obj = json.loads(args.trust_json.read_text(encoding="utf-8"))
                    if isinstance(raw_obj, dict):
                        bundle_name = str(raw_obj.get("bundle", ""))
                    if "ShengAudio" in bundle_name:
                        tag = "audio"
                    elif "NativeAdrenoMetal" in bundle_name or "turnip_cdhash" in hashes:
                        tag = "plugin"
                trust_sources.append({
                    "label": "trust.explicit",
                    "path": args.trust_json,
                    "tag": tag,
                    "hashes": hashes,
                })

    # Auto-detect siblings unless already supplied.
    add_trust_source("trust.plugin_auto", args.plugin.parent / "trust.json", "plugin")
    add_trust_source("trust.audio_auto", args.audio.parent / "trust.json", "audio")
    if not trust_sources and args.trust_json is None:
        audit.skip("trust.json", "no --trust-json and no sibling trust.json detected")

    # Build expected lists for each runtime role.
    turnip_expected: List[Tuple[str, str]] = []
    plugin_expected: List[Tuple[str, str]] = []
    audio_expected: List[Tuple[str, str]] = []
    for source in trust_sources:
        hashes = source["hashes"]
        tag = source["tag"]
        label = source["label"]
        if tag in ("plugin", "any") and "turnip_cdhash" in hashes:
            turnip_expected.append(("%s.turnip_cdhash" % label, hashes["turnip_cdhash"]))
        if tag == "plugin":
            if "cdhash" in hashes:
                plugin_expected.append(("%s.cdhash" % label, hashes["cdhash"]))
        elif tag == "any":
            if "cdhash" in hashes:
                plugin_expected.append(("%s.cdhash" % label, hashes["cdhash"]))
        elif tag == "audio":
            if "cdhash" in hashes:
                audio_expected.append(("%s.cdhash" % label, hashes["cdhash"]))
        # Explicit generic trust json that has no bundle/plugin marker: if it
        # only has a cdhash, apply it to audio too (usually audio trust.json).
        if tag == "any" and "cdhash" in hashes and "turnip_cdhash" not in hashes:
            audio_expected.append(("%s.cdhash" % label, hashes["cdhash"]))

    audit_trust_matches(audit, "turnip", turnip_expected, cli_enabled, cli_reason)
    audit_trust_matches(audit, "plugin", plugin_expected, cli_enabled, cli_reason)
    audit_trust_matches(audit, "audio", audio_expected, cli_enabled, cli_reason)

    # --- Baseline ----------------------------------------------------------
    audit_baseline(audit, args.baseline_json)

    # --- Report ------------------------------------------------------------
    counts = audit.counts()
    ok = counts["failed"] == 0
    report: Dict[str, Any] = {
        "tool": "audit_userspace_artifacts.py",
        "version": 1,
        "ok": ok,
        "platform": sys.platform,
        "codesign_cli_enabled": cli_enabled,
        "codesign_cli_reason": cli_reason,
        "arguments": {
            "turnip": str(turnip_path),
            "plugin": str(args.plugin),
            "bridge": str(args.bridge) if args.bridge else None,
            "audio": str(args.audio),
            "trust_json": str(args.trust_json) if args.trust_json else None,
            "baseline_json": str(args.baseline_json) if args.baseline_json else None,
        },
        "summary": counts,
        "checks": audit.checks,
        "artifacts": audit.artifacts,
        "trust_json": audit.trust_json,
        "baseline_deltas": audit.baseline_deltas,
        "codesign_cdhashes": audit.codesign_cdhashes,
    }

    if args.json_out is not None:
        try:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            print("JSON report: %s" % args.json_out)
        except OSError as exc:
            audit.fail("json_out.write", str(exc))
            counts = audit.counts()
            report["summary"] = counts
            report["ok"] = counts["failed"] == 0
            ok = report["ok"]

    for check in audit.checks:
        status = check["status"].upper()
        detail = check["detail"].replace("\n", " ")
        if len(detail) > 600:
            detail = detail[:600] + "..."
        print("[%s] %s%s" % (status, check["name"], (": " + detail) if detail else ""))
    print(
        "RESULT: %s (%d checks, %d passed, %d failed, %d skipped)" % (
            "PASS" if ok else "FAIL",
            counts["total"], counts["passed"], counts["failed"], counts["skipped"],
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
