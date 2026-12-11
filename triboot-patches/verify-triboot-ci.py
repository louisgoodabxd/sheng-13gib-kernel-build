#!/usr/bin/env python3
"""Verify the v4 kernel wrapper, selector, FVMAIN inventory, 16 GiB DarwinBoot/high-bank, and ShengBootFlag."""
import argparse
import lzma
from pathlib import Path
import struct
from uuid import UUID

PAGE = 4096
PART_LIMIT = 100663296
FD_SIZE = 3145728
META_MAGIC = b"PIANO-UEFI-SEL1\0"
SEL_TAG = b"PIANO-SW-SEL-V1\0"
LZMA_GUID = UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
FVMAIN_FILE = UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792").bytes_le
FVMAIN_GUID = UUID("cd8d4c84-20ad-4073-8a28-3400fae05941").bytes_le
REQUIRED = {
    "ShengUfsBlockIoDxe": "4b9c3e7a-8a2d-4c1e-9e55-1a7d6c8b04f2",
    "ShengCoverKeyboardDxe": "8f3a2b14-6d9c-4e51-b2a7-3c91e40f5d82",
    "ShengKeyInputDxe": "cda7aa4b-2224-47d8-94c4-aa5078f742c0",
    "DarwinBoot": "1b64af87-8415-4b57-9b16-680d70913b9f",
    "UniXNU": "9b665204-a133-47a2-9396-9e2b370a4e25",
}
FORBIDDEN = "ShengBootGuardDxe"
FORBIDDEN_GUID = UUID("41b25e8b-81ed-4eeb-bbf6-a48245a3d0c8").bytes_le


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_fv(blob):
    require(len(blob) >= 56 and blob[40:44] == b"_FVH", "missing EFI firmware volume header")
    length = struct.unpack_from("<Q", blob, 32)[0]
    header_size, _, ext = struct.unpack_from("<3H", blob, 48)
    require(56 <= header_size <= length <= len(blob), "invalid firmware volume extent")
    require(header_size % 2 == 0 and sum(struct.unpack_from(f"<{header_size // 2}H", blob)) % 65536 == 0,
            "invalid firmware volume header checksum")
    if ext:
        require(ext + 20 <= length, "truncated firmware volume extended header")
        first_file = ext + struct.unpack_from("<I", blob, ext + 16)[0]
        require(ext + 20 <= first_file <= length, "invalid firmware volume extended header size")
    else:
        first_file = header_size
    return blob[:length], ext, (first_file + 7) & ~7


def read_files(volume, position):
    modules = {}
    while position + 24 <= len(volume):
        header = volume[position:position + 24]
        if header == b"\xff" * 24:
            break
        size = int.from_bytes(header[20:23], "little")
        require(24 <= size <= len(volume) - position, "invalid FFS file extent")
        modules[header[:16]] = volume[position + 24:position + size]
        position = (position + size + 7) & ~7
    return modules


def find_section(blob, wanted):
    position = 0
    while position + 4 <= len(blob):
        size = int.from_bytes(blob[position:position + 3], "little")
        require(4 <= size <= len(blob) - position, "invalid FFS section extent")
        if blob[position + 3] == wanted:
            return blob[position:position + size]
        position += (size + 3) & ~3
    raise ValueError(f"missing FFS section of type {wanted:#x}")


# Register-agnostic AArch64 instruction encodings (masked with 0xFFFFFFE0 to strip Rd):
#   16 GiB ceiling (0x400000000 or range-width 0x3f0000000 / -0x3f0000001):
#     0x92C00080 = movn x?, #4, lsl #32   (LLVM 22 upper bound)
#     0xB25EE7E0 = mov  x?, #-0x3f0000001 (LLVM 22 range-width check)
#     0xB26417E0 = mov  x?, #0x3f0000000  (GCC range-width check)
#     0xD2C00080 = movz x?, #4, lsl #32   (direct 16 GiB constant)
CEIL_16G_WORDS = {0x92C00080, 0xB25EE7E0, 0xB26417E0, 0xD2C00080}
#   Old 8 GiB range-width check encodings (must be absent in 16 GiB DarwinBoot):
#     0xB26413E0 = mov  x?, #0x1f0000000  (GCC 8 GiB range-width)
#     (0x92C00040, 0xB25FEBE0) = (movn x?, #2, lsl #32) paired with (mov x?, #-0x1f0000001) (LLVM 8 GiB)
OLD_8G_SINGLE_WORDS = {0xB26413E0}
OLD_8G_LLVM_PAIR = (0x92C00040, 0xB25FEBE0)


def scan_aarch64_opcodes(code_blob):
    return {
        struct.unpack_from("<I", code_blob, i)[0] & 0xFFFFFFE0
        for i in range(0, len(code_blob) - 3, 4)
    }


def check_darwinboot_16g_code(code_blob):
    words = scan_aarch64_opcodes(code_blob)
    ceil16_hits = words & CEIL_16G_WORDS
    old8_hit = bool(words & OLD_8G_SINGLE_WORDS) or (
        OLD_8G_LLVM_PAIR[0] in words and OLD_8G_LLVM_PAIR[1] in words
    )
    return bool(ceil16_hits), old8_hit, sorted(ceil16_hits)


def verify_fd(fd, require_16g=False, require_bootflag=False):
    outer, _, position = read_fv(fd)
    fv_file = read_files(outer, position).get(FVMAIN_FILE)
    require(fv_file is not None, "missing outer FFS file for FVMAIN")
    guided = find_section(fv_file, 0x02)
    require(len(guided) > 24 and guided[4:20] == LZMA_GUID, "missing LZMA guided FV section")
    offset = struct.unpack_from("<H", guided, 20)[0]
    require(24 <= offset < len(guided), "invalid LZMA guided FV extent")
    expanded = lzma.decompress(guided[offset:], format=lzma.FORMAT_ALONE)
    inner = find_section(expanded, 0x17)
    main, ext, position = read_fv(inner[4:])
    require(ext and main[ext:ext + 16] == FVMAIN_GUID, "missing named FVMAIN volume")
    modules = read_files(main, position)
    require(FORBIDDEN_GUID not in modules, f"forbidden {FORBIDDEN} FFS file present")
    print(f"FVMAIN: {len(main)} bytes, {len(modules)} FFS files")
    if require_16g:
        # Inspect DarwinBoot's PE32 module directly (register-agnostic AArch64 opcode scan),
        # require darwinboot-memory-excluded inside DarwinBoot FFS, and check high-bank descriptors.
        db_mod = modules.get(UUID(REQUIRED["DarwinBoot"]).bytes_le)
        require(db_mod is not None, "missing DarwinBoot FFS file in FVMAIN")
        db_pe = find_section(db_mod, 0x10)[4:]
        has_16g, has_old_8g, hits = check_darwinboot_16g_code(db_pe)
        require(has_16g, "16 GiB DarwinBoot ceiling instruction missing from DarwinBoot PE32")
        require(not has_old_8g, "old 8 GiB DarwinBoot ceiling instruction still present in DarwinBoot PE32")
        require(b"darwinboot-memory-excluded" in db_mod,
                "aligned DarwinBoot excluded-range parser string missing from DarwinBoot FFS")
        require(expanded.count((0x340000000).to_bytes(8, "little")) >= 1,
                "16 GiB high-bank descriptor (0x340000000) missing")
        require(expanded.count((0x140000000).to_bytes(8, "little")) <= 1,
                "old 5 GiB high-bank descriptor (0x140000000) still present")
        print(
            "  OK 16 GiB DarwinBoot ceiling ("
            + ", ".join(hex(w) for w in hits)
            + "), excluded-range alignment, and high-bank descriptor"
        )
    if require_bootflag:
        # Catches the d3fd365 regression where TOOL_REF=242116d omitted ShengBootFlag from FVMAIN.
        require(b"sheng-bootflag" in expanded or "sheng-bootflag".encode("utf-16le") in expanded,
                "ShengBootFlag missing from FVMAIN (menu android/fastboot actions would fail)")
        print("  OK ShengBootFlag present in FVMAIN")
    for name, guid in REQUIRED.items():
        module = modules.get(UUID(guid).bytes_le)
        require(module is not None, f"missing FVMAIN FFS file {name} ({guid})")
        require(name.encode() in module or name.encode("utf-16le") in module, f"missing name for {name} in its FFS file")
        print(f"  OK {name}")
    require(FORBIDDEN.encode() not in main and FORBIDDEN.encode("utf-16le") not in main,
            f"forbidden {FORBIDDEN} name present in FVMAIN")
    print(f"  OK {FORBIDDEN} absent")


def verify_image(path, stock_path, require_16g=False, require_bootflag=False):
    blob = path.read_bytes()
    require(PAGE <= len(blob) <= PART_LIMIT, "image outside the boot partition size limit")
    require(blob.startswith(b"ANDROID!"), "missing ANDROID! magic")
    kernel_size, ramdisk_size, _, header_size = struct.unpack_from("<4I", blob, 8)
    version, = struct.unpack_from("<I", blob, 40)
    require(version == 4 and header_size == 1584, "expected Android boot header v4")
    require(blob[24:40] == bytes(16), "nonzero v4 reserved header fields")
    require(PAGE + ((kernel_size + PAGE - 1) & ~(PAGE - 1)) + ramdisk_size <= len(blob),
            "truncated Android boot image")
    kernel = blob[PAGE:PAGE + kernel_size]
    require(len(kernel) == kernel_size and kernel[:2] == b"MZ" and kernel[56:60] == b"ARMd",
            "truncated or invalid AArch64 kernel wrapper")
    meta = kernel.find(META_MAGIC)
    require(meta >= 0 and kernel[meta + 80:meta + 96] == SEL_TAG, "missing selector metadata")
    selector, stock_entry, _, old_size, uefi, uefi_size, stock_size = struct.unpack_from(
        "<QIIQQQQ", kernel, meta + 16)
    require(0 < stock_size <= old_size <= selector <= meta < uefi and
            FD_SIZE < uefi_size and uefi + uefi_size == kernel_size, "invalid selector or UEFI payload span")
    require(struct.unpack_from("<I", kernel, 4)[0] == (0x14000000 | ((selector - 4) // 4)),
            "kernel entry branch does not target the selector")
    print(f"file: {path}")
    print(f"bytes: {len(blob)} / {PART_LIMIT}")
    print(f"Android header: v{version}, kernel {kernel_size} bytes, ramdisk {ramdisk_size} bytes")
    print(f"second stage: {kernel_size - selector} bytes in kernel at {selector:#x}")
    print(f"BootShim + FD: {uefi_size} bytes in kernel at {uefi:#x}")
    for name in REQUIRED:
        require(name.encode() in blob, f"missing raw ASCII inventory entry {name}")
    require(FORBIDDEN.encode() not in blob, f"forbidden {FORBIDDEN} string present in image")
    fd = kernel[uefi + uefi_size - FD_SIZE:uefi + uefi_size]
    verify_fd(fd, require_16g=require_16g, require_bootflag=require_bootflag)
    selector_file = path.with_name("selector.bin")
    if selector_file.is_file():
        selector_bytes = selector_file.read_bytes()
        require(selector + len(selector_bytes) <= uefi, "standalone selector overlaps UEFI payload")
        embedded = bytearray(kernel[selector:selector + len(selector_bytes)])
        meta_offset = meta - selector
        require(meta_offset + 96 <= len(embedded), "selector metadata outside standalone selector")
        embedded[meta_offset + 16:meta_offset + 80] = bytes(64)
        require(embedded == selector_bytes, "embedded selector differs from selector.bin")
        print("Embedded selector matches selector.bin after clearing packer metadata")
    standalone = path.with_name("SILICIUM_UEFI.fd")
    if standalone.is_file():
        require(fd == standalone.read_bytes(), "embedded FD differs from SILICIUM_UEFI.fd")
        print("Embedded FD matches SILICIUM_UEFI.fd byte for byte")
    if stock_path is not None:
        stock = stock_path.read_bytes()
        require(stock.startswith(b"ANDROID!") and struct.unpack_from("<I", stock, 8)[0] == stock_size,
                "stock boot header does not match selector metadata")
        recovered = bytearray(kernel[:stock_size])
        struct.pack_into("<I", recovered, 4, stock_entry)
        struct.pack_into("<Q", recovered, 16, old_size)
        require(recovered == stock[PAGE:PAGE + stock_size], "recovered kernel differs from the stock boot image")
        print("Recovered HyperOS kernel matches the stock image byte for byte")
    print("PASS: Android v4, selector, embedded firmware, FVMAIN inventory and partition fit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--stock-boot", type=Path)
    parser.add_argument("--require-16g", action="store_true",
                        help="require the 16 GiB DarwinBoot window/excluded/high-bank patch")
    parser.add_argument("--require-bootflag", action="store_true",
                        help="require ShengBootFlag inside FVMAIN")
    args = parser.parse_args()
    try:
        verify_image(args.image, args.stock_boot,
                     require_16g=args.require_16g, require_bootflag=args.require_bootflag)
    except (ValueError, struct.error, lzma.LZMAError) as exc:
        parser.exit(1, f"FAIL: {exc}\n")
