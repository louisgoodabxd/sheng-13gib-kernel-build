#!/usr/bin/env python3
"""Zero-trust gates + manifest for the iPadOS 27 extreme-opt CI kernel.

Reads the unixnu build tree under $GITHUB_WORKSPACE/UniXNU/out, verifies
hashes, the untouched prelink-regression policy, compile-flag hygiene, the
XnuPrelink layout and an llvm-objdump instruction audit, writes
artifact/manifest.json, stages the release files into artifact/ and exits
non-zero if any gate fails (manifest is still written for the artifact).
Env: EFFECTIVE_OPT_LEVEL (2|3), LTO_MODE (thin|full|off), MTUNE_FLAG,
INLINE_THRESHOLD, OPT_LEVEL_INPUT.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

WS = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
U = WS / "UniXNU"
DEV = WS / "device"
ART = WS / "artifact"
ART.mkdir(parents=True, exist_ok=True)
EXPECTED_O = "-O" + os.environ.get("EFFECTIVE_OPT_LEVEL", "3")
LTO_MODE = os.environ.get("LTO_MODE", "thin")
MTUNE = os.environ.get("MTUNE_FLAG", "").strip()
FAILURES = []
CHECKS = {}


def check(name, ok, detail):
    CHECKS[name] = {"ok": bool(ok), "detail": str(detail)[:2000]}
    print(f"gate {name}: {'OK' if ok else 'FAIL'} :: {str(detail)[:400]}", flush=True)
    if not ok:
        FAILURES.append(name)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_out(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def count_addrs(d):
    if isinstance(d, dict):
        return sum(count_addrs(v) for v in d.values())
    return 1


def parse_record(path):
    text = path.read_text(errors="ignore").strip().rstrip(",")
    rec = json.loads(text)
    if isinstance(rec, list):
        rec = rec[0]
    return rec.get("arguments") or []


def audit_compile_flags(obj_base):
    files = sorted(obj_base.rglob("*.o.json")) + sorted(obj_base.rglob("*.cpo.json"))
    result = {"files": len(files), "parse_failures": [], "bad_token_files": 0,
              "effective_O": {}, "full_set": 0, "with_O": 0, "no_O": 0,
              "mismatches": [], "bad_details": []}
    opt_re = re.compile(r"^-O[0-9szg]*$")
    for f in files:
        try:
            args = parse_record(f)
        except Exception as exc:  # noqa: BLE001
            result["parse_failures"].append(f"{f.name}: {exc}")
            continue
        joined = " ".join(args)
        bad = []
        for tok in ("-Os", "-Oz", "-O1"):
            if tok in args:
                bad.append(tok + " token")
        if "inline-threshold=0" in joined:
            bad.append("inline-threshold=0")
        if any(t == "-fno-unroll-loops" or t.startswith("-fno-unroll-loops") for t in args):
            bad.append("-fno-unroll-loops")
        for needle in ("UBSAN", "SCHED_HYGIENE_DEBUG", "PROC_REF_DEBUG", "IOASSERT=1"):
            if needle in joined:
                bad.append(needle)
        opts = [a for a in args if opt_re.match(a)]
        eff = opts[-1] if opts else "(none)"
        result["effective_O"][eff] = result["effective_O"].get(eff, 0) + 1
        is_fbt = f.name.startswith("fbt_arm")
        if eff == "(none)":
            result["no_O"] += 1
        else:
            result["with_O"] += 1
            if eff in ("-O0", "-O1", "-Os", "-Oz"):
                bad.append(f"effective {eff}")
            if eff != EXPECTED_O and not is_fbt:
                result["mismatches"].append(f.name)
        has_flto = any(a == "-flto" or a.startswith("-flto=") for a in args)
        full = eff == EXPECTED_O and (LTO_MODE == "off" or has_flto)
        if MTUNE:
            full = full and MTUNE in args
        if full:
            result["full_set"] += 1
        if bad:
            result["bad_token_files"] += 1
            if len(result["bad_details"]) < 10:
                result["bad_details"].append(f"{f.name}: {';'.join(bad)} :: {joined[:300]}")
    return result


def audit_external(build_root):
    build_dir = build_root / "tree/build"
    files = []
    if build_dir.is_dir():
        for p in sorted(build_dir.rglob("*command*.json")):
            rel = p.relative_to(build_dir)
            if rel.parts and rel.parts[0] == "xnu":
                continue
            if p.name == "compile_commands.json":
                continue
            files.append(p)
    with_flto = []
    for p in files:
        try:
            data = json.loads(p.read_text(errors="ignore"))
            if isinstance(data, dict) and isinstance(data.get("arguments"), list):
                tokens = [str(a) for a in data["arguments"]]
            elif isinstance(data, list):
                tokens = [str(a) for a in data]
            else:
                tokens = p.read_text(errors="ignore").split()
        except Exception:  # noqa: BLE001
            tokens = p.read_text(errors="ignore").split()
        if any(t == "-flto" or t.startswith("-flto=") for t in tokens):
            with_flto.append(str(p.relative_to(build_dir)))
    return {"files_scanned": len(files), "with_flto": with_flto}


def find_kernelcache(want_sha):
    roots = [U / "out", U / ".cache", WS]
    seen = set()
    for root in roots:
        if not root.is_dir():
            continue
        for cand in sorted(root.rglob("kernelcache.decompressed")):
            if cand in seen:
                continue
            seen.add(cand)
            if sha256_file(cand) == want_sha:
                return cand
    return None


def layout_gate(build_root, kernel_json, cache_path, obj_base):
    want_native = kernel_json.get("inputs", {}).get("native_sha256", "")
    native_path = obj_base / "mach.development.bcm2837.unstripped.noctf"
    if not native_path.is_file() or sha256_file(native_path) != want_native:
        found = None
        for cand in sorted(obj_base.glob("mach.development.bcm2837*")):
            if cand.is_file() and sha256_file(cand) == want_native:
                found = cand
                break
        if found is None:
            raise RuntimeError("native kernel matching inputs.native_sha256 not found")
        native_path = found
    xp = U / "kits/XnuPrelink"
    sys.path.insert(0, str(xp))
    import fileset_layout  # noqa: E402
    import kc_image  # noqa: E402
    cache = kc_image.Image(cache_path.read_bytes())
    native = kc_image.Image(native_path.read_bytes())
    layout = fileset_layout.Layout(cache, native, kernel_json.get("closure"))
    text_va = layout.placements["__TEXT"]
    text_span = layout.span("__TEXT")
    seg = {s["name"]: s for s in cache.segments}
    prelink = seg["__PRELINK_TEXT"]
    in_prelink = prelink["va"] <= text_va and text_va + text_span <= prelink["va"] + prelink["size"]
    text_exec_end = layout.end("__TEXT_EXEC")
    margin = seg["__DATA"]["va"] - text_exec_end
    result = {
        "native_path": str(native_path),
        "page_size": layout.page_size,
        "text_placement": hex(text_va),
        "text_span": hex(text_span),
        "prelink_text_range": [hex(prelink["va"]), hex(prelink["va"] + prelink["size"])],
        "text_in_prelink_text": bool(in_prelink),
        "text_exec_end": hex(text_exec_end),
        "data_va": hex(seg["__DATA"]["va"]),
        "text_exec_margin_bytes": int(margin),
        "text_exec_margin_hex": hex(margin),
    }
    return result, native_path


def objdump_gate(native_path):
    brew = subprocess.run(["brew", "--prefix", "llvm"], capture_output=True, text=True).stdout.strip()
    candidates = [os.environ.get("LLVM_OBJDUMP"), f"{brew}/bin/llvm-objdump" if brew else None,
                  shutil.which("llvm-objdump")]
    objdump = next((c for c in candidates if c and Path(c).exists()), None)
    if not objdump:
        raise RuntimeError("no llvm-objdump found")
    cmd = [objdump, "--mcpu=cortex-x3", "--mattr=+pauth,+mte,+sve2,+lse",
           "--section=__text", "-d", str(native_path)]
    print("objdump:", " ".join(cmd), flush=True)
    insn = re.compile(r"^([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)(?:\s+(.*))?$")
    label = re.compile(r"^[0-9a-f]+ <([^>]+)>:")
    section = re.compile(r"^Disassembly of section (\S+):")
    total = 0
    counts = {"lse": 0, "pac_aut": 0}
    sve_raw = mte_raw = sve_out = mte_out = 0
    cur_symbol = ""
    first_text_addr = None
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for line in proc.stdout:
        if section.match(line):
            cur_symbol = ""
            continue
        lm = label.match(line)
        if lm:
            cur_symbol = lm.group(1).split("+")[0]
            continue
        m = insn.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if first_text_addr is None:
            first_text_addr = addr
        total += 1
        mn = m.group(3)
        ops = m.group(4) or ""
        if re.match(r"^(cas|ldadd|stadd|ldclr|stclr|ldset|stset|ldeor|steor|swp|ldswp|stswp)", mn):
            counts["lse"] += 1
        if re.match(r"^(pac|aut|braa|blraa|brab|blrab|retaa|retab|xpac|pacga)", mn):
            counts["pac_aut"] += 1
        is_sve = bool(re.search(r"(?<![a-z0-9_])z[0-9]{1,2}([.\[]|$)", ops)
                      or re.search(r"(?<![a-z0-9_])p[0-7]\b", ops)
                      or mn.startswith(("ptrue", "pfirst", "plast", "pnext", "pstop",
                                        "while", "incb", "incp", "cntp", "inde")))
        is_mte = bool(re.match(r"^(ldg|stg|stzg|st2g|stblg|addg|subg|irg|gmi|subp)", mn))
        if is_sve or is_mte:
            known = (cur_symbol.startswith("_WKdm")
                     or (first_text_addr is not None and addr - first_text_addr < 0x10000))
            if is_sve:
                sve_raw += 1
                if not known:
                    sve_out += 1
            if is_mte:
                mte_raw += 1
                if not known:
                    mte_out += 1
    proc.wait()
    return {"total_insns": total, "lse": counts["lse"], "pac_aut": counts["pac_aut"],
            "sve_raw": sve_raw, "mte_raw": mte_raw,
            "sve_outside_known_region": sve_out, "mte_outside_known_region": mte_out,
            "objdump": objdump}


def main():
    manifest_extra = {}
    kdir = None
    build_root = None
    # Locate build root robustly.
    preferred = U / "out/sheng/ipados-27.0.1-24A446/sheng_ipados27"
    if (preferred / "kernel/kernel.macho").is_file():
        build_root = preferred
    else:
        hits = sorted(U.glob("out/**/sheng_ipados27/kernel/kernel.macho"))
        if hits:
            build_root = hits[0].parents[1]
    check("build_root_found", build_root is not None, f"build_root={build_root}")
    if build_root is None:
        manifest_extra["error"] = "build root not found"
        write_manifest(manifest_extra, None)
        return finish(manifest_extra)

    kdir = build_root / "kernel"
    kmacho, kjson = kdir / "kernel.macho", kdir / "kernel.json"
    kmap = kdir / "kernel.map.json"
    prelink_log = build_root / "logs/prelink.log"
    for p in (kmacho, kjson, prelink_log):
        check(f"exists_{p.name}", p.is_file(), str(p))
    if not (kmacho.is_file() and kjson.is_file()):
        write_manifest(manifest_extra, build_root)
        return finish(manifest_extra)

    kernel_json = json.loads(kjson.read_text())
    plog = prelink_log.read_text(errors="replace") if prelink_log.is_file() else ""
    macho_sha = sha256_file(kmacho)
    manifest_extra.update({
        "kernel_macho_sha256": macho_sha,
        "kernel_macho_size": kmacho.stat().st_size,
        "kernel_json_sha256": sha256_file(kjson),
        "candidate_sha256": kernel_json.get("candidate_sha256"),
        "reference_sha256": kernel_json.get("reference_sha256"),
        "build_root": str(build_root),
    })
    check("kernel_json_sha_matches_macho",
          kernel_json.get("candidate_sha256") == macho_sha,
          f"candidate={kernel_json.get('candidate_sha256')} actual={macho_sha}")
    check("reference_sha256_nonempty", bool(kernel_json.get("reference_sha256")),
          f"reference_sha256={kernel_json.get('reference_sha256')!r}")

    # Prelink policy (untouched upstream gate inside the build already ran;
    # re-verify its numbers here against the policy file).
    policy_path = U / "scripts/policies/ipados-27.0.1-24A446/prelink-regression.json"
    policy = json.loads(policy_path.read_text()) if policy_path.is_file() else {}
    miss_n = count_addrs(kernel_json.get("missing") or {})
    stub_n = count_addrs(kernel_json.get("stubbed") or {})
    manifest_extra["prelink"] = {
        "missing": miss_n, "stubbed": stub_n,
        "policy_missing": count_addrs(policy.get("missing") or {}),
        "policy_stubbed": count_addrs(policy.get("stubbed") or {}),
        "limits": {"missing_max": 2, "stubbed_max": 27},
        "log_tail": plog[-500:],
    }
    check("prelink_missing_within_policy", miss_n <= 2,
          f"missing={miss_n} (limit 2, policy baseline={manifest_extra['prelink']['policy_missing']})")
    check("prelink_stubbed_within_policy", stub_n <= 27,
          f"stubbed={stub_n} (limit 27, policy baseline={manifest_extra['prelink']['policy_stubbed']})")
    kj_text = json.dumps(kernel_json)
    for branch in policy.get("required_original_branches", []):
        check(f"required_branch_{branch[:24]}", branch in kj_text, branch)
    map_ok, map_detail = False, "no kernel.map.json"
    if kmap.is_file():
        pairing = json.loads(kmap.read_text())
        pst = pairing.get("stats", {})
        map_ok = pairing.get("conflicts") == [] and pst.get("conflicts") == {}
        map_detail = f"conflicts={pairing.get('conflicts')} stats.conflicts={pst.get('conflicts')}"
    manifest_extra["pairing_map"] = {"ok": bool(map_ok), "detail": map_detail}
    check("prelink_conflicts_0", ("0 conflicts" in plog) or map_ok, map_detail)

    obj_base = build_root / "tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    if not obj_base.is_dir():
        hits = sorted(build_root.rglob("justlto.o"))
        check("obj_base_found", False, f"no DEVELOPMENT_ARM64_BCM2837 under {build_root}; justlto hits={hits[:3]}")
        write_manifest(manifest_extra, build_root)
        return finish(manifest_extra)

    justlto = obj_base / "justlto.o"
    thinlto = sorted(justlto.glob("*.thinlto.o")) if justlto.is_dir() else []
    manifest_extra["thinlto_count"] = len(thinlto)
    manifest_extra["justlto_is_dir"] = justlto.is_dir()
    if LTO_MODE == "thin":
        check("justlto_thinlto_gt_500", justlto.is_dir() and len(thinlto) > 500,
              f"justlto.o dir={justlto.is_dir()} thinlto={len(thinlto)}")
    elif LTO_MODE == "full":
        parts = sorted(justlto.glob("*.o")) if justlto.is_dir() else []
        ok = (justlto.is_file() and justlto.stat().st_size > 0) or len(parts) > 0
        check("justlto_full_present", ok, f"justlto.o file={justlto.is_file()} partitions={len(parts)}")
    else:
        check("lto_off_by_request", True, "LTO disabled by explicit input")

    flags = audit_compile_flags(obj_base)
    manifest_extra["compile_flags"] = flags
    with_o = flags["with_O"] or 1
    manifest_extra["compile_flags"]["full_fraction"] = flags["full_set"] / with_o
    check("flags_no_bad_tokens",
          flags["bad_token_files"] == 0 and not flags["parse_failures"] and not flags["mismatches"],
          f"bad={flags['bad_token_files']} parsefail={len(flags['parse_failures'])} "
          f"mismatches={flags['mismatches'][:5]} details={flags['bad_details'][:2]}")
    check("flags_expected_opt_majority", flags["full_set"] / with_o >= 0.95,
          f"full-set {flags['full_set']}/{with_o}={flags['full_set']/with_o:.3f} effective_O={flags['effective_O']}")

    ext = audit_external(build_root)
    manifest_extra["external_commands"] = ext
    check("external_commands_no_flto", not ext["with_flto"],
          f"scanned={ext['files_scanned']} with_flto={ext['with_flto'][:5]}")

    cache_path = find_kernelcache(kernel_json.get("inputs", {}).get("kernelcache_sha256", ""))
    manifest_extra["kernelcache"] = str(cache_path) if cache_path else None
    check("kernelcache_found", cache_path is not None,
          f"kernelcache.decompressed matching inputs.kernelcache_sha256: {cache_path}")
    if cache_path:
        try:
            layout, native_path = layout_gate(build_root, kernel_json, cache_path, obj_base)
            manifest_extra["layout"] = layout
            check("layout_text_in_prelink_text", layout["text_in_prelink_text"],
                  f"__TEXT@{layout['text_placement']} span={layout['text_span']} PRELINK_TEXT={layout['prelink_text_range']}")
            check("layout_text_exec_margin_gt_0", layout["text_exec_margin_bytes"] > 0,
                  f"__TEXT_EXEC end={layout['text_exec_end']} __DATA@{layout['data_va']} margin={layout['text_exec_margin_hex']}")
            od = objdump_gate(native_path)
            manifest_extra["objdump"] = od
            check("objdump_lse_pac_positive", od["lse"] > 0 and od["pac_aut"] > 0,
                  f"insns={od['total_insns']} LSE={od['lse']} PAC/AUT={od['pac_aut']}")
            check("objdump_no_real_sve_mte",
                  od["sve_outside_known_region"] == 0 and od["mte_outside_known_region"] == 0,
                  f"SVE raw={od['sve_raw']} outside={od['sve_outside_known_region']}; MTE raw={od['mte_raw']} outside={od['mte_outside_known_region']}")
        except Exception as exc:  # noqa: BLE001
            check("layout_objdump_gate_ran", False, f"{type(exc).__name__}: {exc}")

    write_manifest(manifest_extra, build_root)
    return finish(manifest_extra)


def write_manifest(extra, build_root):
    try:
        unixnu_sha = git_out(U, "rev-parse", "HEAD")
    except Exception:  # noqa: BLE001
        unixnu_sha = "unknown"
    try:
        sheng_sha = git_out(DEV, "rev-parse", "HEAD")
    except Exception:  # noqa: BLE001
        sheng_sha = "unknown"
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "os": "ipados-27.0.1-24A446",
        "config": "sheng_ipados27_defconfig",
        "opt_level_input": os.environ.get("OPT_LEVEL_INPUT", ""),
        "effective_opt_level": EXPECTED_O,
        "fallback_reason": os.environ.get("FALLBACK_REASON", ""),
        "lto_mode": LTO_MODE,
        "inline_threshold": os.environ.get("INLINE_THRESHOLD", ""),
        "mtune_flag": MTUNE or "(rejected by Apple clang probe)",
        "unixnu_commit": unixnu_sha,
        "sheng_commit": sheng_sha,
        "gates_passed": not FAILURES,
        "gates_failed": list(FAILURES),
        "checks": CHECKS,
    }
    manifest.update(extra)
    (ART / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    # Stage release files.
    if build_root is not None:
        kdir = build_root / "kernel"
        for name in ("kernel.macho", "kernel.json", "kernel.map.json"):
            src = kdir / name
            if src.is_file():
                shutil.copy2(src, ART / name)
        plog = build_root / "logs/prelink.log"
        if plog.is_file():
            shutil.copy2(plog, ART / "prelink.log")
    print(f"manifest written: {ART / 'manifest.json'} passed={not FAILURES}", flush=True)


def finish(extra):
    return 1 if FAILURES else 0


if __name__ == "__main__":
    raise SystemExit(main())
