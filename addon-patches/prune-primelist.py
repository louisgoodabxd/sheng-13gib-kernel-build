#!/usr/bin/env python3
"""Deterministic Metal shader primelist pruner & priority sorter for Sheng macOS 27.3 (Adreno 740).

Cuts the 434-entry upstream prime-list.txt down to the high-value desktop Metal set (~105-130
entries) ordered by desktop first-frame priority (Tier 1 compositor -> Tier 2 CoreImage/Wallpaper
-> Tier 3 Media/Graphics/MPS/UI -> Tier 4 Desktop Services/Apps), emitting:
  - prime-list-pruned.txt   (strict LF, ready for GPUBundles/NativeAdrenoMetal.primelist)
  - prime-list-pruned.json  (structured metadata matching prime-list.json + drop/keep breakdown)
  - PRIMELIST-PRUNE-AUDIT.md (exact entry-by-entry audit report of kept vs dropped reasons)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIR = Path(__file__).resolve().parent

# Non-desktop / Apple-hardware-only / XR / Camera-ISP / Debug / Paravirt drop rules.
# Each tuple: (category_id, human_reason, substring_patterns)
DROP_RULES: list[tuple[str, str, tuple[str, ...]]] = [
    (
        "agx-apple-gpu",
        "Apple Silicon AGX hardware GPU driver archive (unreachable on Adreno 740)",
        ("/AGXMetal",),
    ),
    (
        "ios-support",
        "Mac Catalyst / iOSSupport shim (unused by native macOS desktop compositor)",
        ("/System/iOSSupport/",),
    ),
    (
        "gpu-debug-paravirt",
        "GPU debugger, capture/replay tool, compiler tracepoint, or VM paravirt driver",
        (
            "/usr/share/gpudebug/",
            "/MTLReplayer.app/",
            "/GPUCompiler.framework/",
            "/GPUToolsCapture.framework/",
            "/GPUToolsReplay.framework/",
            "/MetalTools.framework/",
            "/ParavirtualizedGraphics.framework/",
        ),
    ),
    (
        "camera-isp-portrait",
        "Apple ISP / camera / depth / FaceTime camera capture pipeline (no camera/ISP on Sheng)",
        (
            "/H13ISPServices.framework/",
            "/H16ISPServices.framework/",
            "/AppleISPEmulator.framework/",
            "/CMCapture.framework/",
            "/CMImaging.framework/",
            "/CMPhoto.framework/",
            "/AppleDepth.framework/",
            "/AltruisticBodyPoseKit.framework/",
            "/AvatarKit.framework/",
            "/CinematicCommunication.framework/",
            "/CinematicFraming.framework/",
            "/CinematicUtil.framework/",
            "/Portrait.framework/",
            "/CCPortrait.bundle/",
            "/RTSCV1.bundle/",
            "/CoreMediaIO.framework/",
        ),
    ),
    (
        "xr-reality-3d-photogrammetry",
        "visionOS / XR / Spatial / RealityKit / Photogrammetry / USD / ShaderGraph / VFX 3D authoring",
        (
            "/CompositorServices.framework/",
            "/_CompositorServices_SwiftUI.framework/",
            "/RemoteCompositorServices.framework/",
            "/ImmersiveMediaSupport.framework/",
            "/SpatialConnect.framework/",
            "/CoreRE.framework/",
            "/CoreRE3DGSFoundation.framework/",
            "/RealityCore",
            "/CorePhotogrammetry.framework/",
            "/CoreUSDEdit.framework/",
            "/CoreMaterial3D.framework/",
            "/ClothPhysics.framework/",
            "/GESS.framework/",
            "/AdaptiveMesh.framework/",
            "/ShaderGraph.framework/",
            "/VFX.framework/",
            "/VFXAssets.framework/",
            "/MXI.framework/",
            "/Morpheus.framework/",
            "/Eryx.framework/",
            "/Hydra.framework/",
            "/Vista.framework/",
            "/PhotosSpatialMedia",
            "/MagnifierSupport.framework/",
            "/Tungsten.framework/",
        ),
    ),
    (
        "non-desktop-apps-siri-genai",
        "Bundled niche apps (Chess/Freeform/GameOverlay), Siri/Setup UI, and offline GenAI/Playground",
        (
            "/System/Applications/Chess.app/",
            "/System/Applications/Freeform.app/",
            "/GameOverlayUI.app/",
            "/GameCenterUICore.framework/",
            "/GameStoreKit.framework/",
            "/SetupAssistantSupportUI.framework/",
            "/SiriSetup.framework/",
            "/SiriSharedUI.framework/",
            "/SiriUI.framework/",
            "/SiriUICore.framework/",
            "/SiriWaveArchive.metallib",
            "/ImagePlaygroundInternal.framework/",
            "/PhotosGenerativeServices.framework/",
            "/VisualIntelligenceCore.framework/",
            "/VisualIntelligenceUI.framework/",
            "/Leonardo.framework/",
            "/CampoUIInternal.framework/",
            "/WorkflowEditor.framework/",
            "/StickerKit.framework/",
            "/AgentCanvasUI",
            "/NodesUI.framework/",
            "/CoreIMS.framework/",
            "/CoreOCModules.framework/",
            "/AlchemistBase.framework/",
            "/Quagga.framework/",
            "/SMCT.framework/",
        ),
    ),
]

# Priority tiers for KEPT entries (lower tier number = warmed FIRST by ShaderCacheWorker).
TIER_RULES: list[tuple[int, str, tuple[str, ...]]] = [
    (
        1,
        "T1-compositor-core",
        (
            "/QuartzCore.framework/",
            "/SkyLight.framework/",
            "/RenderBox.framework/",
            "/CoreDisplay.framework/",
            "/CoreUI.framework/",
            "/IconRendering.framework/",
            "/System/Library/CoreServices/default.metallib",
            "/Metal.framework/",
            "/AppleMetalOpenGLRenderer.bundle/",
            "/DesignLibrary.framework/",
        ),
    ),
    (
        2,
        "T2-coreimage-wallpaper",
        (
            "/CoreImage.framework/",
            "/System/Library/CoreImage/",
            "/WallpaperExtensionKit.framework/",
            "/WallpaperMacintoshExtension.appex/",
            "/WallpaperSequoiaExtension.appex/",
            "/DynamicBackgroundPosterExtension.appex/",
            "/GradientBackgroundPosterExtension.appex/",
            "/Drift.appex/",
            "/Monterey.appex/",
        ),
    ),
    (
        3,
        "T3-video-graphics-ui",
        (
            "/VideoToolbox.framework/",
            "/ImageIO.framework/",
            "/VideoProcessing.framework/",
            "/DeepVideoProcessingCore.framework/",
            "/CoreComposite.framework/",
            "/HDRProcessing.framework/",
            "/ScreenCaptureKitMetal.bundle/",
            "/System/Library/Video/Plug-Ins/",
            "/SafariSharedUI.framework/",
            "/PasswordManagerUI.framework/",
            "/MediaCoreUI.framework/",
            "/TextAnimationSupport.framework/",
            "/TextRecognition.framework/",
            "/VectorKit.framework/",
            "/FRC.framework/",
            "/PhotosensitivityProcessing.framework/",
            "/Accessibility",
        ),
    ),
    (
        4,
        "T4-compute-mps-desktop-frameworks",
        (
            "/MetalPerformanceShaders.framework/",
            "/MetalFX.framework/",
            "/MLCompute.framework/",
            "/ComputeGraph.framework/",
            "/AccelerateGPU.framework/",
            "/Espresso.framework/",
            "/Vision.framework/",
            "/VisionCore.framework/",
            "/Charts.framework/",
            "/PencilKit.framework/",
            "/SceneKit.framework/",
            "/SpriteKit.framework/",
            "/Contacts",
            "/NeutrinoCore.framework/",
            "/PhotoImaging.framework/",
            "/Photos",
            "/MediaAnalysis.framework/",
            "/ImageHarmonizationKit.framework/",
            "/RawCamera.bundle/",
            "/AppleMediaServicesUI",
            "/PassKitUIFoundation.framework/",
            "/Music.app/",
        ),
    ),
]


def classify(path: str, all_paths: set[str]) -> tuple[str, str, int]:
    """Return (action 'keep'|'drop', category, tier)."""
    # 1. Drop all 25 exact Cryptex firmlink twins whose /System/Library/... path already exists.
    cryptex_prefix = "/System/Cryptexes/OS"
    if path.startswith(cryptex_prefix):
        canonical = path[len(cryptex_prefix) :]
        if canonical in all_paths:
            return ("drop", "cryptex-firmlink-twin", 99)

    # 2. Drop framework-root symlink duplicate when Versions/A/ target exists in the list.
    if path == "/System/Library/Frameworks/CoreImage.framework/CoreImage.metallib":
        if "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage.metallib" in all_paths:
            return ("drop", "symlink-duplicate", 99)

    # 3. Apply explicit drop rules.
    for cat, _reason, patterns in DROP_RULES:
        if any(pat in path for pat in patterns):
            return ("drop", cat, 99)

    # 4. Assign explicit priority tier for kept entries.
    for tier, label, patterns in TIER_RULES:
        if any(pat in path for pat in patterns):
            return ("keep", label, tier)

    return ("keep", "T4-other-desktop", 4)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input-txt", type=Path, default=ROOT / "prime-list.txt")
    ap.add_argument("--input-json", type=Path, default=ROOT / "prime-list.json")
    ap.add_argument("--out-txt", type=Path, default=DIR / "prime-list-pruned.txt")
    ap.add_argument("--out-json", type=Path, default=DIR / "prime-list-pruned.json")
    ap.add_argument("--out-audit", type=Path, default=DIR / "PRIMELIST-PRUNE-AUDIT.md")
    args = ap.parse_args(argv)

    raw_lines = [line.strip() for line in args.input_txt.read_text(encoding="utf-8").splitlines() if line.strip()]
    base_meta = json.loads(args.input_json.read_text(encoding="utf-8"))

    # Deduplicate input while preserving deterministic behavior
    seen: set[str] = set()
    unique_lines: list[str] = []
    exact_dupes = 0
    for line in raw_lines:
        if line in seen:
            exact_dupes += 1
            continue
        seen.add(line)
        unique_lines.append(line)

    all_paths = set(unique_lines)
    kept: list[tuple[int, str, str]] = []  # (tier, category, path)
    dropped: list[tuple[str, str]] = []    # (category, path)

    for path in unique_lines:
        action, cat, tier = classify(path, all_paths)
        if action == "keep":
            kept.append((tier, cat, path))
        else:
            dropped.append((cat, path))

    # Deterministic priority sort: Tier 1 first, then explicit intra-tier priority, then path order.
    t1_order = [
        "QuartzCore.framework",
        "SkyLight.framework",
        "RenderBox.framework",
        "CoreDisplay.framework",
        "CoreUI.framework",
        "IconRendering.framework",
        "CoreServices/default.metallib",
        "Metal.framework",
        "AppleMetalOpenGLRenderer.bundle",
        "DesignLibrary.framework",
    ]

    def sort_key(item: tuple[int, str, str]) -> tuple[int, int, str]:
        tier, _cat, path = item
        sub = 999
        if tier == 1:
            for idx, tok in enumerate(t1_order):
                if tok in path:
                    sub = idx
                    break
        return (tier, sub, path)

    kept.sort(key=sort_key)
    kept_paths = [p for _, _, p in kept]

    # Write prime-list-pruned.txt (strict LF)
    txt_content = "\n".join(kept_paths) + "\n"
    args.out_txt.write_bytes(txt_content.encode("utf-8"))

    # Count OS vs SystemOS (Cryptex) in pruned list
    os_count = sum(1 for p in kept_paths if not p.startswith("/System/Cryptexes/"))
    sysos_count = sum(1 for p in kept_paths if p.startswith("/System/Cryptexes/OS/"))
    app_count = sum(1 for p in kept_paths if p.startswith("/System/Cryptexes/App/"))

    drop_counts = Counter(cat for cat, _ in dropped)
    tier_counts = Counter(cat for _, cat, _ in kept)

    pruned_meta = {
        "images": base_meta.get("images", []),
        "counts": {
            "OS": os_count,
            "SystemOS": sysos_count,
            "App": app_count,
        },
        "libraries": len(kept_paths),
        "source_libraries": len(raw_lines),
        "source_sha256": hashlib.sha256(args.input_txt.read_bytes()).hexdigest(),
        "pruned_sha256": hashlib.sha256(txt_content.encode("utf-8")).hexdigest(),
        "dropped_total": len(dropped) + exact_dupes,
        "dropped_by_category": dict(sorted(drop_counts.items())),
        "kept_by_tier": dict(sorted(tier_counts.items())),
        "entries": kept_paths,
    }
    args.out_json.write_bytes((json.dumps(pruned_meta, indent=2) + "\n").encode("utf-8"))

    # Write exact audit report
    reason_map = {cat: reason for cat, reason, _ in DROP_RULES}
    reason_map["cryptex-firmlink-twin"] = "Duplicate /System/Cryptexes/OS firmlink view of existing /System/Library entry"
    reason_map["symlink-duplicate"] = "Framework root symlink duplicate of Versions/A/*.metallib"

    audit_lines = [
        "# Metal Shader Primelist Pruning Audit (`prime-list.txt` -> `prime-list-pruned.txt`)",
        "",
        f"- **Input**: `prime-list.txt` ({len(raw_lines)} entries, sha256 `{pruned_meta['source_sha256'][:16]}...`)",
        f"- **Output**: `prime-list-pruned.txt` (**{len(kept_paths)} entries**, {len(txt_content)} B, sha256 `{pruned_meta['pruned_sha256'][:16]}...`)",
        f"- **Reduction**: dropped **{len(dropped) + exact_dupes}** entries (**{100.0 * (len(dropped) + exact_dupes) / len(raw_lines):.1f}%** cut); zero AGXMetal, zero iOSSupport, zero Cryptex twins, zero duplicates.",
        "",
        "## Kept Breakdown by Priority Tier (Warmed in Order)",
        "",
        "| Tier | Count | Role |",
        "|---|---:|---|",
        f"| `T1-compositor-core` | {tier_counts['T1-compositor-core']} | WindowServer, QuartzCore, SkyLight, RenderBox, CoreDisplay, CoreUI, IconRendering, Metal, GL-on-Metal |",
        f"| `T2-coreimage-wallpaper` | {tier_counts['T2-coreimage-wallpaper']} | CoreImage desktop shaders + macOS wallpaper/poster extensions |",
        f"| `T3-video-graphics-ui` | {tier_counts['T3-video-graphics-ui']} | VideoToolbox, ImageIO, VideoProcessing, SafariSharedUI, VectorKit, HDR/Composite, ScreenCaptureKit |",
        f"| `T4-compute-mps-desktop-frameworks` | {tier_counts['T4-compute-mps-desktop-frameworks'] + tier_counts['T4-other-desktop']} | MPS, MetalFX, MLCompute, Vision, PencilKit, SceneKit, SpriteKit, Photos/Desktop frameworks |",
        "",
        "## Dropped Breakdown by Category",
        "",
        "| Category | Dropped | Reason |",
        "|---|---:|---|",
    ]
    for cat, cnt in sorted(drop_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        audit_lines.append(f"| `{cat}` | {cnt} | {reason_map.get(cat, cat)} |")

    audit_lines += ["", "## Full Kept List (Exact Priming Order)", ""]
    for idx, (tier, cat, path) in enumerate(kept, 1):
        audit_lines.append(f"{idx:3d}. `[T{tier}]` `{path}`")

    audit_lines += ["", "## Full Dropped List (Grouped by Category)", ""]
    for cat in sorted(drop_counts.keys()):
        audit_lines.append(f"### `{cat}` ({drop_counts[cat]})")
        for dcat, path in sorted(dropped):
            if dcat == cat:
                audit_lines.append(f"- `{path}`")
        audit_lines.append("")

    args.out_audit.write_bytes(("\n".join(audit_lines) + "\n").encode("utf-8"))
    print(
        f"Pruned {len(raw_lines)} -> {len(kept_paths)} entries "
        f"(dropped {len(dropped)}; T1={tier_counts['T1-compositor-core']}, "
        f"T2={tier_counts['T2-coreimage-wallpaper']}, T3={tier_counts['T3-video-graphics-ui']}, "
        f"T4={tier_counts['T4-compute-mps-desktop-frameworks'] + tier_counts['T4-other-desktop']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
