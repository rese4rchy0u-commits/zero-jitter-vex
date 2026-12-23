"""Phase 1 + Phase 3 real embedded corpus analyzer (MbedTLS v3.5.2 + lwIP 2.1.3).

Compares five progressive VEX / SCA regimes across 10 compiled C firmware profiles:
  1. baseline_sbom         : Package-level SBOM matching (flags all CVEs in linked libraries).
  2. baseline_sota         : Standard -O2 static archive (.a) link + nm symbol presence.
  3. treatment             : Compiler-in-the-loop -ffunction-sections -fdata-sections +
                             linker GC (--gc-sections / -dead_strip) + nm verification.
  4. ablation_lto_naive_nm : Whole-program -flto + post-link nm symbol scan (quantifies the
                             LTO Inlining Symbol-Erasure False-Negative Trap).
  5. treatment_specialized : Capability-driven compile-time profile specialization +
                             function-section GC (preserves pre-inlining symbol provenance
                             for 0.0% FN while eliminating monolithic dispatch FPs).

Works cleanly offline on both Linux ELF and macOS Mach-O binaries using stdlib only.
"""

from __future__ import annotations

import json
import platform
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MethodMetrics:
    flagged_cves: list[str]
    pruned_cves: list[str]
    tp_count: int
    fp_count: int
    tn_count: int
    fn_count: int
    pruned_ratio: float
    fn_rate: float
    fp_elimination_rate: float


@dataclass(frozen=True)
class ProfileEvaluation:
    profile_id: str
    role: str
    total_cves: int
    ground_truth_affected: list[str]
    baseline_bytes: int
    pruned_bytes: int
    lto_bytes: int
    specialized_bytes: int
    size_reduction_pct: float
    specialized_size_reduction_pct: float
    baseline_sbom: MethodMetrics
    baseline_sota: MethodMetrics
    treatment: MethodMetrics
    ablation_lto_naive_nm: MethodMetrics
    treatment_specialized: MethodMetrics
    newly_pruned_vs_sota: list[str]
    newly_pruned_specialized_vs_sota: list[str]
    residual_fps_treatment: list[str]
    residual_fps_specialized: list[str]
    lto_missed_fns: list[str]


def load_ground_truth(ground_truth_path: Path) -> dict[str, Any]:
    return json.loads(ground_truth_path.read_text(encoding="utf-8"))


def extract_defined_text_symbols(binary_path: Path) -> set[str]:
    """Return defined code symbols (T/t) normalized across ELF and Mach-O nm output."""
    if not binary_path.is_file():
        raise FileNotFoundError(f"Compiled binary not found: {binary_path}")

    proc = subprocess.run(
        ["nm", "-n", str(binary_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    is_darwin = platform.system() == "Darwin"
    symbols: set[str] = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        sym_type = parts[1]
        if sym_type not in ("T", "t"):
            continue
        name = parts[2]
        if is_darwin and name.startswith("_"):
            name = name[1:]
        symbols.add(name)
    return symbols


def _score_method(
    all_cve_ids: list[str],
    flagged: set[str],
    ground_truth_affected: set[str],
) -> MethodMetrics:
    total = len(all_cve_ids)
    flagged_list = [cid for cid in all_cve_ids if cid in flagged]
    pruned_list = [cid for cid in all_cve_ids if cid not in flagged]

    tp = len(flagged & ground_truth_affected)
    fp = len(flagged - ground_truth_affected)
    fn = len(ground_truth_affected - flagged)
    tn = total - tp - fp - fn

    pruned_ratio = (len(pruned_list) / total) if total else 0.0
    fn_rate = (fn / len(ground_truth_affected)) if ground_truth_affected else 0.0
    non_affected_total = total - len(ground_truth_affected)
    fp_elimination_rate = (tn / non_affected_total) if non_affected_total else 1.0

    return MethodMetrics(
        flagged_cves=flagged_list,
        pruned_cves=pruned_list,
        tp_count=tp,
        fp_count=fp,
        tn_count=tn,
        fn_count=fn,
        pruned_ratio=round(pruned_ratio, 6),
        fn_rate=round(fn_rate, 6),
        fp_elimination_rate=round(fp_elimination_rate, 6),
    )


def _match_cves(cves: list[dict[str, Any]], syms: set[str]) -> set[str]:
    return {
        str(c["cve_id"])
        for c in cves
        if any(sym in syms for sym in c["tracked_symbols"])
    }


def evaluate_profile(
    profile_entry: dict[str, Any],
    cves: list[dict[str, Any]],
    bin_dir: Path,
) -> ProfileEvaluation:
    profile_id = str(profile_entry["id"])
    role = str(profile_entry["role"])
    baseline_bin = bin_dir / f"{profile_id}_baseline"
    pruned_bin = bin_dir / f"{profile_id}_pruned"
    lto_bin = bin_dir / f"{profile_id}_lto"
    spec_bin = bin_dir / f"{profile_id}_specialized"

    baseline_syms = extract_defined_text_symbols(baseline_bin)
    pruned_syms = extract_defined_text_symbols(pruned_bin)
    lto_syms = extract_defined_text_symbols(lto_bin)
    spec_syms = extract_defined_text_symbols(spec_bin)

    all_cve_ids = [str(c["cve_id"]) for c in cves]
    gt_affected = {
        str(c["cve_id"])
        for c in cves
        if profile_id in c.get("affected_profiles", [])
    }

    sbom_flagged = set(all_cve_ids)
    sota_flagged = _match_cves(cves, baseline_syms)
    treatment_flagged = _match_cves(cves, pruned_syms)
    lto_flagged = _match_cves(cves, lto_syms)
    spec_flagged = _match_cves(cves, spec_syms)

    baseline_bytes = baseline_bin.stat().st_size
    pruned_bytes = pruned_bin.stat().st_size
    lto_bytes = lto_bin.stat().st_size
    spec_bytes = spec_bin.stat().st_size

    size_reduction_pct = (
        round((1.0 - (pruned_bytes / baseline_bytes)) * 100.0, 2)
        if baseline_bytes > 0
        else 0.0
    )
    spec_size_reduction_pct = (
        round((1.0 - (spec_bytes / baseline_bytes)) * 100.0, 2)
        if baseline_bytes > 0
        else 0.0
    )

    m_sbom = _score_method(all_cve_ids, sbom_flagged, gt_affected)
    m_sota = _score_method(all_cve_ids, sota_flagged, gt_affected)
    m_treat = _score_method(all_cve_ids, treatment_flagged, gt_affected)
    m_lto = _score_method(all_cve_ids, lto_flagged, gt_affected)
    m_spec = _score_method(all_cve_ids, spec_flagged, gt_affected)

    newly_pruned = [
        cid for cid in all_cve_ids if cid in sota_flagged and cid not in treatment_flagged
    ]
    newly_pruned_spec = [
        cid for cid in all_cve_ids if cid in sota_flagged and cid not in spec_flagged
    ]
    residual_fps = [
        cid for cid in all_cve_ids if cid in treatment_flagged and cid not in gt_affected
    ]
    residual_fps_spec = [
        cid for cid in all_cve_ids if cid in spec_flagged and cid not in gt_affected
    ]
    lto_missed = [
        cid for cid in all_cve_ids if cid in gt_affected and cid not in lto_flagged
    ]

    return ProfileEvaluation(
        profile_id=profile_id,
        role=role,
        total_cves=len(all_cve_ids),
        ground_truth_affected=[cid for cid in all_cve_ids if cid in gt_affected],
        baseline_bytes=baseline_bytes,
        pruned_bytes=pruned_bytes,
        lto_bytes=lto_bytes,
        specialized_bytes=spec_bytes,
        size_reduction_pct=size_reduction_pct,
        specialized_size_reduction_pct=spec_size_reduction_pct,
        baseline_sbom=m_sbom,
        baseline_sota=m_sota,
        treatment=m_treat,
        ablation_lto_naive_nm=m_lto,
        treatment_specialized=m_spec,
        newly_pruned_vs_sota=newly_pruned,
        newly_pruned_specialized_vs_sota=newly_pruned_spec,
        residual_fps_treatment=residual_fps,
        residual_fps_specialized=residual_fps_spec,
        lto_missed_fns=lto_missed,
    )


def evaluate_corpus(repo_root: Path) -> dict[str, Any]:
    gt_path = repo_root / "corpus" / "cve_ground_truth.json"
    bin_dir = repo_root / "build" / "corpus" / "bin"
    gt = load_ground_truth(gt_path)

    cves = gt["cves"]
    profiles = gt["profiles"]
    evaluations = [evaluate_profile(p, cves, bin_dir) for p in profiles]

    total_pairs = sum(ev.total_cves for ev in evaluations)
    total_gt_affected = sum(len(ev.ground_truth_affected) for ev in evaluations)
    total_gt_unaffected = total_pairs - total_gt_affected

    def _agg(attr: str) -> dict[str, Any]:
        tp = sum(getattr(ev, attr).tp_count for ev in evaluations)
        fp = sum(getattr(ev, attr).fp_count for ev in evaluations)
        tn = sum(getattr(ev, attr).tn_count for ev in evaluations)
        fn = sum(getattr(ev, attr).fn_count for ev in evaluations)
        flagged = tp + fp
        pruned = tn + fn
        return {
            "total_pairs": total_pairs,
            "flagged_alerts": flagged,
            "pruned_alerts": pruned,
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "pruned_ratio": round(pruned / total_pairs, 6) if total_pairs else 0.0,
            "fn_rate": round(fn / total_gt_affected, 6) if total_gt_affected else 0.0,
            "fp_elimination_rate": (
                round(tn / total_gt_unaffected, 6) if total_gt_unaffected else 1.0
            ),
        }

    sbom_agg = _agg("baseline_sbom")
    sota_agg = _agg("baseline_sota")
    treat_agg = _agg("treatment")
    lto_agg = _agg("ablation_lto_naive_nm")
    spec_agg = _agg("treatment_specialized")

    total_base_bytes = sum(ev.baseline_bytes for ev in evaluations)
    total_pruned_bytes = sum(ev.pruned_bytes for ev in evaluations)
    total_lto_bytes = sum(ev.lto_bytes for ev in evaluations)
    total_spec_bytes = sum(ev.specialized_bytes for ev in evaluations)

    sota_fp = sota_agg["fp"]
    treat_fp = treat_agg["fp"]
    spec_fp = spec_agg["fp"]

    residual_fp_reduction_pct = (
        round(((sota_fp - treat_fp) / sota_fp) * 100.0, 2) if sota_fp > 0 else 0.0
    )
    spec_residual_fp_reduction_pct = (
        round(((sota_fp - spec_fp) / sota_fp) * 100.0, 2) if sota_fp > 0 else 0.0
    )

    return {
        "corpus_name": gt["corpus_name"],
        "platform": platform.system(),
        "machine": platform.machine(),
        "libraries": gt["libraries"],
        "profile_count": len(evaluations),
        "cve_count": len(cves),
        "ground_truth_affected_pairs": total_gt_affected,
        "ground_truth_unaffected_pairs": total_gt_unaffected,
        "aggregate": {
            "baseline_sbom": sbom_agg,
            "baseline_sota": sota_agg,
            "treatment": treat_agg,
            "ablation_lto_naive_nm": lto_agg,
            "treatment_specialized": spec_agg,
            "newly_pruned_vs_sota_total": sum(
                len(ev.newly_pruned_vs_sota) for ev in evaluations
            ),
            "newly_pruned_specialized_vs_sota_total": sum(
                len(ev.newly_pruned_specialized_vs_sota) for ev in evaluations
            ),
            "residual_fp_reduction_vs_sota_pct": residual_fp_reduction_pct,
            "specialized_residual_fp_reduction_vs_sota_pct": spec_residual_fp_reduction_pct,
            "total_baseline_bytes": total_base_bytes,
            "total_pruned_bytes": total_pruned_bytes,
            "total_lto_bytes": total_lto_bytes,
            "total_specialized_bytes": total_spec_bytes,
            "total_size_reduction_pct": (
                round((1.0 - (total_pruned_bytes / total_base_bytes)) * 100.0, 2)
                if total_base_bytes
                else 0.0
            ),
            "total_specialized_size_reduction_pct": (
                round((1.0 - (total_spec_bytes / total_base_bytes)) * 100.0, 2)
                if total_base_bytes
                else 0.0
            ),
            "mean_size_reduction_pct": round(
                sum(ev.size_reduction_pct for ev in evaluations) / len(evaluations), 2
            ),
            "mean_specialized_size_reduction_pct": round(
                sum(ev.specialized_size_reduction_pct for ev in evaluations)
                / len(evaluations),
                2,
            ),
        },
        "profiles": [asdict(ev) for ev in evaluations],
    }
