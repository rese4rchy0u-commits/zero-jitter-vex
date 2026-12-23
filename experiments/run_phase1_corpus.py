#!/usr/bin/env python3
"""Run Phase 1 + Phase 3 real-library 5-arm corpus evaluation (MbedTLS v3.5.2 + lwIP 2.1.3)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.corpus_analyzer import evaluate_corpus


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Zero-Jitter VEX 5-arm ablation on MbedTLS v3.5.2 + lwIP 2.1.3."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional JSON output path for machine-readable report.",
    )
    args = parser.parse_args()

    report = evaluate_corpus(REPO_ROOT)
    agg = report["aggregate"]

    print(
        f"=== Phase 1+3 Real Corpus 5-Arm Evaluation ({report['platform']}/{report['machine']}) ==="
    )
    print(
        f"Profiles: {report['profile_count']} | Real NVD CVEs: {report['cve_count']} "
        f"| Pairs: {agg['treatment']['total_pairs']} "
        f"(GT affected={report['ground_truth_affected_pairs']}, unaffected={report['ground_truth_unaffected_pairs']})"
    )
    print(
        f"\n{'Profile':24s} {'GT':>3s} {'SOTA':>5s} {'GC':>4s} {'LTO(FN)':>8s} "
        f"{'Spec':>5s} {'Base(KB)':>9s} {'Spec(KB)':>9s} {'SizeRed':>8s}"
    )
    print("-" * 86)
    for ev in report["profiles"]:
        gt_n = len(ev["ground_truth_affected"])
        sota_n = len(ev["baseline_sota"]["flagged_cves"])
        gc_n = len(ev["treatment"]["flagged_cves"])
        lto_n = len(ev["ablation_lto_naive_nm"]["flagged_cves"])
        lto_fn = ev["ablation_lto_naive_nm"]["fn_count"]
        spec_n = len(ev["treatment_specialized"]["flagged_cves"])
        print(
            f"{ev['profile_id']:24s} {gt_n:3d} {sota_n:5d} {gc_n:4d} "
            f"{lto_n:3d}({lto_fn:2d}) {spec_n:5d} {ev['baseline_bytes']/1024:9.1f} "
            f"{ev['specialized_bytes']/1024:9.1f} {ev['specialized_size_reduction_pct']:7.1f}%"
        )

    print("\n=== Aggregate 5-Arm Ablation Summary ===")
    for name in (
        "baseline_sbom",
        "baseline_sota",
        "treatment",
        "ablation_lto_naive_nm",
        "treatment_specialized",
    ):
        m = agg[name]
        print(
            f"  {name:22s}: flagged={m['flagged_alerts']:3d}/{m['total_pairs']} "
            f"| pruned={m['pruned_ratio']*100:5.1f}% "
            f"| FP={m['fp']:3d} (elim={m['fp_elimination_rate']*100:5.1f}%) "
            f"| FN={m['fn']:2d} (fn_rate={m['fn_rate']*100:4.1f}%)"
        )
    print(
        f"  treatment_specialized vs baseline_sota: "
        f"{agg['newly_pruned_specialized_vs_sota_total']} newly pruned CVEs "
        f"({agg['specialized_residual_fp_reduction_vs_sota_pct']:.1f}% fewer residual FPs), "
        f"total size reduction={agg['total_specialized_size_reduction_pct']:.1f}%"
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report to {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
