#!/usr/bin/env python3
"""Run Phase 1 real-library corpus evaluation (MbedTLS v3.5.2 + lwIP 2.1.3)."""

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
        description="Evaluate Zero-Jitter VEX on real MbedTLS v3.5.2 + lwIP 2.1.3 binaries."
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
        f"=== Phase 1 Real Corpus Evaluation ({report['platform']}/{report['machine']}) ==="
    )
    print(
        f"Profiles: {report['profile_count']} | Real NVD CVEs: {report['cve_count']} "
        f"| Total (profile, CVE) pairs: {agg['treatment']['total_pairs']}"
    )
    print(
        f"\n{'Profile':24s} {'GT':>3s} {'SBOM':>5s} {'SOTA':>5s} {'Treat':>5s} "
        f"{'Delta':>5s} {'FN':>3s} {'Base(KB)':>9s} {'Prun(KB)':>9s} {'SizeRed':>8s}"
    )
    print("-" * 86)
    for ev in report["profiles"]:
        gt_n = len(ev["ground_truth_affected"])
        sbom_n = len(ev["baseline_sbom"]["flagged_cves"])
        sota_n = len(ev["baseline_sota"]["flagged_cves"])
        treat_n = len(ev["treatment"]["flagged_cves"])
        delta_n = len(ev["newly_pruned_vs_sota"])
        fn_n = ev["treatment"]["fn_count"]
        print(
            f"{ev['profile_id']:24s} {gt_n:3d} {sbom_n:5d} {sota_n:5d} {treat_n:5d} "
            f"{delta_n:+5d} {fn_n:3d} {ev['baseline_bytes']/1024:9.1f} "
            f"{ev['pruned_bytes']/1024:9.1f} {ev['size_reduction_pct']:7.1f}%"
        )

    print("\n=== Aggregate Summary ===")
    for name in ("baseline_sbom", "baseline_sota", "treatment"):
        m = agg[name]
        print(
            f"  {name:14s}: flagged={m['flagged_alerts']:3d}/{m['total_pairs']} "
            f"| pruned={m['pruned_ratio']*100:5.1f}% "
            f"| FP={m['fp']:3d} (elim={m['fp_elimination_rate']*100:5.1f}%) "
            f"| FN={m['fn']} (fn_rate={m['fn_rate']*100:4.1f}%)"
        )
    print(
        f"  treatment vs baseline_sota: {agg['newly_pruned_vs_sota_total']} newly pruned CVEs "
        f"({agg['residual_fp_reduction_vs_sota_pct']:.1f}% fewer residual FPs), "
        f"mean size reduction={agg['mean_size_reduction_pct']:.1f}%, "
        f"total size reduction={agg['total_size_reduction_pct']:.1f}%"
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report to {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
