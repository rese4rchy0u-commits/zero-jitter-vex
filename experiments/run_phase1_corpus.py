#!/usr/bin/env python3
"""Run Phase 1 + Phase 3 real-library 6-arm corpus evaluation (MbedTLS v3.5.2 + lwIP 2.1.3).

Supports both native host binaries (`--target host`) and cross-compiled 32-bit
ARM Cortex-M33 Thumb-2 ELF binaries (`--target arm-cm33`), as well as displaying
a previously captured JSON report (`--from-json`).
"""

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
        description="Evaluate Zero-Jitter VEX 6-arm ablation on MbedTLS v3.5.2 + lwIP 2.1.3."
    )
    parser.add_argument(
        "--target",
        choices=("host", "arm-cm33"),
        default="host",
        help="Binary corpus target to evaluate (default: host).",
    )
    parser.add_argument(
        "--from-json",
        type=Path,
        default=None,
        help="Load and display a precomputed corpus JSON report instead of re-scanning.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional JSON output path for machine-readable report.",
    )
    args = parser.parse_args()

    if args.from_json is not None:
        report = json.loads(args.from_json.read_text(encoding="utf-8"))
    else:
        report = evaluate_corpus(REPO_ROOT, target=args.target)
    agg = report["aggregate"]

    print(
        f"=== Phase 1+3 Real Corpus 6-Arm Evaluation ({report.get('target', 'host')} / {report['platform']}) ==="
    )
    print(
        f"Profiles: {report['profile_count']} | Real NVD CVEs: {report['cve_count']} "
        f"| Pairs: {agg['treatment']['total_pairs']} "
        f"(GT affected={report['ground_truth_affected_pairs']}, unaffected={report['ground_truth_unaffected_pairs']})"
        f" | Manifest directives: {report.get('manifest_directive_loc', 0)}"
    )
    print(
        f"\n{'Profile':24s} {'GT':>3s} {'SOTA':>4s} {'GC':>3s} {'LTO(FN)':>7s} "
        f"{'Spec':>4s} {'SpLTO':>5s} {'BaseFl':>7s} {'SpLTOFl':>8s} {'FlRed':>7s}"
    )
    print("-" * 88)
    for ev in report["profiles"]:
        gt_n = len(ev["ground_truth_affected"])
        sota_n = len(ev["baseline_sota"]["flagged_cves"])
        gc_n = len(ev["treatment"]["flagged_cves"])
        lto_n = len(ev["ablation_lto_naive_nm"]["flagged_cves"])
        lto_fn = ev["ablation_lto_naive_nm"]["fn_count"]
        spec_n = len(ev["treatment_specialized"]["flagged_cves"])
        splto_n = len(ev["treatment_specialized_lto_dwarf"]["flagged_cves"])
        base_fl = ev.get("baseline_flash_bytes", ev["baseline_bytes"]) / 1024.0
        splto_fl = ev.get("specialized_lto_flash_bytes", ev["specialized_lto_bytes"]) / 1024.0
        fl_red = ev.get("specialized_lto_flash_reduction_pct", ev["specialized_size_reduction_pct"])
        print(
            f"{ev['profile_id']:24s} {gt_n:3d} {sota_n:4d} {gc_n:3d} "
            f"{lto_n:2d}({lto_fn:2d}) {spec_n:4d} {splto_n:5d} "
            f"{base_fl:6.1f}K {splto_fl:7.1f}K {fl_red:6.1f}%"
        )

    print("\n=== Aggregate 6-Arm Ablation Summary ===")
    for name in (
        "baseline_sbom",
        "baseline_sota",
        "treatment",
        "ablation_lto_naive_nm",
        "treatment_specialized",
        "treatment_specialized_lto_dwarf",
    ):
        m = agg[name]
        print(
            f"  {name:32s}: flagged={m['flagged_alerts']:3d}/{m['total_pairs']} "
            f"| pruned={m['pruned_ratio']*100:5.1f}% "
            f"| FP={m['fp']:3d} (elim={m['fp_elimination_rate']*100:5.1f}%) "
            f"| FN={m['fn']:2d} (fn_rate={m['fn_rate']*100:4.1f}%)"
        )
    print(
        f"  treatment_specialized_lto_dwarf vs baseline_sota: "
        f"{agg['newly_pruned_specialized_vs_sota_total']} newly pruned CVEs "
        f"({agg['speclto_dwarf_residual_fp_reduction_vs_sota_pct']:.1f}% fewer residual FPs), "
        f"Flash reduction={agg['total_speclto_flash_reduction_pct']:.1f}%, "
        f"SRAM reduction={agg['total_speclto_sram_reduction_pct']:.1f}%, "
        f"DWARF recovered inlined symbols={agg['dwarf_recovered_symbol_instances']}"
    )

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report to {args.out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
