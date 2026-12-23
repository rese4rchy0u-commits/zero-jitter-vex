#!/usr/bin/env python3
"""Generate publication-grade vector PDF figures for the Zero-Jitter VEX IEEEtran paper.

Reads strictly from verified 32-bit ARM Cortex-M33 ELF 6-arm corpus JSON,
Phase 2 QEMU L2-QEMU-ICOUNT, and Phase 4 physical silicon L3-STM32U585-M33-PMU JSON.
Zero hardcoded results.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.qemu_jitter import run_qemu_jitter_benchmark

# IEEE double-column typography & colorblind-safe Okabe-Ito palette
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "font.size": 8.5,
    "axes.titlesize": 9.0,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 7.3,
    "ytick.labelsize": 7.5,
    "legend.fontsize": 6.9,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
    "axes.spines.top": False,
    "axes.spines.right": False,
})

C_BLUE = "#0072B2"
C_ORANGE = "#E69F00"
C_GREEN = "#009E73"
C_RED = "#D55E00"
C_PURPLE = "#CC79A7"
C_SKY = "#56B4E9"
C_GRAY = "#6C757D"


def make_fig1_ablation_and_size(corpus: dict, out_path: Path) -> None:
    agg = corpus["aggregate"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.15, 2.8), gridspec_kw={"width_ratios": [1.18, 1.08]})

    arms = [
        ("SBOM\n(Pkg)", agg["baseline_sbom"]),
        ("SOTA\n(.a+nm)", agg["baseline_sota"]),
        ("Sect.\nGC", agg["treatment"]),
        ("LTO+nm\n(Unsound)", agg["ablation_lto_naive_nm"]),
        ("Spec\n+GC", agg["treatment_specialized"]),
        ("ZJ-VEX\nLTO+DWARF", agg["treatment_specialized_lto_dwarf"]),
    ]
    labels = [a[0] for a in arms]
    fps = [a[1]["fp"] for a in arms]
    fns = [a[1]["fn"] for a in arms]
    x = np.arange(len(labels))
    w = 0.38

    b1 = ax1.bar(x - w / 2, fps, w, label="False Positives (FP)", color=C_BLUE, edgecolor="black", linewidth=0.5)
    b2 = ax1.bar(x + w / 2, fns, w, label="False Negatives (FN)", color=C_RED, edgecolor="black", linewidth=0.5, hatch="///")

    ax1.set_yscale("symlog", linthresh=5)
    ax1.set_ylabel("CVE Alert Count (symlog)")
    ax1.set_title("(a) 6-Arm Ablation: LTO Trap vs. DWARF Recovery")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=6.6)
    ax1.set_ylim(0, 340)
    ax1.grid(axis="y", linestyle=":", alpha=0.5)
    ax1.legend(loc="upper right", frameon=True, framealpha=0.92)

    for rect, val in zip(b1, fps):
        ax1.text(rect.get_x() + rect.get_width() / 2, val + (10 if val > 30 else 0.7), str(val), ha="center", va="bottom", fontsize=6.8, fontweight="bold")
    for rect, val in zip(b2, fns):
        if val > 0:
            ax1.text(rect.get_x() + rect.get_width() / 2, val + 1.2, f"{val} FN!", ha="center", va="bottom", fontsize=6.8, fontweight="bold", color=C_RED)

    # Panel (b): Per-profile 32-bit ARM Cortex-M33 ELF Flash footprint (KB)
    profs = corpus["profiles"]
    plabels = [f"p{i}" for i in range(len(profs))]
    base_kb = [p["baseline_flash_bytes"] / 1024.0 for p in profs]
    gc_kb = [p["pruned_flash_bytes"] / 1024.0 for p in profs]
    splto_kb = [p["specialized_lto_flash_bytes"] / 1024.0 for p in profs]
    xp = np.arange(len(plabels))
    wp = 0.27

    ax2.bar(xp - wp, base_kb, wp, label="SOTA (-O2 .a)", color=C_GRAY, edgecolor="black", linewidth=0.4)
    ax2.bar(xp, gc_kb, wp, label="Section-GC", color=C_SKY, edgecolor="black", linewidth=0.4)
    ax2.bar(xp + wp, splto_kb, wp, label="ZJ-VEX Spec+LTO+DWARF", color=C_GREEN, edgecolor="black", linewidth=0.4)

    ax2.set_ylabel("ARM Cortex-M33 ELF Flash (KB)")
    ax2.set_title("(b) Per-Profile Cortex-M33 Flash Footprint")
    ax2.set_xticks(xp)
    ax2.set_xticklabels(plabels)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92)

    fig.tight_layout(pad=0.8)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, format="pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig2_jitter_scaling(qemu: dict, l3: dict, out_path: Path) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.15, 2.75))

    d_vals = [4, 16, 32, 64]
    arm_keys = [
        "baseline_sw_policy_d4",
        "baseline_sw_policy_d16",
        "baseline_sw_policy",
        "baseline_sw_policy_d64",
    ]

    q_sw_jit = [qemu["arms"][k]["jitter_insns"] for k in arm_keys]
    q_mpu_jit = [qemu["arms"]["treatment_mpu_sha256"]["jitter_insns"]] * len(d_vals)

    warm = l3["regimes"]["icache_warm_4ws"]
    l3_sw_jit = [warm[k]["jitter_cycles"] for k in arm_keys]
    l3_bitmask_jit = [warm["baseline_sw_o1_bitmask"]["jitter_cycles"]] * len(d_vals)
    l3_mpu_jit = [warm["treatment_mpu_sha256"]["jitter_cycles"]] * len(d_vals)

    ax1.plot(d_vals, q_sw_jit, "o--", color=C_RED, linewidth=1.5, markersize=4.8, label="O(D) SW ACL (QEMU M3, ~insns)")
    ax1.plot(d_vals, l3_sw_jit, "s-", color=C_ORANGE, linewidth=1.6, markersize=4.8, label="O(D) SW ACL (STM32U585, cyc)")
    ax1.plot(d_vals, l3_bitmask_jit, "v:", color=C_PURPLE, linewidth=1.4, markersize=4.5, label="O(1) SW Bitmask (STM32U585, no HW iso.)")
    ax1.plot(d_vals, q_mpu_jit, "^--", color=C_BLUE, linewidth=1.5, markersize=5.0, label="ZJ-VEX MPU (QEMU M3, ~insns)")
    ax1.plot(d_vals, l3_mpu_jit, "D-", color=C_GREEN, linewidth=1.6, markersize=4.8, label="ZJ-VEX MPU (STM32U585, cyc)")

    ax1.set_xlabel("Capability Policy Table Size (D entries)")
    ax1.set_ylabel("Observed Latency Jitter (max - min)")
    ax1.set_title("(a) O(D) SW ACL vs. O(1) Bitmask & HW MPU")
    ax1.set_xticks(d_vals)
    ax1.grid(True, linestyle=":", alpha=0.5)
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.1)

    # Panel (b): Multi-workload isolation overhead % (Crypto vs Short-Lived Stage-1 Parsers)
    q_ovhds = [
        qemu["arms"]["baseline_sw_o1_bitmask"]["overhead_vs_direct_pct"],
        qemu["arms"]["treatment_mpu_sha256"]["overhead_vs_direct_pct"],
        qemu["arms"]["treatment_mpu_asn1"]["overhead_vs_direct_pct"],
        qemu["arms"]["treatment_mpu_dns"]["overhead_vs_direct_pct"],
    ]
    l3_ovhds = [
        warm["baseline_sw_o1_bitmask"]["overhead_vs_direct_pct"],
        warm["treatment_mpu_sha256"]["overhead_vs_direct_pct"],
        warm["treatment_mpu_asn1"]["overhead_vs_direct_pct"],
        warm["treatment_mpu_dns"]["overhead_vs_direct_pct"],
    ]
    cat_labels = ["O(1) SW\nBitmask\n(SHA-256)", "ZJ-VEX\nMPU\n(SHA-256)", "ZJ-VEX\nMPU\n(ASN.1 64B)", "ZJ-VEX\nMPU\n(DNS 64B)"]
    xc = np.arange(len(cat_labels))
    wc = 0.36

    b_q = ax2.bar(xc - wc / 2, q_ovhds, wc, label="L2 QEMU Cortex-M3", color=C_SKY, edgecolor="black", linewidth=0.5)
    b_l3 = ax2.bar(xc + wc / 2, l3_ovhds, wc, label="L3 STM32U585 M33 (Warm)", color=C_GREEN, edgecolor="black", linewidth=0.5)

    for rect, val in zip(b_q, q_ovhds):
        ax2.text(rect.get_x() + rect.get_width() / 2, val + 1.2, f"{val:.1f}%", ha="center", va="bottom", fontsize=6.4, fontweight="bold")
    for rect, val in zip(b_l3, l3_ovhds):
        ax2.text(rect.get_x() + rect.get_width() / 2, val + 1.2, f"{val:.1f}%", ha="center", va="bottom", fontsize=6.4, fontweight="bold")

    ax2.set_ylabel("Mean Isolation Overhead vs. Direct (%)")
    ax2.set_title("(b) Overhead: Crypto Kernel vs. Stage-1 Parsers")
    ax2.set_xticks(xc)
    ax2.set_xticklabels(cat_labels, fontsize=6.8)
    ax2.set_ylim(0, max(max(q_ovhds), max(l3_ovhds)) * 1.24)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.6)

    fig.tight_layout(pad=0.8)
    fig.savefig(out_path, format="pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig3_silicon_microarch(l3: dict, out_path: Path) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.15, 2.7))

    regimes = [
        ("Warm 2-Way\nICACHE (4 WS)", "icache_warm_4ws", True),
        ("Cold Flush\nICACHE (4 WS)", "icache_cold_flush_4ws", True),
        ("Uncached\nFlash (4 WS)", "icache_off_4ws", False),
    ]
    rlabels = [r[0] for r in regimes]
    x = np.arange(len(rlabels))
    w = 0.21

    dir_p50 = [l3["regimes"][k]["baseline_direct"]["p50_cycles"] for _, k, _ in regimes]
    bit_p50 = [l3["regimes"][k]["baseline_sw_o1_bitmask"]["p50_cycles"] for _, k, _ in regimes]
    sw_p50 = [l3["regimes"][k]["baseline_sw_policy"]["p50_cycles"] for _, k, _ in regimes]
    mpu_p50 = [l3["regimes"][k]["treatment_mpu_sha256"]["p50_cycles"] for _, k, _ in regimes]

    dir_err = [l3["regimes"][k]["baseline_direct"]["jitter_cycles"] for _, k, _ in regimes]
    bit_err = [l3["regimes"][k]["baseline_sw_o1_bitmask"]["jitter_cycles"] for _, k, _ in regimes]
    sw_err = [l3["regimes"][k]["baseline_sw_policy"]["jitter_cycles"] for _, k, _ in regimes]
    mpu_err = [l3["regimes"][k]["treatment_mpu_sha256"]["jitter_cycles"] for _, k, _ in regimes]

    ax1.bar(x - 1.5 * w, dir_p50, w, yerr=dir_err, capsize=2.0, label="Direct SHA-256", color=C_GRAY, edgecolor="black", linewidth=0.45)
    ax1.bar(x - 0.5 * w, bit_p50, w, yerr=bit_err, capsize=2.0, label="O(1) SW Bitmask", color=C_PURPLE, edgecolor="black", linewidth=0.45)
    ax1.bar(x + 0.5 * w, sw_p50, w, yerr=sw_err, capsize=2.0, label="O(D) SW ACL (D=32)", color=C_ORANGE, edgecolor="black", linewidth=0.45)
    ax1.bar(x + 1.5 * w, mpu_p50, w, yerr=mpu_err, capsize=2.0, label="ZJ-VEX MPU+SHA-256", color=C_GREEN, edgecolor="black", linewidth=0.45)

    for i in range(len(regimes)):
        ax1.text(x[i] + 1.5 * w, mpu_p50[i] + mpu_err[i] + 450, f"{mpu_p50[i]:,}", ha="center", va="bottom", fontsize=6.3, fontweight="bold")

    ax1.set_ylabel("Physical DWT->CYCCNT (CPU cycles)")
    ax1.set_title("(a) End-to-End Silicon Cycles Across ICACHE Regimes")
    ax1.set_xticks(x)
    ax1.set_xticklabels(rlabels)
    ax1.set_ylim(0, max(max(sw_p50), max(mpu_p50)) * 1.24)
    ax1.grid(axis="y", linestyle=":", alpha=0.5)
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=6.3)

    # Panel (b): Pure ARMv8-M PMSAv8 hardened MPU gate cycles + jitter across regimes
    gate_p50 = [l3["regimes"][k]["treatment_mpu_gate_only"]["p50_cycles"] for _, k, _ in regimes]
    gate_jit = [l3["regimes"][k]["treatment_mpu_gate_only"]["jitter_cycles"] for _, k, _ in regimes]
    gate_miss = [l3["regimes"][k]["treatment_mpu_gate_only"]["icache_misses"] for _, k, _ in regimes]

    bars = ax2.bar(x, gate_p50, 0.48, yerr=gate_jit, capsize=3.5, color=[C_GREEN, C_BLUE, C_PURPLE], edgecolor="black", linewidth=0.6)
    for rect, p50, jit, miss, (_, _, ic_enabled) in zip(bars, gate_p50, gate_jit, gate_miss, regimes):
        miss_str = f"{miss:,}" if ic_enabled else "n/a"
        ax2.text(
            rect.get_x() + rect.get_width() / 2,
            p50 + jit + 10,
            f"{p50} cyc\n(jit={jit}, miss={miss_str})",
            ha="center",
            va="bottom",
            fontsize=6.5,
            fontweight="bold",
        )

    ax2.set_ylabel("Hardened MPU+SVC Gate Cycles (DWT->CYCCNT)")
    ax2.set_title("(b) STM32U585 PMSAv8 Hardened Gate Cost")
    ax2.set_xticks(x)
    ax2.set_xticklabels(rlabels)
    ax2.set_ylim(0, max(gate_p50) * 1.38)
    ax2.grid(axis="y", linestyle=":", alpha=0.5)

    fig.tight_layout(pad=0.8)
    fig.savefig(out_path, format="pdf", bbox_inches="tight")
    plt.close(fig)


def make_fig4_cve_matrix(corpus: dict, out_path: Path) -> None:
    gt = json.loads((REPO_ROOT / "corpus" / "cve_ground_truth.json").read_text(encoding="utf-8"))
    cves = [c["cve_id"] for c in gt["cves"]]
    profs = corpus["profiles"]

    # State encoding per (profile, cve):
    # 0 = Pruned by SOTA (.a) [light gray]
    # 1 = Pruned by Section-GC [sky blue]
    # 2 = Pruned by ZJ-VEX Cap-Spec [green]
    # 3 = Residual FP in ZJ-VEX Spec+LTO+DWARF [orange]
    # 4 = True Positive (Retained by all sound arms + LTO) [navy]
    # 5 = True Positive MISSED by LTO+nm, RECOVERED by DWARF [red]
    mat = np.zeros((len(profs), len(cves)), dtype=int)
    for i, ev in enumerate(profs):
        gt_aff = set(ev["ground_truth_affected"])
        sota_fl = set(ev["baseline_sota"]["flagged_cves"])
        gc_fl = set(ev["treatment"]["flagged_cves"])
        splto_fl = set(ev["treatment_specialized_lto_dwarf"]["flagged_cves"])
        lto_missed = set(ev["lto_missed_fns"])

        for j, cid in enumerate(cves):
            if cid in gt_aff:
                mat[i, j] = 5 if cid in lto_missed else 4
            elif cid in splto_fl:
                mat[i, j] = 3
            elif cid in gc_fl:
                mat[i, j] = 2
            elif cid in sota_fl:
                mat[i, j] = 1
            else:
                mat[i, j] = 0

    counts = {k: int(np.sum(mat == k)) for k in range(6)}

    cmap = matplotlib.colors.ListedColormap([
        "#E9ECEF",  # 0: pruned by SOTA .a
        C_SKY,      # 1: pruned by Section-GC
        C_GREEN,    # 2: pruned by ZJ-VEX Spec
        C_ORANGE,   # 3: residual FP
        C_BLUE,     # 4: TP (caught by all)
        C_RED,      # 5: TP missed by naive LTO+nm (recovered by DWARF)
    ])

    fig, ax = plt.subplots(figsize=(7.15, 3.35))
    ax.imshow(mat, aspect="auto", cmap=cmap, vmin=0, vmax=5)

    ax.set_yticks(np.arange(len(profs)))
    ax.set_yticklabels([p["profile_id"] for p in profs], fontsize=6.8)
    ax.set_xticks(np.arange(len(cves)))
    ax.set_xticklabels([c.replace("CVE-", "") for c in cves], rotation=48, ha="right", fontsize=6.5)
    ax.set_xlabel("Audited NVD CVEs (MbedTLS v3.5.2 [cols 1–12] | lwIP 2.1.3 [cols 13–19])", labelpad=5)
    ax.set_title("Per-Profile ARM Cortex-M33 CVE Classification Matrix (190 Profile–CVE Pairs)", pad=34)

    # Subtle white gridlines between cells
    ax.set_xticks(np.arange(-0.5, len(cves), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(profs), 1), minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=0.8)
    ax.tick_params(which="minor", bottom=False, left=False)
    ax.axvline(11.5, color="black", linewidth=1.4)

    # Place legend cleanly ABOVE the matrix (between title and heatmap) so it NEVER collides with x-axis labels
    legend_items = [
        mpatches.Patch(color="#E9ECEF", label=f"Pruned by SOTA .a ({counts[0]})"),
        mpatches.Patch(color=C_SKY, label=f"Pruned by Sect-GC (+{counts[1]})"),
        mpatches.Patch(color=C_GREEN, label=f"Pruned by Cap-Spec (+{counts[2]})"),
        mpatches.Patch(color=C_ORANGE, label=f"Residual FP ({counts[3]})"),
        mpatches.Patch(color=C_BLUE, label=f"TP Retained ({counts[4]})"),
        mpatches.Patch(color=C_RED, label=f"LTO+nm FN / DWARF Rec. ({counts[5]})"),
    ]
    ax.legend(
        handles=legend_items,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=3,
        frameon=True,
        framealpha=0.95,
        fontsize=6.6,
        columnspacing=1.0,
        handlelength=1.2,
    )

    fig.tight_layout(pad=0.6)
    fig.savefig(out_path, format="pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> int:
    arm_path = REPO_ROOT / "experiments" / "arm_cm33_corpus_results.json"
    if not arm_path.is_file():
        raise FileNotFoundError(f"Missing ARM Cortex-M33 ELF corpus results: {arm_path}")
    l3_path = REPO_ROOT / "experiments" / "l3_unoq_m33_results.json"
    if not l3_path.is_file():
        raise FileNotFoundError(f"Missing L3 silicon results: {l3_path}")

    corpus = json.loads(arm_path.read_text(encoding="utf-8"))
    qemu = run_qemu_jitter_benchmark(REPO_ROOT, rebuild=False)
    l3 = json.loads(l3_path.read_text(encoding="utf-8"))

    fig_dir = REPO_ROOT / "paper" / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    make_fig1_ablation_and_size(corpus, fig_dir / "fig1_corpus_ablation.pdf")
    make_fig2_jitter_scaling(qemu, l3, fig_dir / "fig2_jitter_scaling.pdf")
    make_fig3_silicon_microarch(l3, fig_dir / "fig3_silicon_microarch.pdf")
    make_fig4_cve_matrix(corpus, fig_dir / "fig4_cve_matrix.pdf")

    print(f"Generated 4 vector PDF figures in {fig_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
