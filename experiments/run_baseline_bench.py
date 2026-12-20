#!/usr/bin/env python3
"""Deterministic L1-SIMULATED benchmark harness for Zero-Jitter VEX vertical slice.

Runs fixed-seed warmup + timed iterations over a seeded firmware call-graph fixture
and emits `results.json` and `raw_samples.csv` compatible with `agentops_core.deliverables`.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.models import CallEdge, CallGraph, EdgeKind, FunctionNode, HardwareTarget
from src.pipeline import PipelineConfig, ZeroJitterVexPipeline
from src.pruner import PruningConfig


def build_benchmark_graph() -> CallGraph:
    """Construct a deterministic 10-function firmware call graph with 6 seeded CVEs."""
    nodes = (
        FunctionNode(symbol="rtos_main", module="kernel", code_size_bytes=256, is_entry_point=True),
        FunctionNode(
            symbol="tls_handshake",
            module="tls",
            code_size_bytes=1024,
            is_indirect_target=True,
            cves=("CVE-2025-1111",),
            capabilities=("net_socket", "crypto"),
        ),
        FunctionNode(
            symbol="can_frame_parse",
            module="can",
            code_size_bytes=512,
            cves=("CVE-2025-1112",),
            capabilities=("can_rx",),
        ),
        FunctionNode(
            symbol="dma_direct_poke",
            module="hal",
            code_size_bytes=128,
            cves=("CVE-2025-3333",),
            requires_unsandboxable_privilege=True,
        ),
        FunctionNode(
            symbol="legacy_ftp_handler",
            module="ftp",
            code_size_bytes=2048,
            cves=("CVE-2024-2222",),
            capabilities=("net_socket",),
        ),
        FunctionNode(
            symbol="legacy_telnet_shell",
            module="telnet",
            code_size_bytes=1536,
            cves=("CVE-2024-2223",),
            capabilities=("net_socket",),
        ),
        FunctionNode(
            symbol="unused_xml_parser",
            module="xml",
            code_size_bytes=3072,
            cves=("CVE-2024-2224",),
        ),
        FunctionNode(
            symbol="debug_jtag_dump",
            module="diag",
            code_size_bytes=768,
            cves=("CVE-2024-2225",),
            requires_unsandboxable_privilege=True,
        ),
    )
    edges = (
        CallEdge(caller="rtos_main", callee="tls_handshake", kind=EdgeKind.DIRECT),
        CallEdge(caller="rtos_main", callee="can_frame_parse", kind=EdgeKind.DIRECT),
        CallEdge(caller="rtos_main", callee="dma_direct_poke", kind=EdgeKind.DIRECT),
        CallEdge(
            caller="rtos_main",
            callee="legacy_ftp_handler",
            kind=EdgeKind.DIRECT,
            guard_always_false=True,
        ),
    )
    return CallGraph(product_id="pkg:generic/ecu-rtos@3.4.0", nodes=nodes, edges=edges)


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Zero-Jitter VEX L1-SIMULATED benchmark")
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--csv", type=Path, required=True)
    args = parser.parse_args()

    graph = build_benchmark_graph()
    pipeline = ZeroJitterVexPipeline(
        PipelineConfig(
            target=HardwareTarget.ARM64,
            pruning=PruningConfig(strip_pruned_code=True),
        )
    )

    for _ in range(max(0, args.warmup)):
        pipeline.run(graph)

    samples_us: list[float] = []
    last_result = None
    for _ in range(max(1, args.iterations)):
        t0 = time.perf_counter_ns()
        last_result = pipeline.run(graph)
        dt_us = (time.perf_counter_ns() - t0) / 1000.0
        samples_us.append(dt_us)

    assert last_result is not None
    summary = last_result.summary_metrics()
    ordered = sorted(samples_us)
    total_cves = int(summary["vex_total_cves"])
    not_affected = int(summary["vex_not_affected"])
    affected = int(summary["vex_affected"])
    pruning_ratio_pct = round((not_affected / total_cves) * 100.0, 2) if total_cves else 0.0

    args.csv.parent.mkdir(parents=True, exist_ok=True)
    with args.csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["iteration", "arm", "pipeline_latency_us"])
        for idx, val in enumerate(samples_us, start=1):
            writer.writerow([idx, "treatment", f"{val:.4f}"])

    results = {
        "spec_id": "paper-zero-jitter-vex",
        "provenance_level": "L1-SIMULATED",
        "integrity_ok": bool(summary["attestation_valid"]),
        "seed": args.seed,
        "warmup_iterations": args.warmup,
        "sample_count": len(samples_us),
        "target_arch": summary["target"],
        "vex": {
            "total_cves": total_cves,
            "not_affected_cves": not_affected,
            "affected_cves": affected,
            "pruning_ratio_pct": pruning_ratio_pct,
        },
        "sandbox": {
            "domains": int(summary["sandbox_domains"]),
            "transition_jitter_cycles": int(summary["transition_jitter_cycles"]),
        },
        "latency_us": {
            "mean": round(statistics.fmean(ordered), 4),
            "p50": round(_quantile(ordered, 0.50), 4),
            "p95": round(_quantile(ordered, 0.95), 4),
            "p99": round(_quantile(ordered, 0.99), 4),
            "max": round(ordered[-1], 4),
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
