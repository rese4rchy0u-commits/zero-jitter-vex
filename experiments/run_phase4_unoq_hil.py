#!/usr/bin/env python3
"""Run Phase 4 physical silicon HIL benchmark on Arduino Uno Q (STM32U585 Cortex-M33)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.stm32u585_hil import (
    parse_mailbox_bytes,
    run_stm32u585_hil_capture,
    save_l3_report,
)


def print_report(report: dict) -> None:
    hw = report["hardware"]
    chk = report["checks"]
    print(f"=== Phase 4 Physical Silicon HIL ({report['provenance_level']}) ===")
    print(
        f"Board: {report['board']}\n"
        f"CPUID: {hw['cpuid']} | MPU: {hw['mpu_architecture']} ({hw['mpu_dregions']} regions) "
        f"| Flash WS: {hw['flash_wait_states']} (ACR={hw['flash_acr']}) | ICACHE_CR: {hw['icache_cr_warm']}"
    )
    print(
        f"Checks: digest_ok={chk['digest_ok']} | svc_count={chk['svc_count']} "
        f"| memmanage_traps={chk['memmanage_count']}"
    )

    for rname, arms in report["regimes"].items():
        print(f"\n--- Regime: {rname} ---")
        print(
            f"{'Arm':25s} {'Min':>7s} {'P50':>7s} {'P99':>7s} {'Max':>7s} "
            f"{'Jitter':>7s} {'Ovhd%':>7s} {'IC_Hits':>9s} {'IC_Miss':>8s} {'Hit%':>6s}"
        )
        print("-" * 102)
        for aname, st in arms.items():
            ovhd = (
                f"{st['overhead_vs_direct_pct']:+6.2f}%"
                if st["overhead_vs_direct_pct"] is not None
                else "   n/a "
            )
            print(
                f"{aname:25s} {st['min_cycles']:7d} {st['p50_cycles']:7d} "
                f"{st['p99_cycles']:7d} {st['max_cycles']:7d} {st['jitter_cycles']:7d} "
                f"{ovhd:>7s} {st['icache_hits']:9d} {st['icache_misses']:8d} "
                f"{st['icache_hit_rate_pct']:5.1f}%"
            )

    print("\n=== Hardware ARMv8-M PMSAv8 MemManage Probes ===")
    for p in report["probes"]:
        extra = f" mmfar={p['mmfar']}" if p.get("mmfar") else ""
        if p.get("secret_intact") is not None:
            extra += f" secret_intact={p['secret_intact']}"
        print(f"  {p['name']:24s}: trapped={p['trapped']} cfsr={p['cfsr']}{extra}")

    s = report["summary"]
    print(
        f"\nSummary (Warm 2-way ICACHE, 4 WS): MPU gate={s['warm_mpu_gate_p50_cycles']} cyc "
        f"(jitter={s['warm_mpu_gate_jitter_cycles']}), MPU+SHA256={s['warm_mpu_sha256_p50_cycles']} cyc "
        f"({s['warm_mpu_sha256_overhead_pct']:+.2f}%, jitter={s['warm_mpu_sha256_jitter_cycles']} cyc; "
        f"{s['warm_jitter_elimination_vs_sw_d32_pct']:.1f}% jitter elimination vs SW D=32)."
    )
    print(
        f"Microarchitectural bounds: Cold ICACHE eviction penalty = +{s['cold_cache_eviction_penalty_cycles']} cyc "
        f"(gate +{s['cold_mpu_gate_penalty_cycles']} cyc), "
        f"Uncached 4-WS MPU+SHA256 = {s['off_mpu_sha256_p50_cycles']} cyc "
        f"(jitter={s['off_mpu_sha256_jitter_cycles']} cyc, {s['off_mpu_sha256_overhead_pct']:+.2f}%)."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run STM32U585 Cortex-M33 physical HIL benchmark.")
    parser.add_argument("--ssh-host", default="ubuntu-lab")
    parser.add_argument("--no-rebuild", action="store_true")
    parser.add_argument("--from-mailbox", type=Path, default=None)
    parser.add_argument("--from-json", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    if args.from_json is not None:
        report = json.loads(args.from_json.read_text(encoding="utf-8"))
    elif args.from_mailbox is not None:
        report = parse_mailbox_bytes(args.from_mailbox.read_bytes())
    else:
        report = run_stm32u585_hil_capture(
            REPO_ROOT, ssh_host=args.ssh_host, rebuild=not args.no_rebuild
        )

    print_report(report)
    if args.out is not None:
        save_l3_report(report, args.out)
        print(f"\nSaved L3 silicon report to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
