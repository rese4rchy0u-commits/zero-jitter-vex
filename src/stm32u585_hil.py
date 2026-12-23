"""Phase 4 physical silicon HIL runner & parser for Arduino Uno Q (STM32U585 Cortex-M33).

Executes bare-metal ARMv8-M PMSAv8 MPU + MbedTLS v3.5.2 SHA-256 firmware safely in
blank Bank 2 Flash (0x081E0000) on physical STM32U585 Cortex-M33 r0p4 silicon via
ubuntu-lab -> ADB -> OpenOCD SWD, harvests the SRAM telemetry mailbox (0x20040000),
and computes exact hardware DWT->CYCCNT cycle distributions and STM32U585 ICACHE
hit/miss microarchitectural bounds across three cache/wait-state regimes.
"""

from __future__ import annotations

import json
import math
import statistics
import struct
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAILBOX_MAGIC = 0x5A4A5633
MAILBOX_BASE = 0x20040000
MAILBOX_SIZE = 17304

REGIME_NAMES: tuple[str, ...] = (
    "icache_warm_4ws",
    "icache_cold_flush_4ws",
    "icache_off_4ws",
)

ARM_NAMES: tuple[str, ...] = (
    "baseline_direct",
    "baseline_sw_policy_d4",
    "baseline_sw_policy_d16",
    "baseline_sw_policy",
    "baseline_sw_policy_d64",
    "treatment_mpu_gate_only",
    "treatment_mpu_sha256",
)


@dataclass(frozen=True)
class SiliconArmStats:
    regime: str
    arm: str
    sample_count: int
    min_cycles: int
    mean_cycles: float
    p50_cycles: int
    p95_cycles: int
    p99_cycles: int
    max_cycles: int
    jitter_cycles: int
    icache_hits: int
    icache_misses: int
    icache_hit_rate_pct: float
    overhead_vs_direct_pct: float | None


def _quantile_int(sorted_vals: list[int], q: float) -> int:
    if not sorted_vals:
        return 0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def parse_mailbox_bytes(buf: bytes) -> dict[str, Any]:
    if len(buf) < MAILBOX_SIZE:
        raise ValueError(f"Truncated STM32U585 mailbox: got {len(buf)}B, need {MAILBOX_SIZE}B")

    hdr = struct.unpack_from("<21I", buf, 0)
    (
        magic,
        done,
        cpuid,
        mpu_dregions,
        flash_acr,
        icache_cr_warm,
        digest_ok,
        svc_count,
        memmanage_count,
        p1_trap,
        p1_cfsr,
        p1_mmfar,
        p1_intact,
        p2_trap,
        p2_cfsr,
        p3_trap,
        p3_cfsr,
        p3_mmfar,
        n_regimes,
        n_arms,
        n_iters,
    ) = hdr

    if magic != MAILBOX_MAGIC or done != 1:
        raise RuntimeError(
            f"STM32U585 mailbox incomplete: magic=0x{magic:08x} (expected 0x{MAILBOX_MAGIC:08x}), done={done}"
        )
    if digest_ok != 1:
        raise RuntimeError("MbedTLS SHA-256 digest mismatch inside STM32U585 MPU sandbox")

    probes = [
        {
            "name": "daccviol_core_secret",
            "trapped": bool(p1_trap),
            "cfsr": f"0x{p1_cfsr:08x}",
            "mmfar": f"0x{p1_mmfar:08x}",
            "secret_intact": bool(p1_intact),
        },
        {
            "name": "iaccviol_nx_arena",
            "trapped": bool(p2_trap),
            "cfsr": f"0x{p2_cfsr:08x}",
        },
        {
            "name": "daccviol_mmio_icache",
            "trapped": bool(p3_trap),
            "cfsr": f"0x{p3_cfsr:08x}",
            "mmfar": f"0x{p3_mmfar:08x}",
        },
    ]
    if not all(p["trapped"] for p in probes):
        raise RuntimeError(f"One or more STM32U585 PMSAv8 MPU probes failed: {probes}")

    regimes_out: dict[str, dict[str, Any]] = {}
    raw_samples: dict[str, dict[str, list[int]]] = {}
    off = 84

    for r in range(n_regimes):
        rname = REGIME_NAMES[r]
        regimes_out[rname] = {}
        raw_samples[rname] = {}
        direct_mean = 0.0

        for a in range(n_arms):
            aname = ARM_NAMES[a]
            _, _, scnt, hits, misses = struct.unpack_from("<5I", buf, off)
            samples = list(struct.unpack_from(f"<{n_iters}I", buf, off + 20))
            off += 20 + 4 * n_iters

            ordered = sorted(samples)
            mean_c = statistics.fmean(ordered)
            if a == 0:
                direct_mean = mean_c
            ovhd = (
                round(((mean_c - direct_mean) / direct_mean) * 100.0, 3)
                if (direct_mean > 0.0 and aname != "treatment_mpu_gate_only")
                else None
            )
            total_acc = hits + misses
            hit_rate = round((hits / total_acc) * 100.0, 2) if total_acc > 0 else 0.0

            st = SiliconArmStats(
                regime=rname,
                arm=aname,
                sample_count=scnt,
                min_cycles=ordered[0],
                mean_cycles=round(mean_c, 3),
                p50_cycles=_quantile_int(ordered, 0.50),
                p95_cycles=_quantile_int(ordered, 0.95),
                p99_cycles=_quantile_int(ordered, 0.99),
                max_cycles=ordered[-1],
                jitter_cycles=ordered[-1] - ordered[0],
                icache_hits=hits,
                icache_misses=misses,
                icache_hit_rate_pct=hit_rate,
                overhead_vs_direct_pct=ovhd,
            )
            regimes_out[rname][aname] = asdict(st)
            raw_samples[rname][aname] = samples

    warm = regimes_out["icache_warm_4ws"]
    cold = regimes_out["icache_cold_flush_4ws"]
    uncached = regimes_out["icache_off_4ws"]

    warm_sw32 = warm["baseline_sw_policy"]
    warm_mpu = warm["treatment_mpu_sha256"]
    warm_gate = warm["treatment_mpu_gate_only"]

    jitter_elim_pct = (
        round(((warm_sw32["jitter_cycles"] - warm_mpu["jitter_cycles"]) / warm_sw32["jitter_cycles"]) * 100.0, 2)
        if warm_sw32["jitter_cycles"] > 0
        else 0.0
    )

    return {
        "spec_id": "paper-zero-jitter-vex-phase4-hil",
        "provenance_level": "L3-STM32U585-M33-PMU",
        "captured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "board": "Arduino Uno Q (STM32U585 ARM Cortex-M33 r0p4, Bank 2 Flash 0x081E0000)",
        "hardware": {
            "cpuid": f"0x{cpuid:08x}",
            "mpu_architecture": "ARMv8-M PMSAv8",
            "mpu_dregions": mpu_dregions,
            "flash_acr": f"0x{flash_acr:08x}",
            "flash_wait_states": flash_acr & 0x0F,
            "icache_cr_warm": f"0x{icache_cr_warm:08x}",
            "timer_source": "ARMv8-M Hardware DWT->CYCCNT (1:1 CPU cycles)",
        },
        "checks": {
            "digest_ok": digest_ok,
            "svc_count": svc_count,
            "memmanage_count": memmanage_count,
        },
        "probes": probes,
        "summary": {
            "all_probes_trapped": all(p["trapped"] for p in probes),
            "probe_count": len(probes),
            "warm_mpu_gate_p50_cycles": warm_gate["p50_cycles"],
            "warm_mpu_gate_jitter_cycles": warm_gate["jitter_cycles"],
            "cold_mpu_gate_p50_cycles": cold["treatment_mpu_gate_only"]["p50_cycles"],
            "cold_mpu_gate_penalty_cycles": (
                cold["treatment_mpu_gate_only"]["p50_cycles"] - warm_gate["p50_cycles"]
            ),
            "off_mpu_gate_p50_cycles": uncached["treatment_mpu_gate_only"]["p50_cycles"],
            "warm_mpu_sha256_p50_cycles": warm_mpu["p50_cycles"],
            "warm_mpu_sha256_jitter_cycles": warm_mpu["jitter_cycles"],
            "warm_mpu_sha256_overhead_pct": warm_mpu["overhead_vs_direct_pct"],
            "cold_mpu_sha256_p50_cycles": cold["treatment_mpu_sha256"]["p50_cycles"],
            "cold_mpu_sha256_jitter_cycles": cold["treatment_mpu_sha256"]["jitter_cycles"],
            "cold_cache_eviction_penalty_cycles": (
                cold["treatment_mpu_sha256"]["p50_cycles"] - warm_mpu["p50_cycles"]
            ),
            "off_mpu_sha256_p50_cycles": uncached["treatment_mpu_sha256"]["p50_cycles"],
            "off_mpu_sha256_jitter_cycles": uncached["treatment_mpu_sha256"]["jitter_cycles"],
            "off_mpu_sha256_overhead_pct": uncached["treatment_mpu_sha256"]["overhead_vs_direct_pct"],
            "warm_sw_d32_jitter_cycles": warm_sw32["jitter_cycles"],
            "warm_jitter_elimination_vs_sw_d32_pct": jitter_elim_pct,
        },
        "regimes": regimes_out,
        "raw_samples": raw_samples,
    }


def run_stm32u585_hil_capture(
    repo_root: Path,
    *,
    ssh_host: str = "ubuntu-lab",
    rebuild: bool = True,
) -> dict[str, Any]:
    hil_dir = repo_root / "benchmarks" / "stm32u585_hil"
    build_dir = repo_root / "build" / "stm32u585_hil"
    elf_path = build_dir / "unoq_m33_bench.elf"
    mailbox_path = build_dir / "zjvex_l3_mailbox.bin"

    if rebuild or not elf_path.is_file():
        subprocess.run(["make", "-C", str(hil_dir), "clean", "all"], check=True)

    nm_out = subprocess.check_output(["arm-none-eabi-nm", str(elf_path)], text=True)
    reset_pc = None
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == "Reset_Handler":
            reset_pc = f"0x{parts[0]}"
            break
    if reset_pc is None:
        raise RuntimeError("Reset_Handler not found in unoq_m33_bench.elf")

    subprocess.run(["scp", "-q", str(elf_path), f"{ssh_host}:/tmp/unoq_m33_bench.elf"], check=True)

    remote_script = (
        'set -euo pipefail; export PATH="$HOME/.local/bin:$PATH"; '
        "adb push /tmp/unoq_m33_bench.elf /tmp/unoq_m33_bench.elf >/dev/null; "
        'adb shell "/opt/openocd/bin/openocd -s /opt/openocd -s /opt/openocd/share/openocd/scripts '
        "-f /opt/openocd/openocd_gpiod.cfg -c '"
        "reset_config srst_only srst_push_pull; init; reset halt; "
        "flash write_image erase /tmp/unoq_m33_bench.elf; "
        "verify_image /tmp/unoq_m33_bench.elf; "
        "mww 0xE000ED08 0x081E0000; "
        f"reg msp 0x20008000; reg pc {reset_pc}; reg xpsr 0x01000000; "
        "resume; wait_halt 45000; "
        f"dump_image /tmp/zjvex_l3_mailbox.bin 0x{MAILBOX_BASE:08x} {MAILBOX_SIZE}; "
        "reset run; shutdown'\" >/dev/null 2>&1; "
        "adb pull /tmp/zjvex_l3_mailbox.bin /tmp/zjvex_l3_mailbox.bin >/dev/null"
    )
    subprocess.run(["ssh", "-o", "BatchMode=yes", ssh_host, remote_script], check=True, timeout=120)
    subprocess.run(["scp", "-q", f"{ssh_host}:/tmp/zjvex_l3_mailbox.bin", str(mailbox_path)], check=True)

    return parse_mailbox_bytes(mailbox_path.read_bytes())


def save_l3_report(report: dict[str, Any], out_json: Path) -> None:
    clean = {k: v for k, v in report.items() if k != "raw_samples"}
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
