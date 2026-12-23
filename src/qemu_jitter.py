"""Phase 2 bare-metal ARM Cortex-M3 QEMU (-icount shift=6) jitter benchmark driver.

Compiles and executes a real bare-metal ARMv7-M ELF linking MbedTLS v3.5.2 (SHA-256 +
ASN.1 DER parser) and an lwIP-modeled RFC 1035 DNS wire-format parser inside QEMU
`mps2-an385` with deterministic `-icount shift=6,align=off,sleep=off`.

Timing model note (L2-QEMU-ICOUNT):
  On `mps2-an385`, SysTick ticks at 25 MHz (40 ns/tick) while `-icount shift=6`
  advances virtual time by 2^6 = 64 ns per retired guest instruction
  (1.6 SysTick ticks per instruction). Because floor(1.6 * delta_insns) >= 1 for
  every delta_insns >= 1, observing zero SysTick jitter is an injective witness of
  zero retired-instruction variance. Microarchitectural effects (L1 cache misses,
  flash wait-states, branch prediction) are NOT modeled by QEMU TCG and remain
  scoped to L3-HARDWARE bare-metal PMU validation.
"""

from __future__ import annotations

import csv
import math
import shutil
import statistics
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ICOUNT_SHIFT = 6
SYSTICK_NS_PER_TICK = 40.0
TICKS_PER_INSN = (2**ICOUNT_SHIFT) / SYSTICK_NS_PER_TICK  # 1.6 ticks / instruction


@dataclass(frozen=True)
class ArmStats:
    arm: str
    sample_count: int
    min_ticks: int
    mean_ticks: float
    p50_ticks: int
    p95_ticks: int
    p99_ticks: int
    max_ticks: int
    jitter_ticks: int
    mean_insns: float
    jitter_insns: float
    overhead_vs_direct_pct: float | None = None


@dataclass(frozen=True)
class ProbeResult:
    name: str
    trapped: bool
    cfsr: str
    probe_id: str | None = None
    fault_kind: int | None = None
    mmfar: str | None = None
    bfar: str | None = None
    secret_intact: bool | None = None
    retpc_intact: bool | None = None
    mmio_intact: bool | None = None
    mpu_intact: bool | None = None


def _quantile_int(sorted_vals: list[int], q: float) -> int:
    if not sorted_vals:
        return 0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def _parse_kv_fields(fields: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in fields:
        if "=" in item:
            k, v = item.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def build_qemu_firmware(repo_root: Path, *, clean: bool = False) -> Path:
    bench_dir = repo_root / "benchmarks" / "qemu_jitter"
    elf_path = repo_root / "build" / "qemu_jitter" / "jitter_bench.elf"
    if shutil.which("arm-none-eabi-gcc") is None:
        raise RuntimeError("arm-none-eabi-gcc not found in PATH")

    targets = ["clean", "all"] if clean else ["all"]
    subprocess.run(
        ["make", "-C", str(bench_dir), *targets],
        check=True,
        capture_output=True,
        text=True,
    )
    if not elf_path.is_file():
        raise FileNotFoundError(f"Expected ELF was not produced: {elf_path}")
    return elf_path


def _direct_baseline_for_arm(arm: str) -> str | None:
    if arm == "treatment_mpu_gate_only":
        return None
    if arm in ("baseline_direct_asn1", "treatment_mpu_asn1"):
        return "baseline_direct_asn1"
    if arm in ("baseline_direct_dns", "treatment_mpu_dns"):
        return "baseline_direct_dns"
    return "baseline_direct"


def parse_qemu_uart_output(raw_output: str) -> dict[str, Any]:
    meta: dict[str, str] = {}
    checks: dict[str, int] = {}
    probes: list[ProbeResult] = []
    samples_by_arm: dict[str, list[int]] = {}
    done_seen = False

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "DONE":
            done_seen = True
            continue
        if line.startswith(("ERROR,", "FATAL_")):
            raise RuntimeError(f"QEMU firmware reported fatal error: {line}")

        parts = line.split(",")
        tag = parts[0]
        if tag == "META":
            meta.update(_parse_kv_fields(parts[1:]))
        elif tag == "CHECK":
            for k, v in _parse_kv_fields(parts[1:]).items():
                checks[k] = int(v)
        elif tag == "PROBE":
            kv = _parse_kv_fields(parts[1:])
            probes.append(
                ProbeResult(
                    name=kv["name"],
                    trapped=(kv.get("trapped") == "1"),
                    cfsr=kv.get("cfsr", "0x00000000"),
                    probe_id=kv.get("id"),
                    fault_kind=int(kv["fault_kind"]) if "fault_kind" in kv else None,
                    mmfar=kv.get("mmfar"),
                    bfar=kv.get("bfar"),
                    secret_intact=(
                        kv["secret_intact"] == "1" if "secret_intact" in kv else None
                    ),
                    retpc_intact=(
                        kv["retpc_intact"] == "1" if "retpc_intact" in kv else None
                    ),
                    mmio_intact=(
                        kv["mmio_intact"] == "1" if "mmio_intact" in kv else None
                    ),
                    mpu_intact=(
                        kv["mpu_intact"] == "1" if "mpu_intact" in kv else None
                    ),
                )
            )
        elif tag == "SAMPLE" and len(parts) == 4:
            arm = parts[1]
            ticks = int(parts[3])
            samples_by_arm.setdefault(arm, []).append(ticks)

    if not done_seen:
        raise RuntimeError("QEMU firmware output truncated before DONE marker")
    if checks.get("digest_ok") != 1:
        raise RuntimeError(f"SHA-256 verification failed inside MPU sandbox: {checks}")
    if checks.get("asn1_ok") != 1 or checks.get("dns_ok") != 1:
        raise RuntimeError(f"Stage-1 parser verification failed inside MPU sandbox: {checks}")
    if not probes or not all(p.trapped for p in probes):
        raise RuntimeError(f"One or more hardware containment probes failed to trap: {probes}")

    direct_means: dict[str, float] = {}
    for base_arm in ("baseline_direct", "baseline_direct_asn1", "baseline_direct_dns"):
        vals = samples_by_arm.get(base_arm, [])
        if vals:
            direct_means[base_arm] = statistics.fmean(vals)

    arm_stats: dict[str, ArmStats] = {}
    for arm, vals in samples_by_arm.items():
        ordered = sorted(vals)
        mean_t = statistics.fmean(ordered)
        jitter_t = ordered[-1] - ordered[0]
        base_arm = _direct_baseline_for_arm(arm)
        overhead_pct: float | None = None
        if base_arm is not None and direct_means.get(base_arm, 0.0) > 0.0:
            base_m = direct_means[base_arm]
            overhead_pct = round(((mean_t - base_m) / base_m) * 100.0, 3)

        arm_stats[arm] = ArmStats(
            arm=arm,
            sample_count=len(ordered),
            min_ticks=ordered[0],
            mean_ticks=round(mean_t, 3),
            p50_ticks=_quantile_int(ordered, 0.50),
            p95_ticks=_quantile_int(ordered, 0.95),
            p99_ticks=_quantile_int(ordered, 0.99),
            max_ticks=ordered[-1],
            jitter_ticks=jitter_t,
            mean_insns=round(mean_t / TICKS_PER_INSN, 2),
            jitter_insns=round(jitter_t / TICKS_PER_INSN, 2),
            overhead_vs_direct_pct=overhead_pct,
        )

    probe_dicts = [
        {k: v for k, v in asdict(p).items() if v is not None}
        for p in probes
    ]

    return {
        "meta": meta,
        "checks": checks,
        "probes": probe_dicts,
        "arms": {k: asdict(v) for k, v in arm_stats.items()},
        "raw_samples": samples_by_arm,
    }


def run_qemu_jitter_benchmark(
    repo_root: Path,
    *,
    rebuild: bool = False,
    timeout_s: int = 30,
) -> dict[str, Any]:
    if shutil.which("qemu-system-arm") is None:
        raise RuntimeError("qemu-system-arm not found in PATH")

    elf_path = repo_root / "build" / "qemu_jitter" / "jitter_bench.elf"
    if rebuild or not elf_path.is_file():
        elf_path = build_qemu_firmware(repo_root, clean=rebuild)

    qemu_cmd = [
        "qemu-system-arm",
        "-M",
        "mps2-an385",
        "-nographic",
        "-monitor",
        "none",
        "-icount",
        f"shift={ICOUNT_SHIFT},align=off,sleep=off",
        "-semihosting-config",
        "enable=on,target=native",
        "-kernel",
        str(elf_path),
    ]
    proc = subprocess.run(
        qemu_cmd,
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"qemu-system-arm exited {proc.returncode}: stdout={proc.stdout[-500:]!r} stderr={proc.stderr[-500:]!r}"
        )

    parsed = parse_qemu_uart_output(proc.stdout)
    qemu_ver = subprocess.check_output(
        ["qemu-system-arm", "--version"], text=True
    ).splitlines()[0].strip()

    arms = parsed["arms"]
    sw_o1 = arms["baseline_sw_o1_bitmask"]
    sw32 = arms["baseline_sw_policy"]
    mpu_e2e = arms["treatment_mpu_sha256"]
    mpu_gate = arms["treatment_mpu_gate_only"]
    mpu_asn1 = arms["treatment_mpu_asn1"]
    mpu_dns = arms["treatment_mpu_dns"]

    jitter_reduction_pct = (
        round(((sw32["jitter_ticks"] - mpu_e2e["jitter_ticks"]) / sw32["jitter_ticks"]) * 100.0, 2)
        if sw32["jitter_ticks"] > 0
        else 0.0
    )

    return {
        "spec_id": "paper-zero-jitter-vex-phase2",
        "provenance_level": "L2-QEMU-ICOUNT",
        "timing_model": (
            f"QEMU TCG deterministic instruction-count virtual cycles (-icount shift={ICOUNT_SHIFT}, "
            f"align=off, sleep=off; {TICKS_PER_INSN:.1f} SysTick ticks/insn at 25 MHz). "
            "Captures exact Thumb-2 retired-instruction variance and real ARMv7-M MPU/MemManage/BusFault traps; "
            "excludes microarchitectural cache/branch-predictor effects (reserved for L3-HARDWARE)."
        ),
        "qemu_version": qemu_ver,
        "elf_size_bytes": elf_path.stat().st_size,
        "meta": parsed["meta"],
        "checks": parsed["checks"],
        "probes": parsed["probes"],
        "summary": {
            "all_probes_trapped": all(p["trapped"] for p in parsed["probes"]),
            "probe_count": len(parsed["probes"]),
            "mpu_gate_ticks": mpu_gate["p50_ticks"],
            "mpu_gate_insns": mpu_gate["mean_insns"],
            "mpu_gate_jitter_ticks": mpu_gate["jitter_ticks"],
            "mpu_sha256_overhead_pct": mpu_e2e["overhead_vs_direct_pct"],
            "mpu_sha256_jitter_ticks": mpu_e2e["jitter_ticks"],
            "sw_o1_bitmask_overhead_pct": sw_o1["overhead_vs_direct_pct"],
            "sw_o1_bitmask_jitter_ticks": sw_o1["jitter_ticks"],
            "sw_policy_d32_jitter_ticks": sw32["jitter_ticks"],
            "sw_policy_d32_jitter_insns": sw32["jitter_insns"],
            "jitter_elimination_vs_sw_d32_pct": jitter_reduction_pct,
            "mpu_asn1_overhead_pct": mpu_asn1["overhead_vs_direct_pct"],
            "mpu_asn1_jitter_ticks": mpu_asn1["jitter_ticks"],
            "mpu_dns_overhead_pct": mpu_dns["overhead_vs_direct_pct"],
            "mpu_dns_jitter_ticks": mpu_dns["jitter_ticks"],
        },
        "arms": arms,
        "raw_samples": parsed["raw_samples"],
    }


def write_raw_samples_csv(raw_samples: dict[str, list[int]], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["arm", "iteration", "systick_ticks_shift6", "est_instructions"])
        for arm, vals in raw_samples.items():
            for idx, ticks in enumerate(vals, start=1):
                writer.writerow([arm, idx, ticks, f"{ticks / TICKS_PER_INSN:.2f}"])
