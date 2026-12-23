"""Phase 2 integration tests: live ARM Cortex-M3 QEMU (-icount shift=6) MPU jitter benchmark."""

from __future__ import annotations

import shutil
import unittest
from pathlib import Path

from src.qemu_jitter import run_qemu_jitter_benchmark

REPO_ROOT = Path(__file__).resolve().parent.parent
HAS_QEMU_TOOLCHAIN = (
    shutil.which("qemu-system-arm") is not None
    and shutil.which("arm-none-eabi-gcc") is not None
)


@unittest.skipUnless(
    HAS_QEMU_TOOLCHAIN,
    "Requires qemu-system-arm and arm-none-eabi-gcc in PATH",
)
class TestPhase2QemuJitterBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_qemu_jitter_benchmark(REPO_ROOT, rebuild=False)

    def test_provenance_metadata_and_hardware_checks(self) -> None:
        self.assertEqual(self.report["provenance_level"], "L2-QEMU-ICOUNT")
        self.assertEqual(self.report["meta"]["board"], "mps2-an385")
        self.assertEqual(self.report["meta"]["mpu_dregions"], "8")
        self.assertEqual(self.report["checks"]["digest_ok"], 1)
        self.assertEqual(self.report["checks"]["svc_count"], 440)
        self.assertEqual(self.report["checks"]["memmanage_count"], 3)

    def test_all_three_armv7m_memmanage_probes_trapped(self) -> None:
        probes = {p["name"]: p for p in self.report["probes"]}
        self.assertEqual(
            set(probes.keys()),
            {"daccviol_core_secret", "iaccviol_nx_arena", "daccviol_mmio_uart"},
        )

        # Probe 1: Core Secret RAM read/write blocked (DACCVIOL + MMARVALID = 0x82)
        p1 = probes["daccviol_core_secret"]
        self.assertTrue(p1["trapped"])
        self.assertEqual(p1["cfsr"], "0x00000082")
        self.assertEqual(p1["mmfar"], "0x20008000")
        self.assertTrue(p1["secret_intact"])

        # Probe 2: Execute-Never Sandbox Arena jump blocked (IACCVIOL = 0x01)
        p2 = probes["iaccviol_nx_arena"]
        self.assertTrue(p2["trapped"])
        self.assertEqual(p2["cfsr"], "0x00000001")

        # Probe 3: Privileged UART0 MMIO hijack blocked (DACCVIOL + MMARVALID = 0x82)
        p3 = probes["daccviol_mmio_uart"]
        self.assertTrue(p3["trapped"])
        self.assertEqual(p3["cfsr"], "0x00000082")
        self.assertEqual(p3["mmfar"], "0x40004000")

    def test_zero_jitter_and_low_overhead_for_mpu_trampoline(self) -> None:
        arms = self.report["arms"]
        gate = arms["treatment_mpu_gate_only"]
        mpu_sha = arms["treatment_mpu_sha256"]

        self.assertEqual(gate["sample_count"], 200)
        self.assertEqual(gate["jitter_ticks"], 0)
        self.assertGreater(gate["p50_ticks"], 0)

        self.assertEqual(mpu_sha["sample_count"], 200)
        self.assertEqual(mpu_sha["jitter_ticks"], 0)
        self.assertIsNotNone(mpu_sha["overhead_vs_direct_pct"])
        self.assertLess(mpu_sha["overhead_vs_direct_pct"], 2.0)

    def test_software_policy_jitter_scales_monotonically_with_acl_size(self) -> None:
        arms = self.report["arms"]
        j4 = arms["baseline_sw_policy_d4"]["jitter_ticks"]
        j16 = arms["baseline_sw_policy_d16"]["jitter_ticks"]
        j32 = arms["baseline_sw_policy"]["jitter_ticks"]
        j64 = arms["baseline_sw_policy_d64"]["jitter_ticks"]

        self.assertGreater(j4, 0)
        self.assertLess(j4, j16)
        self.assertLess(j16, j32)
        self.assertLess(j32, j64)
        self.assertEqual(self.report["summary"]["jitter_elimination_vs_sw_d32_pct"], 100.0)

    def test_cross_run_bit_for_bit_determinism(self) -> None:
        second = run_qemu_jitter_benchmark(REPO_ROOT, rebuild=False)
        self.assertEqual(self.report["raw_samples"], second["raw_samples"])
        self.assertEqual(self.report["probes"], second["probes"])


if __name__ == "__main__":
    unittest.main()
