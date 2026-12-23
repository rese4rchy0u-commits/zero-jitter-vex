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
        self.assertEqual(self.report["meta"]["float_abi"], "soft")
        chk = self.report["checks"]
        self.assertEqual(chk["digest_ok"], 1)
        self.assertEqual(chk["asn1_ok"], 1)
        self.assertEqual(chk["dns_ok"], 1)
        self.assertEqual(chk["svc_count"], 880)
        self.assertEqual(chk["fault_count"], 6)
        self.assertEqual(chk["hardfault_count"], 0)

    def test_all_six_armv7m_containment_probes_trapped(self) -> None:
        probes = {p["name"]: p for p in self.report["probes"]}
        self.assertEqual(
            set(probes.keys()),
            {
                "daccviol_core_secret",
                "iaccviol_nx_arena",
                "daccviol_mmio_uart",
                "psp_pivot_core_secret",
                "psp_pivot_mmio",
                "scs_mpu_tamper",
            },
        )

        # Probe A1: Core Secret RAM read/write blocked (DACCVIOL + MMARVALID = 0x82)
        p1 = probes["daccviol_core_secret"]
        self.assertTrue(p1["trapped"])
        self.assertEqual(p1["cfsr"], "0x00000082")
        self.assertEqual(p1["mmfar"], "0x20008000")
        self.assertTrue(p1["secret_intact"])

        # Probe A2: Execute-Never Sandbox Arena jump blocked (IACCVIOL = 0x01)
        p2 = probes["iaccviol_nx_arena"]
        self.assertTrue(p2["trapped"])
        self.assertEqual(p2["cfsr"], "0x00000001")

        # Probe A3: Privileged UART0 MMIO hijack blocked (DACCVIOL + MMARVALID = 0x82)
        p3 = probes["daccviol_mmio_uart"]
        self.assertTrue(p3["trapped"])
        self.assertEqual(p3["cfsr"], "0x00000082")
        self.assertEqual(p3["mmfar"], "0x40004000")

        # Probe A4a: Privileged PushStack PSP Stack-Pivot into Core Secret blocked (MSTKERR = 0x10)
        p4a = probes["psp_pivot_core_secret"]
        self.assertTrue(p4a["trapped"])
        self.assertEqual(p4a["cfsr"], "0x00000010")
        self.assertTrue(p4a["secret_intact"])
        self.assertTrue(p4a["retpc_intact"])

        # Probe A4b: Privileged PushStack PSP Stack-Pivot into UART0 MMIO blocked (MSTKERR = 0x10)
        p4b = probes["psp_pivot_mmio"]
        self.assertTrue(p4b["trapped"])
        self.assertEqual(p4b["cfsr"], "0x00000010")
        self.assertTrue(p4b["mmio_intact"])

        # Probe A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL disable blocked (BusFault PRECISERR+BFARVALID)
        p5 = probes["scs_mpu_tamper"]
        self.assertTrue(p5["trapped"])
        self.assertEqual(p5["cfsr"], "0x00008200")
        self.assertEqual(p5["bfar"], "0xe000ed94")
        self.assertTrue(p5["mpu_intact"])

    def test_zero_jitter_for_mpu_trampoline_o1_monitor_and_stage1_parsers(self) -> None:
        arms = self.report["arms"]
        gate = arms["treatment_mpu_gate_only"]
        mpu_sha = arms["treatment_mpu_sha256"]
        sw_o1 = arms["baseline_sw_o1_bitmask"]
        mpu_asn1 = arms["treatment_mpu_asn1"]
        mpu_dns = arms["treatment_mpu_dns"]

        for arm in (gate, mpu_sha, sw_o1, mpu_asn1, mpu_dns):
            self.assertEqual(arm["sample_count"], 200)
            self.assertEqual(arm["jitter_ticks"], 0)

        self.assertGreater(gate["p50_ticks"], 0)
        self.assertIsNotNone(mpu_sha["overhead_vs_direct_pct"])
        self.assertLess(mpu_sha["overhead_vs_direct_pct"], 2.5)

        # Short-lived parsers with 64B marshaling exhibit measurable unamortized overhead
        self.assertGreater(mpu_asn1["overhead_vs_direct_pct"], 2.0)
        self.assertGreater(mpu_dns["overhead_vs_direct_pct"], 2.0)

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
