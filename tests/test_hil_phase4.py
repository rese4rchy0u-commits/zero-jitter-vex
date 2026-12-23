"""Phase 4 HIL verification tests for captured L3-STM32U585-M33-PMU silicon evidence."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
L3_RESULTS = REPO_ROOT / "experiments" / "l3_unoq_m33_results.json"


class TestPhase4SiliconEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = json.loads(L3_RESULTS.read_text(encoding="utf-8"))

    def test_l3_hardware_identity_and_checks(self) -> None:
        self.assertEqual(self.data["provenance_level"], "L3-STM32U585-M33-PMU")
        hw = self.data["hardware"]
        self.assertEqual(hw["cpuid"], "0x410fd214")  # ARM Cortex-M33 r0p4
        self.assertEqual(hw["mpu_architecture"], "ARMv8-M PMSAv8")
        self.assertEqual(hw["mpu_dregions"], 8)
        self.assertEqual(hw["flash_wait_states"], 4)

        chk = self.data["checks"]
        self.assertEqual(chk["digest_ok"], 1)
        self.assertEqual(chk["svc_count"], 1320)
        self.assertEqual(chk["memmanage_count"], 3)

    def test_all_three_silicon_pmsav8_memmanage_probes_trapped(self) -> None:
        probes = {p["name"]: p for p in self.data["probes"]}
        self.assertEqual(
            set(probes.keys()),
            {"daccviol_core_secret", "iaccviol_nx_arena", "daccviol_mmio_icache"},
        )
        self.assertTrue(probes["daccviol_core_secret"]["trapped"])
        self.assertEqual(probes["daccviol_core_secret"]["cfsr"], "0x00000082")
        self.assertEqual(probes["daccviol_core_secret"]["mmfar"], "0x20008000")
        self.assertTrue(probes["daccviol_core_secret"]["secret_intact"])

        self.assertTrue(probes["iaccviol_nx_arena"]["trapped"])
        self.assertEqual(probes["iaccviol_nx_arena"]["cfsr"], "0x00000001")

        self.assertTrue(probes["daccviol_mmio_icache"]["trapped"])
        self.assertEqual(probes["daccviol_mmio_icache"]["cfsr"], "0x00000082")
        self.assertEqual(probes["daccviol_mmio_icache"]["mmfar"], "0x40030400")

    def test_microarchitectural_icache_regimes_and_jitter_elimination(self) -> None:
        regimes = self.data["regimes"]
        for rname in ("icache_warm_4ws", "icache_cold_flush_4ws", "icache_off_4ws"):
            arms = regimes[rname]
            j4 = arms["baseline_sw_policy_d4"]["jitter_cycles"]
            j16 = arms["baseline_sw_policy_d16"]["jitter_cycles"]
            j32 = arms["baseline_sw_policy"]["jitter_cycles"]
            j64 = arms["baseline_sw_policy_d64"]["jitter_cycles"]
            mpu_j = arms["treatment_mpu_sha256"]["jitter_cycles"]

            # Monotonic O(D) software jitter growth in every silicon cache regime
            self.assertLess(j4, j16)
            self.assertLess(j16, j32)
            self.assertLess(j32, j64)
            # Hardware PMSAv8 MPU eliminates >95% of D=32 software jitter in every regime
            self.assertLess(mpu_j, j32 * 0.05)

        # Cold flush causes real hardware ICACHE misses and measurable latency penalty
        warm_mpu = regimes["icache_warm_4ws"]["treatment_mpu_sha256"]
        cold_mpu = regimes["icache_cold_flush_4ws"]["treatment_mpu_sha256"]
        off_mpu = regimes["icache_off_4ws"]["treatment_mpu_sha256"]

        self.assertGreater(cold_mpu["icache_misses"], warm_mpu["icache_misses"] * 100)
        self.assertGreater(cold_mpu["p50_cycles"], warm_mpu["p50_cycles"])
        self.assertGreater(off_mpu["p50_cycles"], cold_mpu["p50_cycles"])
        self.assertLess(warm_mpu["overhead_vs_direct_pct"], 2.0)


if __name__ == "__main__":
    unittest.main()
