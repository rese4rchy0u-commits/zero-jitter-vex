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
        self.assertEqual(hw["mpu_architecture"], "ARMv8-M PMSAv8 + PSPLIM")
        self.assertEqual(hw["mpu_dregions"], 8)
        self.assertEqual(hw["flash_wait_states"], 4)
        self.assertEqual(hw["active_sysclk_hz"], 4000000)
        self.assertEqual(hw["float_abi"], "soft")
        self.assertEqual(hw["cpacr"], "0x00000000")

        chk = self.data["checks"]
        self.assertEqual(chk["digest_ok"], 1)
        self.assertEqual(chk["asn1_ok"], 1)
        self.assertEqual(chk["dns_ok"], 1)
        self.assertEqual(chk["svc_count"], 2640)
        self.assertEqual(chk["fault_count"], 6)
        self.assertEqual(chk["memmanage_count"], 4)
        self.assertEqual(chk["busfault_count"], 1)
        self.assertEqual(chk["usagefault_count"], 1)
        self.assertEqual(chk["hardfault_count"], 0)

    def test_all_six_silicon_pmsav8_psplim_probes_trapped(self) -> None:
        probes = {p["name"]: p for p in self.data["probes"]}
        self.assertEqual(
            set(probes.keys()),
            {
                "daccviol_core_secret",
                "iaccviol_nx_arena",
                "daccviol_mmio_icache",
                "psp_pivot_core_secret",
                "psp_pivot_mmio",
                "scs_mpu_tamper",
            },
        )

        # A1: Core Secret DACCVIOL + MMARVALID
        p1 = probes["daccviol_core_secret"]
        self.assertTrue(p1["trapped"])
        self.assertEqual(p1["cfsr"], "0x00000082")
        self.assertEqual(p1["mmfar"], "0x20008000")
        self.assertTrue(p1["secret_intact"])

        # A2: Execute-Never Arena IACCVIOL
        p2 = probes["iaccviol_nx_arena"]
        self.assertTrue(p2["trapped"])
        self.assertEqual(p2["cfsr"], "0x00000001")

        # A3: Privileged ICACHE_CR MMIO DACCVIOL + MMARVALID
        p3 = probes["daccviol_mmio_icache"]
        self.assertTrue(p3["trapped"])
        self.assertEqual(p3["cfsr"], "0x00000082")
        self.assertEqual(p3["mmfar"], "0x40030400")

        # A4a: Privileged PushStack PSP Stack-Pivot to Core Secret trapped by ARMv8-M PSPLIM (UsageFault STKOF)
        p4a = probes["psp_pivot_core_secret"]
        self.assertTrue(p4a["trapped"])
        self.assertEqual(p4a["cfsr"], "0x00100000")
        self.assertTrue(p4a["secret_intact"])
        self.assertTrue(p4a["retpc_intact"])

        # A4b: Privileged PushStack PSP Stack-Pivot to ICACHE_CR MMIO trapped by PRIVDEFENA=0 (MemManage MSTKERR)
        p4b = probes["psp_pivot_mmio"]
        self.assertTrue(p4b["trapped"])
        self.assertEqual(p4b["cfsr"], "0x00000010")
        self.assertTrue(p4b["mmio_intact"])

        # A5: Unprivileged MSR CONTROL,#0 + SCS MPU_CTRL disable trapped by BusFault (BFARVALID + PRECISERR)
        p5 = probes["scs_mpu_tamper"]
        self.assertTrue(p5["trapped"])
        self.assertEqual(p5["cfsr"], "0x00008200")
        self.assertEqual(p5["bfar"], "0xe000ed94")
        self.assertTrue(p5["mpu_intact"])

    def test_microarchitectural_icache_regimes_baselines_and_stage1_parsers(self) -> None:
        regimes = self.data["regimes"]
        for rname in ("icache_warm_4ws", "icache_cold_flush_4ws", "icache_off_4ws"):
            arms = regimes[rname]
            j4 = arms["baseline_sw_policy_d4"]["jitter_cycles"]
            j16 = arms["baseline_sw_policy_d16"]["jitter_cycles"]
            j32 = arms["baseline_sw_policy"]["jitter_cycles"]
            j64 = arms["baseline_sw_policy_d64"]["jitter_cycles"]
            mpu_j = arms["treatment_mpu_sha256"]["jitter_cycles"]
            o1_j = arms["baseline_sw_o1_bitmask"]["jitter_cycles"]

            # Monotonic O(D) software jitter growth in every silicon cache regime
            self.assertLess(j4, j16)
            self.assertLess(j16, j32)
            self.assertLess(j32, j64)

            # O(1) constant-time software bitmask eliminates O(D) scan jitter too (but lacks HW isolation)
            self.assertLess(o1_j, j4)

            # Hardened PMSAv8 MPU eliminates >=94% of D=32 software jitter in every regime
            self.assertLess(mpu_j, j32 * 0.06)

            # Short-lived branch-heavy Stage-1 parsers (with 64B marshaling) show realistic unamortized overhead
            asn1_mpu = arms["treatment_mpu_asn1"]
            dns_mpu = arms["treatment_mpu_dns"]
            self.assertGreater(asn1_mpu["overhead_vs_direct_pct"], 10.0)
            self.assertGreater(dns_mpu["overhead_vs_direct_pct"], 10.0)
            self.assertLessEqual(asn1_mpu["jitter_cycles"], 24)
            self.assertLessEqual(dns_mpu["jitter_cycles"], 24)

        # Cold flush causes real hardware ICACHE misses and measurable latency penalty
        warm_mpu = regimes["icache_warm_4ws"]["treatment_mpu_sha256"]
        cold_mpu = regimes["icache_cold_flush_4ws"]["treatment_mpu_sha256"]
        off_mpu = regimes["icache_off_4ws"]["treatment_mpu_sha256"]

        self.assertGreater(cold_mpu["icache_misses"], warm_mpu["icache_misses"] * 50)
        self.assertGreater(cold_mpu["p50_cycles"], warm_mpu["p50_cycles"])
        self.assertGreater(off_mpu["p50_cycles"], cold_mpu["p50_cycles"])
        self.assertLess(warm_mpu["overhead_vs_direct_pct"], 2.5)


if __name__ == "__main__":
    unittest.main()
