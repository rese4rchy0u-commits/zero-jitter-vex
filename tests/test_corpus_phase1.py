"""Phase 1 + Phase 3 integration & ground-truth tests for MbedTLS v3.5.2 + lwIP 2.1.3 corpus.

Validates both:
  1. Native host 50-binary corpus compilation, execution, and 6-arm DWARF ablation.
  2. Cross-compiled 32-bit ARM Cortex-M33 Thumb-2 ELF 6-arm report (`experiments/arm_cm33_corpus_results.json`).
"""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from src.corpus_analyzer import evaluate_corpus, load_ground_truth

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "corpus"
BIN_DIR = REPO_ROOT / "build" / "corpus" / "bin"
ARM_REPORT_PATH = REPO_ROOT / "experiments" / "arm_cm33_corpus_results.json"
ALL_MODES = ("baseline", "pruned", "lto", "specialized", "specialized_lto")


class TestPhase1RealCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gt = load_ground_truth(CORPUS_DIR / "cve_ground_truth.json")
        expected_bins = [
            BIN_DIR / f"{p['id']}_{mode}"
            for p in cls.gt["profiles"]
            for mode in ALL_MODES
        ]
        if not all(b.is_file() for b in expected_bins):
            subprocess.run(
                ["make", "-C", str(CORPUS_DIR), "-j2", "all"],
                check=True,
                capture_output=True,
                text=True,
            )
        cls.report = evaluate_corpus(REPO_ROOT, target="host")

    def test_ground_truth_cves_exist_in_vendored_sources(self) -> None:
        self.assertEqual(len(self.gt["cves"]), 19)
        self.assertEqual(len(self.gt["profiles"]), 10)
        profile_ids = {p["id"] for p in self.gt["profiles"]}

        for cve in self.gt["cves"]:
            src = REPO_ROOT / cve["source_file"]
            self.assertTrue(
                src.is_file(),
                f"{cve['cve_id']} references missing source file {cve['source_file']}",
            )
            content = src.read_text(encoding="utf-8", errors="replace")
            self.assertIn(
                cve["vulnerable_function"],
                content,
                f"{cve['cve_id']} symbol {cve['vulnerable_function']} not found in {cve['source_file']}",
            )
            self.assertTrue(cve.get("cwe", "").startswith("CWE-"), cve["cve_id"])
            self.assertTrue(cve.get("affected_versions"), cve["cve_id"])
            self.assertTrue(cve.get("advisory_url", "").startswith("https://"), cve["cve_id"])
            for pid in cve["affected_profiles"]:
                self.assertIn(pid, profile_ids)

    def test_all_50_compiled_host_binaries_execute_cleanly(self) -> None:
        for p in self.gt["profiles"]:
            pid = p["id"]
            for mode in ALL_MODES:
                binary = BIN_DIR / f"{pid}_{mode}"
                self.assertTrue(binary.is_file(), f"Missing binary {binary}")
                res = subprocess.run(
                    [str(binary)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{pid}_{mode} exited {res.returncode}: stderr={res.stderr!r}",
                )
                self.assertIn(pid, res.stdout)

    def test_zero_false_negatives_for_all_sound_arms_including_lto_dwarf(self) -> None:
        agg = self.report["aggregate"]
        for method in (
            "baseline_sbom",
            "baseline_sota",
            "treatment",
            "treatment_specialized",
            "treatment_specialized_lto_dwarf",
        ):
            self.assertEqual(agg[method]["fn"], 0, f"{method} had false negatives!")
            self.assertEqual(agg[method]["fn_rate"], 0.0)

        for ev in self.report["profiles"]:
            self.assertEqual(ev["treatment"]["fn_count"], 0, ev["profile_id"])
            self.assertEqual(ev["treatment_specialized"]["fn_count"], 0, ev["profile_id"])
            self.assertEqual(
                ev["treatment_specialized_lto_dwarf"]["fn_count"], 0, ev["profile_id"]
            )

    def test_progressive_ablation_lto_trap_and_dwarf_recovery(self) -> None:
        agg = self.report["aggregate"]
        sbom = agg["baseline_sbom"]
        sota = agg["baseline_sota"]
        gc = agg["treatment"]
        lto = agg["ablation_lto_naive_nm"]
        spec = agg["treatment_specialized"]
        splto = agg["treatment_specialized_lto_dwarf"]

        # Sound progressive reduction: SBOM -> SOTA -> Section-GC -> Specialized (+ LTO + DWARF)
        self.assertEqual(sbom["pruned_ratio"], 0.0)
        self.assertGreater(sota["pruned_ratio"], sbom["pruned_ratio"])
        self.assertGreater(gc["pruned_ratio"], sota["pruned_ratio"])
        self.assertGreater(spec["pruned_ratio"], gc["pruned_ratio"])
        self.assertEqual(splto["fn"], 0)
        self.assertLessEqual(splto["fp"], spec["fp"])
        self.assertLess(spec["fp"], gc["fp"])
        self.assertLess(gc["fp"], sota["fp"])

        # LTO Inlining Trap: naive post-LTO nm symbol scanning suffers non-zero FNs
        self.assertGreater(lto["fn"], 0)
        self.assertGreater(lto["fn_rate"], 0.0)
        # DWARF DW_TAG_inlined_subroutine recovery closes the LTO inlining trap
        self.assertGreater(agg["dwarf_recovered_symbol_instances"], 0)
        self.assertGreater(self.report["manifest_directive_loc"], 0)

    def test_arm_cortex_m33_elf_6_arm_report(self) -> None:
        self.assertTrue(
            ARM_REPORT_PATH.is_file(),
            f"Missing cross-compiled ARM Cortex-M33 ELF report: {ARM_REPORT_PATH}",
        )
        arm = json.loads(ARM_REPORT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(arm["target"], "arm-cm33")
        self.assertEqual(arm["profile_count"], 10)
        self.assertEqual(arm["cve_count"], 19)
        self.assertGreater(arm["manifest_directive_loc"], 0)

        agg = arm["aggregate"]
        for method in (
            "baseline_sbom",
            "baseline_sota",
            "treatment",
            "treatment_specialized",
            "treatment_specialized_lto_dwarf",
        ):
            self.assertEqual(agg[method]["fn"], 0, f"ARM {method} had false negatives!")
        self.assertGreater(agg["ablation_lto_naive_nm"]["fn"], 0)
        self.assertGreater(agg["dwarf_recovered_symbol_instances"], 0)

        # Flash and SRAM both strictly shrink under specialized + LTO + DWARF on ARM Cortex-M33
        self.assertLess(
            agg["total_specialized_lto_flash_bytes"],
            agg["total_specialized_flash_bytes"],
        )
        self.assertLess(
            agg["total_specialized_flash_bytes"],
            agg["total_pruned_flash_bytes"],
        )
        self.assertLess(
            agg["total_pruned_flash_bytes"],
            agg["total_baseline_flash_bytes"],
        )
        self.assertLess(
            agg["total_specialized_lto_sram_bytes"],
            agg["total_baseline_sram_bytes"],
        )


if __name__ == "__main__":
    unittest.main()
