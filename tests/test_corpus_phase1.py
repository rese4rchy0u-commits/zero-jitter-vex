"""Phase 1 + Phase 3 integration & ground-truth tests for MbedTLS v3.5.2 + lwIP 2.1.3 corpus."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

from src.corpus_analyzer import evaluate_corpus, load_ground_truth

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "corpus"
BIN_DIR = REPO_ROOT / "build" / "corpus" / "bin"


class TestPhase1RealCorpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gt = load_ground_truth(CORPUS_DIR / "cve_ground_truth.json")
        expected_bins = [
            BIN_DIR / f"{p['id']}_{mode}"
            for p in cls.gt["profiles"]
            for mode in ("baseline", "pruned", "lto", "specialized")
        ]
        if not all(b.is_file() for b in expected_bins):
            subprocess.run(
                ["make", "-C", str(CORPUS_DIR), "-j2", "all"],
                check=True,
                capture_output=True,
                text=True,
            )
        cls.report = evaluate_corpus(REPO_ROOT)

    def test_ground_truth_cves_exist_in_vendored_sources(self) -> None:
        self.assertGreaterEqual(len(self.gt["cves"]), 18)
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
            for pid in cve["affected_profiles"]:
                self.assertIn(pid, profile_ids)

    def test_all_compiled_binaries_execute_cleanly(self) -> None:
        for p in self.gt["profiles"]:
            pid = p["id"]
            for mode in ("baseline", "pruned", "lto", "specialized"):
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

    def test_zero_false_negatives_for_sound_methods(self) -> None:
        agg = self.report["aggregate"]
        for method in (
            "baseline_sbom",
            "baseline_sota",
            "treatment",
            "treatment_specialized",
        ):
            self.assertEqual(agg[method]["fn"], 0, f"{method} had false negatives!")
            self.assertEqual(agg[method]["fn_rate"], 0.0)

        for ev in self.report["profiles"]:
            self.assertEqual(ev["treatment"]["fn_count"], 0, ev["profile_id"])
            self.assertEqual(ev["treatment_specialized"]["fn_count"], 0, ev["profile_id"])

    def test_progressive_ablation_and_lto_inlining_trap(self) -> None:
        agg = self.report["aggregate"]
        sbom = agg["baseline_sbom"]
        sota = agg["baseline_sota"]
        gc = agg["treatment"]
        lto = agg["ablation_lto_naive_nm"]
        spec = agg["treatment_specialized"]

        # Sound progressive reduction: SBOM -> SOTA -> Section-GC -> Specialized
        self.assertEqual(sbom["pruned_ratio"], 0.0)
        self.assertGreater(sota["pruned_ratio"], sbom["pruned_ratio"])
        self.assertGreater(gc["pruned_ratio"], sota["pruned_ratio"])
        self.assertGreater(spec["pruned_ratio"], gc["pruned_ratio"])
        self.assertLess(spec["fp"], gc["fp"])
        self.assertLess(gc["fp"], sota["fp"])

        # Binary size shrinks progressively from baseline -> pruned -> specialized
        self.assertLess(agg["total_specialized_bytes"], agg["total_pruned_bytes"])
        self.assertLess(agg["total_pruned_bytes"], agg["total_baseline_bytes"])

        # LTO Inlining Trap: naive post-LTO nm symbol scanning suffers non-zero FNs
        self.assertGreater(lto["fn"], 0)
        self.assertGreater(lto["fn_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
