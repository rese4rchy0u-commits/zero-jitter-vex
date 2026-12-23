"""Phase 3 formal verification tests: machine-checked Lean 4 soundness proofs."""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FORMAL_DIR = REPO_ROOT / "formal"
SOUNDNESS_LEAN = FORMAL_DIR / "ZeroJitterVex" / "Soundness.lean"
HAS_LAKE = shutil.which("lake") is not None

THEOREMS = (
    # Section 1: Call-graph reachability & VEX soundness
    "ZeroJitterVex.validTrace_mem_reachable",
    "ZeroJitterVex.vex_not_affected_zero_fn",
    # Section 2: Profile-capability specialization monotonicity
    "ZeroJitterVex.specialization_preserves_active_reachability",
    "ZeroJitterVex.specialization_no_false_negatives",
    # Section 3: ARMv7-M unprivileged MPU isolation
    "ZeroJitterVex.mpu_blocks_unpriv_secret_data",
    "ZeroJitterVex.mpu_blocks_unpriv_mmio_data",
    "ZeroJitterVex.mpu_blocks_unpriv_nx_exec",
    "ZeroJitterVex.mpu_unpriv_any_step_preserves_secret",
    # Section 3b: ARMv7-M/v8-M privileged hardware PushStack + PSPLIM + PRIVDEFENA
    "ZeroJitterVex.privWriteAllowed_hardened_iff",
    "ZeroJitterVex.frameWriteAllowed_hardened_bounds",
    "ZeroJitterVex.naive_pushstack_vulnerable_witness",
    "ZeroJitterVex.psplim_without_privdefena_off_vulnerable_witness",
    "ZeroJitterVex.hardened_pushstack_preserves_trusted_state",
    # Section 4 & 4b: Constant-path gate CFG (FixedPathGate) & zero-jitter
    "ZeroJitterVex.listMin_const",
    "ZeroJitterVex.listMax_const",
    "ZeroJitterVex.all_eq_implies_zero_jitter",
    "ZeroJitterVex.stepStraightLine_retiredInsns",
    "ZeroJitterVex.execStraightLine_retiredInsns",
    "ZeroJitterVex.fixed_gate_constant_cost",
    "ZeroJitterVex.fixed_gate_zero_jitter",
    # Section 5: QEMU -icount shift=6 absolute injectivity & delta phase-ambiguity bounds
    "ZeroJitterVex.icount_shift6_strict_mono",
    "ZeroJitterVex.icount_shift6_injective",
    "ZeroJitterVex.icount_shift6_delta_aligned_injective",
    "ZeroJitterVex.icount_shift6_delta_unaligned_bound",
    "ZeroJitterVex.icount_shift6_unaligned_collision_example",
)

ALLOWED_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}


class TestPhase3FormalProofs(unittest.TestCase):
    def test_soundness_file_contains_no_sorry_or_custom_axioms(self) -> None:
        self.assertTrue(SOUNDNESS_LEAN.is_file())
        src = SOUNDNESS_LEAN.read_text(encoding="utf-8")
        # Strip Lean block comments (/- ... -/) and line comments (--) before scanning
        no_blocks = re.sub(r"/-.*?-/", "", src, flags=re.S)
        code_lines = [
            line.strip()
            for line in no_blocks.splitlines()
            if not line.strip().startswith("--")
        ]
        joined = "\n".join(code_lines)
        self.assertNotRegex(joined, r"(?m)^\s*axiom\s+")
        self.assertNotRegex(joined, r"\bsorry\b")

    @unittest.skipUnless(HAS_LAKE, "Requires Lean 4 `lake` in PATH")
    def test_lake_build_and_axiom_audit_pass(self) -> None:
        build_proc = subprocess.run(
            ["lake", "build"],
            cwd=FORMAL_DIR,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(
            build_proc.returncode,
            0,
            f"lake build failed:\n{build_proc.stdout}\n{build_proc.stderr}",
        )

        axiom_script = "import ZeroJitterVex.Soundness\n" + "\n".join(
            f"#print axioms {thm}" for thm in THEOREMS
        ) + "\n"
        ax_proc = subprocess.run(
            ["lake", "env", "lean", "--stdin"],
            cwd=FORMAL_DIR,
            input=axiom_script,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(ax_proc.returncode, 0, ax_proc.stderr)

        for thm in THEOREMS:
            self.assertIn(f"'{thm}'", ax_proc.stdout)

        for line in ax_proc.stdout.splitlines():
            if "depends on axioms:" in line:
                bracket = line.split("[", 1)[1].rsplit("]", 1)[0]
                used = {tok.strip() for tok in bracket.split(",") if tok.strip()}
                self.assertTrue(
                    used.issubset(ALLOWED_AXIOMS),
                    f"Unexpected non-standard axiom in line: {line}",
                )


if __name__ == "__main__":
    unittest.main()
