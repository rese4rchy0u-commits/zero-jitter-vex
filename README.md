# Zero-Jitter VEX: Compiler-in-the-Loop Vulnerability Pruning & Silicon-Enforced Sandboxing

Flagship research, artifact, physical HIL, and formal verification repository for **Zero-Jitter VEX** (targeted at IEEE S&P / ACM CCS / IEEE TDSC).

## Repository Layout
- `third_party/` — Pinned upstream embedded C libraries (`mbedtls` `v3.5.2`, `lwip` `STABLE-2_1_3_RELEASE`).
- `corpus/` — 10 automotive/CPS C firmware profiles (`p0`–`p9`), NVD-audited `cve_ground_truth.json` (19 verified NVD CVEs, 190 pairs), and 6-arm ablation `Makefile` supporting both **32-bit ARM Cortex-M33 Thumb-2 ELF (`TARGET=arm-cm33`)** and native host builds (`TARGET=host`) across 5 link modes (`baseline`, `pruned`, `lto`, `specialized`, `specialized_lto`) plus DWARF `DW_TAG_inlined_subroutine` recovery (`0` FNs with `-flto`, `-44.0%` ARM Flash, `-6.9%` SRAM).
- `benchmarks/qemu_jitter/` — Hardened bare-metal ARM Cortex-M3 (`mps2-an385`) firmware linking MbedTLS `v3.5.2` `sha256.c`, `asn1parse.c`, and a DNS wire parser with a `PushStack`-safe ARMv7-M MPU + `SVC #0` trampoline (`L2-QEMU-ICOUNT`), $O(1)$ bitmask & $O(D)$ ACL baselines, and **6 live adversarial hardware probes (`A1`–`A5`)**.
- `benchmarks/stm32u585_hil/` — Hardened bare-metal ARM Cortex-M33 (`r0p4`) physical silicon HIL firmware for **Arduino Uno Q (`STM32U585`, Bank 2 Flash `0x081E0000`)** with ARMv8-M PMSAv8 MPU + `PSPLIM` + `PRIVDEFENA=0` + preemption-safe critical section + `r3/r5-r12` scrubbing, hardware `DWT->CYCCNT` & `ICACHE->HMONR/MMONR` counters across 3 cache/wait-state regimes and 3 workloads (`SHA-256`, `ASN.1`, `DNS`), and **6 live hardware traps (`A1`, `A2`, `A3`, `A4a`, `A4b`, `A5`, 0 HardFaults)** (`L3-STM32U585-M33-PMU`).
- `formal/` — Machine-checked Lean 4 (`v4.16.0`) design-level formalization (`ZeroJitterVex/Soundness.lean`, **25 theorems**, **0 `sorry`**, zero custom axioms) covering VEX soundness, specialization monotonicity, bidirectional `PushStack` `PSPLIM`+`PRIVDEFENA=0` containment witnesses & proofs, `FixedPathGate` straight-line CFG, and `-icount shift=6` mod-5 phase-aligned injectivity + $\pm 1$-instruction unaligned bound.
- `src/` — Core pipeline (`models.py`, `pruner.py`, `sandbox.py`, `vex.py`, `pipeline.py`), corpus + DWARF analyzer (`corpus_analyzer.py`), QEMU harness (`qemu_jitter.py`), and STM32U585 HIL bridge (`stm32u585_hil.py`).
- `experiments/` — Reproducible runners (`run_phase1_corpus.py`, `run_phase2_qemu_jitter.py`, `run_phase4_unoq_hil.py`, `generate_paper_macros.py`, `generate_paper_figures.py`), captured 32-bit ARM Cortex-M33 ELF corpus dataset (`arm_cm33_corpus_results.json`), captured physical silicon dataset (`l3_unoq_m33_results.json`), and `hil_requirements.yaml`.
- `paper/` — 12-page IEEEtran conference manuscript (`main.tex`, `references.bib`, 4 vector PDF figures in `figures/`) grounded strictly in generated macros (`paper/generated/paper_metrics.tex`).
- `tests/` — Automated unit, Phase 1+3 ARM/host corpus, Phase 2 live QEMU, Phase 3 Lean 4, and Phase 4 L3 silicon evidence suites.

## Reproducing All Phases
```bash
# 1. Build 6-arm real MbedTLS v3.5.2 + lwIP 2.1.3 corpus (32-bit ARM Cortex-M33 ELF & native host)
make -C corpus TARGET=arm-cm33 -j4 all
python3 experiments/run_phase1_corpus.py --target arm-cm33 --out experiments/arm_cm33_corpus_results.json
make -C corpus -j4 all && python3 experiments/run_phase1_corpus.py --target host

# 2. Build & run hardened bare-metal ARM Cortex-M3 QEMU (-icount shift=6) multi-workload benchmark
make -C benchmarks/qemu_jitter all
python3 experiments/run_phase2_qemu_jitter.py

# 3. Build & capture physical Arduino Uno Q (STM32U585 Cortex-M33) L3 silicon telemetry
#    (flashes blank Bank 2 0x081E0000 via ubuntu-lab -> ADB -> OpenOCD SWD; leaves Bank 1 intact)
python3 experiments/run_phase4_unoq_hil.py --out experiments/l3_unoq_m33_results.json

# 4. Machine-check all 25 Lean 4 theorems (0 sorry, zero custom axioms)
lake -d formal build

# 5. Run full automated verification suite
python3 -m unittest discover -s tests -v

# 6. Regenerate grounded LaTeX macros, 4 vector PDF figures, and compile 12-page IEEEtran PDF
python3 experiments/generate_paper_macros.py
.venv/bin/python experiments/generate_paper_figures.py
cd paper && mkdir -p build && pdflatex -output-directory=build main.tex && BIBINPUTS=. bibtex build/main && pdflatex -output-directory=build main.tex && pdflatex -output-directory=build main.tex
```
