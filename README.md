# Zero-Jitter VEX: Compiler-in-the-Loop Vulnerability Pruning & Silicon-Enforced Sandboxing

Flagship research, artifact, physical HIL, and formal verification repository for **Zero-Jitter VEX** (targeted at IEEE S&P / ACM CCS / IEEE TDSC).

## Repository Layout
- `third_party/` — Pinned upstream embedded C libraries (`mbedtls` `v3.5.2`, `lwip` `STABLE-2_1_3_RELEASE`).
- `corpus/` — 10 executable automotive/CPS C firmware profiles (`p0`–`p9`), `cve_ground_truth.json` (19 verified NVD CVEs, 190 pairs), and 5-arm ablation `Makefile` (`baseline`, `pruned`, `lto`, `specialized`).
- `benchmarks/qemu_jitter/` — Bare-metal ARM Cortex-M3 (`mps2-an385`) firmware linking MbedTLS `v3.5.2` `sha256.c` with an ARMv7-M MPU + `SVC #0` trampoline (`L2-QEMU-ICOUNT`) and 3 live `MemManage` fault probes.
- `benchmarks/stm32u585_hil/` — Bare-metal ARM Cortex-M33 (`r0p4`) physical silicon HIL firmware for **Arduino Uno Q (`STM32U585`, Bank 2 Flash `0x081E0000`)** with ARMv8-M PMSAv8 MPU, hardware `DWT->CYCCNT`, hardware `ICACHE->HMONR`/`MMONR` hit/miss counters across 3 cache/wait-state regimes, and 3 live `MemManage` traps (`L3-STM32U585-M33-PMU`).
- `formal/` — Machine-checked Lean 4 (`v4.16.0`) formalization (`ZeroJitterVex/Soundness.lean`, 8 theorems, 0 `sorry`, zero custom axioms).
- `src/` — Core pipeline (`models.py`, `pruner.py`, `sandbox.py`, `vex.py`, `pipeline.py`), corpus analyzer (`corpus_analyzer.py`), QEMU harness (`qemu_jitter.py`), and STM32U585 HIL bridge (`stm32u585_hil.py`).
- `experiments/` — Reproducible runners (`run_phase1_corpus.py`, `run_phase2_qemu_jitter.py`, `run_phase4_unoq_hil.py`, `generate_paper_macros.py`, `generate_paper_figures.py`), captured physical silicon dataset (`l3_unoq_m33_results.json`), and `hil_requirements.yaml`.
- `paper/` — 10-page IEEEtran conference manuscript (`main.tex`, `references.bib`, vector PDF figures in `figures/`) grounded strictly in generated macros (`paper/generated/paper_metrics.tex`).
- `tests/` — Automated unit, Phase 1+3 corpus, Phase 2 live QEMU, Phase 3 Lean 4, and Phase 4 L3 silicon evidence suites.

## Reproducing All Phases
```bash
# 1. Build 5-arm real MbedTLS v3.5.2 + lwIP 2.1.3 corpus (40 binaries)
make -C corpus -j4 all
python3 experiments/run_phase1_corpus.py

# 2. Build & run bare-metal ARM Cortex-M3 QEMU (-icount shift=6) MPU jitter benchmark
make -C benchmarks/qemu_jitter all
python3 experiments/run_phase2_qemu_jitter.py

# 3. Build & capture physical Arduino Uno Q (STM32U585 Cortex-M33) L3 silicon telemetry
#    (flashes blank Bank 2 0x081E0000 via ubuntu-lab -> ADB -> OpenOCD SWD; leaves Bank 1 intact)
python3 experiments/run_phase4_unoq_hil.py --out experiments/l3_unoq_m33_results.json

# 4. Machine-check all 8 Lean 4 soundness, MPU, zero-jitter & icount theorems
lake -d formal build

# 5. Run full automated verification suite (30 tests)
python3 -m unittest discover -s tests -v

# 6. Regenerate grounded LaTeX macros, 4 vector PDF figures, and compile 10-page IEEEtran PDF
python3 experiments/generate_paper_macros.py
.venv/bin/python experiments/generate_paper_figures.py
cd paper && mkdir -p build && pdflatex -output-directory=build main.tex && BIBINPUTS=. bibtex build/main && pdflatex -output-directory=build main.tex && pdflatex -output-directory=build main.tex
```
