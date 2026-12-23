# Zero-Jitter VEX: Compiler-in-the-Loop Vulnerability Pruning & Silicon-Enforced Sandboxing

Flagship research, artifact, and formal verification repository for **Zero-Jitter VEX** (targeted at IEEE S&P / ACM CCS / IEEE TDSC).

## Repository Layout
- `third_party/` — Pinned upstream embedded C libraries (`mbedtls` `v3.5.2`, `lwip` `STABLE-2_1_3_RELEASE`).
- `corpus/` — 10 executable automotive/CPS C firmware profiles (`p0`–`p9`), `cve_ground_truth.json` (19 verified NVD CVEs, 190 pairs), and 5-arm ablation `Makefile` (`baseline`, `pruned`, `lto`, `specialized`).
- `benchmarks/qemu_jitter/` — Bare-metal ARM Cortex-M3 (`mps2-an385`) firmware linking MbedTLS `v3.5.2` `sha256.c` with a constant-instruction-path ARMv7-M MPU + `SVC #0` trampoline and 3 live `MemManage` fault probes.
- `formal/` — Machine-checked Lean 4 (`v4.16.0`) formalization (`ZeroJitterVex/Soundness.lean`, 8 theorems, 0 `sorry`, zero custom axioms).
- `src/` — Core pipeline (`models.py`, `pruner.py`, `sandbox.py`, `vex.py`, `pipeline.py`), corpus analyzer (`corpus_analyzer.py`), and QEMU `-icount` benchmark harness (`qemu_jitter.py`).
- `experiments/` — Reproducible runners (`run_phase1_corpus.py`, `run_phase2_qemu_jitter.py`, `generate_paper_macros.py`).
- `paper/` — IEEEtran conference manuscript (`main.tex`, `references.bib`) grounded strictly in generated macros (`paper/generated/paper_metrics.tex`).
- `tests/` — Automated unit, Phase 1+3 corpus, Phase 2 live QEMU, and Phase 3 Lean 4 verification suites.

## Reproducing All Phases
```bash
# 1. Build 5-arm real MbedTLS v3.5.2 + lwIP 2.1.3 corpus (40 binaries)
make -C corpus -j4 all
python3 experiments/run_phase1_corpus.py

# 2. Build & run bare-metal ARM Cortex-M3 QEMU (-icount shift=6) MPU jitter benchmark
make -C benchmarks/qemu_jitter all
python3 experiments/run_phase2_qemu_jitter.py

# 3. Machine-check all 8 Lean 4 soundness, MPU, zero-jitter & icount theorems
lake -d formal build

# 4. Run full automated verification suite
python3 -m unittest discover -s tests -v

# 5. Regenerate grounded LaTeX macros and compile IEEEtran PDF
python3 experiments/generate_paper_macros.py
cd paper && mkdir -p build && pdflatex -output-directory=build main.tex && BIBINPUTS=. bibtex build/main && pdflatex -output-directory=build main.tex && pdflatex -output-directory=build main.tex
```
