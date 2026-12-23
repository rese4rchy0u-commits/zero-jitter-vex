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

## Hardware-in-the-Loop (HIL) Setup

- **Primary Verification (`L1-DOCKER-HOST` / `L2-QEMU-ARM`):** Whole-program ELF call-graph CVE pruning, MbedTLS/lwIP corpus evaluation, and ARM Cortex-M3 QEMU `icount` MPU jitter/MemManage fault probes run deterministically inside offline Docker (`docker-x86-arm64`).
- **Optional Silicon Extension (`L3-TEENSY41-PMU`):** Confirm ARMv7-M 16-region MPU enforcement overhead on physical silicon using a **Teensy 4.1 (NXP i.MX RT1062, ARM Cortex-M7 @ 600 MHz)** attached to `ubuntu-lab` (and optionally an ARM64 Linux zonal board such as Raspberry Pi 4 for live eBPF CO-RE overhead).

### Required & Optional Bench Hardware
| Component | Requirement | Purpose |
| :--- | :--- | :--- |
| `ubuntu-lab` + `arm-none-eabi-gcc` / `arm-none-eabi-size` | **Required** for ARM cross-build checks | Compiles bare-metal ARM Cortex-M ELF targets & measures Flash/ITCM/DTCM footprint |
| Teensy 4.1 (NXP i.MX RT1062) + data Micro-USB cable | Optional (`L3` silicon upgrade) | Measures real `ARM_DWT_CYCCNT` (`1.667 ns/cycle`) MPU switching jitter & MemManage fault trap |
| Raspberry Pi 4 / ARM64 Linux zonal board | Optional (`T3` eBPF extension) | Measures real kernel eBPF CO-RE syscall/SocketCAN sandboxing overhead |

### Host Setup on `ubuntu-lab` (Teensy 4.1 Toolchain & Permissions)
```bash
ssh ubuntu-lab '
  sudo apt-get update && sudo apt-get install -y \
    gcc-arm-none-eabi binutils-arm-none-eabi libnewlib-arm-none-eabi \
    libusb-dev git make gcc pipx can-utils iproute2 python3-serial
  pipx install platformio
  git clone https://github.com/PaulStoffregen/teensy_loader_cli /tmp/teensy_loader_cli || true
  make -C /tmp/teensy_loader_cli && sudo install -m 755 /tmp/teensy_loader_cli/teensy_loader_cli /usr/local/bin/
  curl -fsSL https://www.pjrc.com/teensy/00-teensy.rules | sudo tee /etc/udev/rules.d/00-teensy.rules >/dev/null
  sudo udevadm control --reload-rules && sudo udevadm trigger
  sudo usermod -aG dialout,plugdev $USER
'
```
*(Re-open SSH or reboot `ubuntu-lab` after `usermod` so the `dialout` group takes effect.)*

### Preflight, Execution & Missing-Setup Diagnostics
Run deterministic HIL preflight from `agent-ops` before dispatching silicon measurements:
```bash
./scripts/agentops.sh cli hil preflight --repo zero-jitter-vex
./scripts/agentops.sh cli hil run --repo zero-jitter-vex --trials 1000
```

- **Logs:** Every preflight check appends structured entries to `agent-ops/logs/hil_preflight.log` and writes `hil-preflight.json` + `hil-preflight.log` inside the run artifact directory.
- **Missing Setup Behavior (Fail-Closed, Zero Fabrication):** If any required check fails, `hil preflight` / `hil run` logs `[HIL-PREFLIGHT] [MISSING][REQUIRED] <check_id>` with detected host state and copy-paste remediation commands, and exits **`11` (`AWAITING_HIL_SETUP`)** without fabricating `L3-TEENSY41-PMU` silicon numbers.
