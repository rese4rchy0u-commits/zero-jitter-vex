# Zero-Jitter VEX: Compiler-in-the-Loop Call-Graph Pruning & Silicon-Enforced Sandboxing (`zero-jitter-vex`)

Flagship research, experiment, and product repository orchestrated externally by `agent-ops`.

- **Objective:** `zero-jitter-vex`
- **Target Venues:** IEEE S&P / ACM CCS / IEEE TDSC
- **Hardware Target:** `docker-x86-arm64`
- **Default Compute Target:** `mac-docker`

## Structure
- `repo_manifest.yaml` — Declarative contract read by `agent-ops` (`merge_gate.py`, `deliverables.py`).
- `specs/` — Approved `design.md`, `tasks.json` DAGs, and locked `falsification_rules.json`.
- `src/` — Product & core mechanism implementation.
- `experiments/` — `harness.yaml`, SOTA baselines, adaptive adversary probes, and ablations.
- `tests/` — Unit/integration suites (`tests/locked/` is immutable to worker branches).
- `paper/` — LaTeX manuscript importing `paper/generated/metrics_macros.tex` compiled strictly from `results.json`.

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
