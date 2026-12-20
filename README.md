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
