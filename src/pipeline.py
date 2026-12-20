"""End-to-end vertical slice pipeline for Zero-Jitter VEX.

Orchestrates:
1. Compiler-in-the-loop call-graph pruning
2. Silicon-enforced sandbox policy compilation (x86_64 MPK/CET or arm64 MTE/BTI)
3. Deterministic OpenVEX document generation & attestation verification
4. Optional execution trace & adversarial probe simulation
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.models import (
    CallGraph,
    HardwareTarget,
    SiliconSandboxPolicy,
    VexDocument,
    VexStatus,
)
from src.pruner import CallGraphPruner, PruningConfig, PruningResult
from src.sandbox import (
    ExecutionEvent,
    SiliconSandboxCompiler,
    SiliconSandboxSimulator,
    SimulationReport,
)
from src.vex import (
    AttestationResult,
    DEFAULT_AUTHOR,
    DEFAULT_TIMESTAMP,
    VexGenerator,
    verify_vex_attestation,
)


@dataclass(frozen=True)
class PipelineConfig:
    """Configuration for the Zero-Jitter VEX end-to-end pipeline."""

    target: HardwareTarget = HardwareTarget.X86_64
    pruning: PruningConfig = PruningConfig()
    max_wcet_overhead_cycles: int | None = None
    author: str = DEFAULT_AUTHOR
    timestamp: str = DEFAULT_TIMESTAMP


@dataclass(frozen=True)
class PipelineResult:
    """Complete, serializable output of a Zero-Jitter VEX pipeline run."""

    pruning: PruningResult
    policy: SiliconSandboxPolicy
    vex_document: VexDocument
    attestation: AttestationResult
    simulation: SimulationReport | None = None

    def summary_metrics(self) -> dict[str, Any]:
        not_affected = sum(
            1
            for s in self.vex_document.statements
            if s.status == VexStatus.NOT_AFFECTED
        )
        affected = sum(
            1 for s in self.vex_document.statements if s.status == VexStatus.AFFECTED
        )
        metrics: dict[str, Any] = {
            "product_id": self.vex_document.product_id,
            "target": self.policy.target.value,
            "pruning": self.pruning.to_metrics(),
            "sandbox_domains": sum(
                1 for d in self.policy.domains if d.hardware_key > 0
            ),
            "transition_jitter_cycles": self.policy.transition_jitter_cycles,
            "vex_total_cves": len(self.vex_document.statements),
            "vex_not_affected": not_affected,
            "vex_affected": affected,
            "attestation_valid": self.attestation.valid,
            "vex_document_digest": self.vex_document.digest(),
        }
        if self.simulation is not None:
            metrics["simulation"] = self.simulation.to_dict()
        return metrics


class ZeroJitterVexPipeline:
    """Runs the complete Zero-Jitter VEX vertical slice deterministically."""

    def __init__(self, config: PipelineConfig | None = None) -> None:
        self.config = config or PipelineConfig()
        self.pruner = CallGraphPruner(self.config.pruning)
        self.compiler = SiliconSandboxCompiler(
            target=self.config.target,
            max_wcet_overhead_cycles=self.config.max_wcet_overhead_cycles,
        )
        self.vex_generator = VexGenerator(
            author=self.config.author,
            timestamp=self.config.timestamp,
        )

    def run(
        self,
        graph: CallGraph,
        trace: tuple[ExecutionEvent, ...] | list[ExecutionEvent] | None = None,
    ) -> PipelineResult:
        pruning = self.pruner.prune(graph)
        policy = self.compiler.compile(pruning)
        vex_document = self.vex_generator.generate(graph, pruning, policy)
        attestation = verify_vex_attestation(vex_document, graph, policy)
        if not attestation.valid:
            raise RuntimeError(
                f"Internal attestation failure: {'; '.join(attestation.errors)}"
            )

        simulation: SimulationReport | None = None
        if trace is not None:
            simulator = SiliconSandboxSimulator(policy)
            simulation = simulator.evaluate_trace(trace)

        return PipelineResult(
            pruning=pruning,
            policy=policy,
            vex_document=vex_document,
            attestation=attestation,
            simulation=simulation,
        )
