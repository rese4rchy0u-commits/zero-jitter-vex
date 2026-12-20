"""Deterministic end-to-end tests for Zero-Jitter VEX pipeline and attestation."""

from __future__ import annotations

from dataclasses import replace
import unittest

from src.models import (
    CallEdge,
    CallGraph,
    EdgeKind,
    FunctionNode,
    HardwareTarget,
    VexJustification,
    VexStatus,
    canonical_json,
)
from src.pipeline import PipelineConfig, ZeroJitterVexPipeline
from src.pruner import PruningConfig
from src.sandbox import ExecutionEvent
from src.vex import verify_vex_attestation


def _realistic_firmware_graph() -> CallGraph:
    nodes = (
        FunctionNode(
            symbol="rtos_main",
            module="kernel",
            code_size_bytes=256,
            is_entry_point=True,
        ),
        FunctionNode(
            symbol="tls_handshake",
            module="tls",
            code_size_bytes=1024,
            is_indirect_target=True,
            cves=("CVE-2025-1111",),
            capabilities=("net_socket", "crypto"),
        ),
        FunctionNode(
            symbol="legacy_ftp_handler",
            module="ftp",
            code_size_bytes=2048,
            cves=("CVE-2024-2222",),
            capabilities=("net_socket",),
        ),
        FunctionNode(
            symbol="dma_direct_poke",
            module="hal",
            code_size_bytes=128,
            cves=("CVE-2025-3333",),
            requires_unsandboxable_privilege=True,
        ),
        # Multi-symbol CVE: one unreachable, one reachable & exposed -> must be AFFECTED
        FunctionNode(
            symbol="shared_bug_dead",
            module="legacy",
            code_size_bytes=300,
            cves=("CVE-2025-4444",),
        ),
        FunctionNode(
            symbol="shared_bug_live_priv",
            module="hal",
            code_size_bytes=200,
            cves=("CVE-2025-4444",),
            requires_unsandboxable_privilege=True,
        ),
    )
    edges = (
        CallEdge(caller="rtos_main", callee="tls_handshake", kind=EdgeKind.DIRECT),
        CallEdge(caller="rtos_main", callee="dma_direct_poke", kind=EdgeKind.DIRECT),
        CallEdge(
            caller="rtos_main", callee="shared_bug_live_priv", kind=EdgeKind.DIRECT
        ),
        CallEdge(
            caller="rtos_main",
            callee="legacy_ftp_handler",
            kind=EdgeKind.DIRECT,
            guard_always_false=True,
        ),
    )
    return CallGraph(product_id="pkg:generic/ecu-rtos@3.4.0", nodes=nodes, edges=edges)


class TestZeroJitterVexPipeline(unittest.TestCase):
    def test_end_to_end_classifications_and_attestation(self) -> None:
        graph = _realistic_firmware_graph()
        pipeline = ZeroJitterVexPipeline(
            PipelineConfig(
                target=HardwareTarget.ARM64,
                pruning=PruningConfig(strip_pruned_code=True),
            )
        )
        result = pipeline.run(graph)

        self.assertTrue(result.attestation.valid)
        self.assertEqual(result.policy.transition_jitter_cycles, 0)

        by_cve = {stmt.cve_id: stmt for stmt in result.vex_document.statements}
        self.assertEqual(
            set(by_cve.keys()),
            {"CVE-2024-2222", "CVE-2025-1111", "CVE-2025-3333", "CVE-2025-4444"},
        )

        # Unreachable & stripped -> not_affected / vulnerable_code_not_present
        self.assertEqual(by_cve["CVE-2024-2222"].status, VexStatus.NOT_AFFECTED)
        self.assertEqual(
            by_cve["CVE-2024-2222"].justification,
            VexJustification.VULNERABLE_CODE_NOT_PRESENT,
        )

        # Reachable & silicon-sandboxed -> not_affected / inline_mitigations_already_exist
        self.assertEqual(by_cve["CVE-2025-1111"].status, VexStatus.NOT_AFFECTED)
        self.assertEqual(
            by_cve["CVE-2025-1111"].justification,
            VexJustification.INLINE_MITIGATIONS_ALREADY_EXIST,
        )
        self.assertEqual(len(by_cve["CVE-2025-1111"].enforcement_domains), 1)

        # Reachable & unsandboxable -> affected / none (fail-closed)
        self.assertEqual(by_cve["CVE-2025-3333"].status, VexStatus.AFFECTED)
        self.assertEqual(by_cve["CVE-2025-3333"].justification, VexJustification.NONE)

        # Split CVE (1 pruned + 1 exposed) -> conservatively affected
        self.assertEqual(by_cve["CVE-2025-4444"].status, VexStatus.AFFECTED)
        self.assertEqual(by_cve["CVE-2025-4444"].justification, VexJustification.NONE)

        metrics = result.summary_metrics()
        self.assertEqual(metrics["vex_total_cves"], 4)
        self.assertEqual(metrics["vex_not_affected"], 2)
        self.assertEqual(metrics["vex_affected"], 2)
        self.assertTrue(metrics["attestation_valid"])

    def test_unstripped_pruned_code_uses_not_in_execute_path_justification(self) -> None:
        graph = _realistic_firmware_graph()
        pipeline = ZeroJitterVexPipeline(
            PipelineConfig(
                target=HardwareTarget.X86_64,
                pruning=PruningConfig(strip_pruned_code=False),
            )
        )
        result = pipeline.run(graph)
        by_cve = {stmt.cve_id: stmt for stmt in result.vex_document.statements}
        self.assertEqual(
            by_cve["CVE-2024-2222"].justification,
            VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH,
        )

    def test_deterministic_reproducibility_across_permuted_inputs(self) -> None:
        graph_a = _realistic_firmware_graph()
        graph_b = CallGraph(
            product_id=graph_a.product_id,
            nodes=tuple(reversed(graph_a.nodes)),
            edges=tuple(reversed(graph_a.edges)),
        )
        pipeline = ZeroJitterVexPipeline()
        res_a = pipeline.run(graph_a)
        res_b = pipeline.run(graph_b)

        self.assertEqual(
            canonical_json(res_a.vex_document.to_dict()),
            canonical_json(res_b.vex_document.to_dict()),
        )
        self.assertEqual(res_a.vex_document.digest(), res_b.vex_document.digest())

    def test_attestation_detects_tampered_vex_statement(self) -> None:
        graph = _realistic_firmware_graph()
        result = ZeroJitterVexPipeline().run(graph)

        # Tamper with CVE-2025-3333 by flipping AFFECTED -> NOT_AFFECTED
        tampered_statements = tuple(
            replace(stmt, status=VexStatus.NOT_AFFECTED)
            if stmt.cve_id == "CVE-2025-3333"
            else stmt
            for stmt in result.vex_document.statements
        )
        tampered_doc = replace(result.vex_document, statements=tampered_statements)

        attestation = verify_vex_attestation(tampered_doc, graph, result.policy)
        self.assertFalse(attestation.valid)
        self.assertTrue(
            any("CVE-2025-3333" in err for err in attestation.errors),
            msg=f"Expected CVE-2025-3333 tamper error, got {attestation.errors}",
        )

    def test_pipeline_with_execution_trace_simulation(self) -> None:
        graph = _realistic_firmware_graph()
        pipeline = ZeroJitterVexPipeline(PipelineConfig(target=HardwareTarget.X86_64))
        trace = (
            ExecutionEvent(
                caller="rtos_main",
                callee="tls_handshake",
                edge_kind=EdgeKind.DIRECT,
                memory_region="sandbox_1_arena",
                syscall="getrandom",
            ),
        )
        result = pipeline.run(graph, trace=trace)
        self.assertIsNotNone(result.simulation)
        assert result.simulation is not None
        self.assertTrue(result.simulation.passed)
        self.assertEqual(result.simulation.jitter_cycles, 0)
        self.assertEqual(result.summary_metrics()["simulation"]["passed"], True)


if __name__ == "__main__":
    unittest.main()
