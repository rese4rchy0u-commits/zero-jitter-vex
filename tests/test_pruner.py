"""Deterministic unit tests for compiler-in-the-loop call-graph pruning."""

from __future__ import annotations

import unittest

from src.models import CallEdge, CallGraph, EdgeKind, FunctionNode
from src.pruner import CallGraphPruner, PruningConfig


def _sample_graph() -> CallGraph:
    nodes = (
        FunctionNode(
            symbol="main",
            module="core",
            code_size_bytes=200,
            is_entry_point=True,
        ),
        FunctionNode(
            symbol="parse_packet",
            module="net",
            code_size_bytes=500,
            is_indirect_target=True,
            cves=("CVE-2025-1001",),
            capabilities=("net_socket",),
        ),
        FunctionNode(
            symbol="legacy_xml_parse",
            module="xml",
            code_size_bytes=1200,
            cves=("CVE-2024-9999",),
            capabilities=("fs_read",),
        ),
        FunctionNode(
            symbol="debug_shell",
            module="debug",
            code_size_bytes=300,
            cves=("CVE-2025-2002",),
            requires_unsandboxable_privilege=True,
        ),
        FunctionNode(
            symbol="unverified_cb",
            module="plugin",
            code_size_bytes=400,
            is_indirect_target=False,
            cves=("CVE-2025-3003",),
            capabilities=("crypto",),
        ),
    )
    edges = (
        CallEdge(caller="main", callee="parse_packet", kind=EdgeKind.DIRECT),
        CallEdge(
            caller="main",
            callee="debug_shell",
            kind=EdgeKind.DIRECT,
            guard_always_false=True,
        ),
        CallEdge(
            caller="parse_packet",
            callee="unverified_cb",
            kind=EdgeKind.CALLBACK,
            cfi_verified=False,
        ),
    )
    return CallGraph(product_id="pkg:generic/router-fw@1.0.0", nodes=nodes, edges=edges)


class TestCallGraphPruner(unittest.TestCase):
    def test_prunes_unreachable_and_constant_false_guarded_edges(self) -> None:
        graph = _sample_graph()
        result = CallGraphPruner().prune(graph)

        self.assertEqual(result.pruned_symbols, ("debug_shell", "legacy_xml_parse"))
        self.assertEqual(
            result.retained_symbols, ("main", "parse_packet", "unverified_cb")
        )
        # Fail-closed default: unverified indirect callback is retained and sandboxed
        self.assertEqual(result.sandbox_candidates, ("parse_packet", "unverified_cb"))
        self.assertEqual(result.unsandboxable_vulnerable, ())
        self.assertEqual(result.total_code_bytes, 2600)
        self.assertEqual(result.pruned_code_bytes, 1500)
        self.assertEqual(result.retained_code_bytes, 1100)
        self.assertAlmostEqual(
            result.attack_surface_reduction_ratio, 1500 / 2600, places=6
        )

    def test_strict_cfi_pruning_eliminates_unverified_indirect_targets(self) -> None:
        graph = _sample_graph()
        pruner = CallGraphPruner(PruningConfig(strict_cfi_pruning=True))
        result = pruner.prune(graph)

        self.assertEqual(
            result.pruned_symbols,
            ("debug_shell", "legacy_xml_parse", "unverified_cb"),
        )
        self.assertEqual(result.retained_symbols, ("main", "parse_packet"))
        self.assertEqual(result.sandbox_candidates, ("parse_packet",))

    def test_unsandboxable_reachable_vulnerability_flagged(self) -> None:
        graph = CallGraph(
            product_id="pkg:generic/kernel-helper@1.0",
            nodes=(
                FunctionNode(symbol="entry", module="core", code_size_bytes=100, is_entry_point=True),
                FunctionNode(
                    symbol="raw_mmio_write",
                    module="drv",
                    code_size_bytes=250,
                    cves=("CVE-2025-4444",),
                    requires_unsandboxable_privilege=True,
                ),
            ),
            edges=(CallEdge(caller="entry", callee="raw_mmio_write"),),
        )
        result = CallGraphPruner().prune(graph)
        self.assertEqual(result.sandbox_candidates, ())
        self.assertEqual(result.unsandboxable_vulnerable, ("raw_mmio_write",))

    def test_fail_closed_on_missing_entry_points_or_empty_graph(self) -> None:
        empty = CallGraph(product_id="pkg:generic/empty@0.1", nodes=(), edges=())
        with self.assertRaises(ValueError):
            CallGraphPruner().prune(empty)

        no_entry = CallGraph(
            product_id="pkg:generic/no-entry@0.1",
            nodes=(FunctionNode(symbol="orphan", module="m", code_size_bytes=64),),
            edges=(),
        )
        with self.assertRaises(ValueError):
            CallGraphPruner().prune(no_entry)

    def test_input_order_invariance(self) -> None:
        graph_a = _sample_graph()
        graph_b = CallGraph(
            product_id=graph_a.product_id,
            nodes=tuple(reversed(graph_a.nodes)),
            edges=tuple(reversed(graph_a.edges)),
        )
        res_a = CallGraphPruner().prune(graph_a)
        res_b = CallGraphPruner().prune(graph_b)
        self.assertEqual(res_a.original_digest, res_b.original_digest)
        self.assertEqual(res_a.pruned_graph.digest(), res_b.pruned_graph.digest())
        self.assertEqual(res_a.to_metrics(), res_b.to_metrics())


if __name__ == "__main__":
    unittest.main()
