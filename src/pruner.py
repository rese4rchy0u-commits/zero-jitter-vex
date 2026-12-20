"""Compiler-in-the-Loop Call-Graph Pruning engine.

Performs deterministic whole-program reachability analysis over compiler IR call
graphs, stripping provably unreachable symbols and constant-folded dead edges
while failing closed on unverified indirect call edges unless strict CFI pruning
is explicitly enabled.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from src.models import CallEdge, CallGraph, EdgeKind, FunctionNode


@dataclass(frozen=True)
class PruningConfig:
    """Configuration governing compiler-in-the-loop call-graph pruning."""

    strip_pruned_code: bool = True
    strict_cfi_pruning: bool = False
    isolate_indirect_targets: bool = True


@dataclass(frozen=True)
class PruningResult:
    """Deterministic output of call-graph pruning."""

    original_digest: str
    pruned_graph: CallGraph
    pruned_symbols: tuple[str, ...]
    retained_symbols: tuple[str, ...]
    sandbox_candidates: tuple[str, ...]
    unsandboxable_vulnerable: tuple[str, ...]
    pruned_edges: tuple[CallEdge, ...]
    retained_edges: tuple[CallEdge, ...]
    total_code_bytes: int
    pruned_code_bytes: int
    retained_code_bytes: int
    strip_pruned_code: bool

    @property
    def attack_surface_reduction_ratio(self) -> float:
        if self.total_code_bytes == 0:
            return 0.0
        return self.pruned_code_bytes / self.total_code_bytes

    def to_metrics(self) -> dict[str, Any]:
        return {
            "total_symbols": len(self.pruned_symbols) + len(self.retained_symbols),
            "pruned_symbols": len(self.pruned_symbols),
            "retained_symbols": len(self.retained_symbols),
            "sandbox_candidates": len(self.sandbox_candidates),
            "unsandboxable_vulnerable": len(self.unsandboxable_vulnerable),
            "total_code_bytes": self.total_code_bytes,
            "pruned_code_bytes": self.pruned_code_bytes,
            "retained_code_bytes": self.retained_code_bytes,
            "attack_surface_reduction_ratio": round(
                self.attack_surface_reduction_ratio, 6
            ),
        }


class CallGraphPruner:
    """Deterministic reachability pruner operating on compiler CallGraph IR."""

    def __init__(self, config: PruningConfig | None = None) -> None:
        self.config = config or PruningConfig()

    def _edge_is_active(
        self, edge: CallEdge, nodes: dict[str, FunctionNode]
    ) -> bool:
        if edge.guard_always_false:
            return False
        if edge.kind in (EdgeKind.INDIRECT, EdgeKind.VIRTUAL, EdgeKind.CALLBACK):
            callee = nodes[edge.callee]
            if self.config.strict_cfi_pruning:
                return edge.cfi_verified and callee.is_indirect_target
            # Fail-closed default: retain unverified indirect edges so we never
            # falsely declare a reachable vulnerability as not_affected.
            return True
        return True

    def prune(self, graph: CallGraph) -> PruningResult:
        if not graph.nodes:
            raise ValueError("Cannot prune an empty CallGraph")

        entry_points = graph.entry_points()
        if not entry_points:
            raise ValueError(
                "CallGraph has no entry points; refusing to prune all symbols (fail-closed)"
            )

        nodes = graph.node_map()
        adjacency: dict[str, list[CallEdge]] = {s: [] for s in nodes}
        inactive_edges: list[CallEdge] = []

        for edge in graph.edges:
            if self._edge_is_active(edge, nodes):
                adjacency[edge.caller].append(edge)
            else:
                inactive_edges.append(edge)

        reachable: set[str] = set(entry_points)
        reached_via_indirect: set[str] = set()
        queue: deque[str] = deque(entry_points)

        while queue:
            current = queue.popleft()
            for edge in adjacency[current]:
                if edge.kind in (
                    EdgeKind.INDIRECT,
                    EdgeKind.VIRTUAL,
                    EdgeKind.CALLBACK,
                ):
                    reached_via_indirect.add(edge.callee)
                if edge.callee not in reachable:
                    reachable.add(edge.callee)
                    queue.append(edge.callee)

        retained_symbols = tuple(sorted(reachable))
        pruned_symbols = tuple(sorted(set(nodes.keys()) - reachable))

        retained_edges: list[CallEdge] = []
        pruned_edges: list[CallEdge] = list(inactive_edges)
        for edge in graph.edges:
            if edge in inactive_edges:
                continue
            if edge.caller in reachable and edge.callee in reachable:
                retained_edges.append(edge)
            else:
                pruned_edges.append(edge)

        sandbox_candidates: list[str] = []
        unsandboxable_vulnerable: list[str] = []
        for sym in retained_symbols:
            node = nodes[sym]
            needs_isolation = bool(node.cves) or (
                self.config.isolate_indirect_targets and sym in reached_via_indirect
            )
            if not needs_isolation:
                continue
            if node.requires_unsandboxable_privilege:
                if node.cves:
                    unsandboxable_vulnerable.append(sym)
            else:
                sandbox_candidates.append(sym)

        pruned_graph = CallGraph(
            product_id=graph.product_id,
            nodes=tuple(nodes[s] for s in retained_symbols),
            edges=tuple(retained_edges),
        )

        total_bytes = sum(n.code_size_bytes for n in graph.nodes)
        pruned_bytes = sum(nodes[s].code_size_bytes for s in pruned_symbols)
        retained_bytes = total_bytes - pruned_bytes

        return PruningResult(
            original_digest=graph.digest(),
            pruned_graph=pruned_graph,
            pruned_symbols=pruned_symbols,
            retained_symbols=retained_symbols,
            sandbox_candidates=tuple(sorted(sandbox_candidates)),
            unsandboxable_vulnerable=tuple(sorted(unsandboxable_vulnerable)),
            pruned_edges=tuple(
                sorted(
                    pruned_edges,
                    key=lambda e: (e.caller, e.callee, e.kind.value, e.call_site_id),
                )
            ),
            retained_edges=tuple(
                sorted(
                    retained_edges,
                    key=lambda e: (e.caller, e.callee, e.kind.value, e.call_site_id),
                )
            ),
            total_code_bytes=total_bytes,
            pruned_code_bytes=pruned_bytes,
            retained_code_bytes=retained_bytes,
            strip_pruned_code=self.config.strip_pruned_code,
        )
