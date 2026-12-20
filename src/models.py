"""Core data models for Zero-Jitter VEX.

All models are immutable, deterministically ordered, and serializable to canonical
JSON so that cryptographic attestation hashes are reproducible across runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Serialize an object to deterministic, compact canonical JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_canonical(obj: Any) -> str:
    """Return the hex SHA-256 digest of an object's canonical JSON form."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


class EdgeKind(str, Enum):
    """Classification of call-graph edges produced by compiler IR analysis."""

    DIRECT = "direct"
    INDIRECT = "indirect"
    VIRTUAL = "virtual"
    CALLBACK = "callback"


class HardwareTarget(str, Enum):
    """Supported silicon enforcement targets."""

    X86_64 = "x86_64"
    ARM64 = "arm64"


class VexStatus(str, Enum):
    """OpenVEX-aligned vulnerability exploitability statuses."""

    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class VexJustification(str, Enum):
    """OpenVEX-aligned justification labels for not_affected statements."""

    NONE = "none"
    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


@dataclass(frozen=True)
class FunctionNode:
    """A compiled function symbol in the program call graph."""

    symbol: str
    module: str
    code_size_bytes: int
    is_entry_point: bool = False
    is_indirect_target: bool = False
    cves: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    wcet_cycles: int = 0
    requires_unsandboxable_privilege: bool = False

    def __post_init__(self) -> None:
        if not self.symbol:
            raise ValueError("FunctionNode.symbol must be non-empty")
        if self.code_size_bytes < 0:
            raise ValueError("FunctionNode.code_size_bytes must be >= 0")
        if self.wcet_cycles < 0:
            raise ValueError("FunctionNode.wcet_cycles must be >= 0")
        object.__setattr__(self, "cves", tuple(sorted(set(self.cves))))
        object.__setattr__(self, "capabilities", tuple(sorted(set(self.capabilities))))

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "module": self.module,
            "code_size_bytes": self.code_size_bytes,
            "is_entry_point": self.is_entry_point,
            "is_indirect_target": self.is_indirect_target,
            "cves": list(self.cves),
            "capabilities": list(self.capabilities),
            "wcet_cycles": self.wcet_cycles,
            "requires_unsandboxable_privilege": self.requires_unsandboxable_privilege,
        }


@dataclass(frozen=True)
class CallEdge:
    """A directed call-graph edge from caller symbol to callee symbol."""

    caller: str
    callee: str
    kind: EdgeKind = EdgeKind.DIRECT
    guard_always_false: bool = False
    cfi_verified: bool = True
    call_site_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "caller": self.caller,
            "callee": self.callee,
            "kind": self.kind.value,
            "guard_always_false": self.guard_always_false,
            "cfi_verified": self.cfi_verified,
            "call_site_id": self.call_site_id,
        }


@dataclass(frozen=True)
class CallGraph:
    """Immutable, validated compiler call graph."""

    product_id: str
    nodes: tuple[FunctionNode, ...]
    edges: tuple[CallEdge, ...]

    def __post_init__(self) -> None:
        if not self.product_id:
            raise ValueError("CallGraph.product_id must be non-empty")
        seen: set[str] = set()
        for node in self.nodes:
            if node.symbol in seen:
                raise ValueError(f"Duplicate symbol in CallGraph: {node.symbol}")
            seen.add(node.symbol)
        for edge in self.edges:
            if edge.caller not in seen:
                raise ValueError(f"Edge caller not in CallGraph: {edge.caller}")
            if edge.callee not in seen:
                raise ValueError(f"Edge callee not in CallGraph: {edge.callee}")
        sorted_nodes = tuple(sorted(self.nodes, key=lambda n: n.symbol))
        sorted_edges = tuple(
            sorted(
                self.edges,
                key=lambda e: (
                    e.caller,
                    e.callee,
                    e.kind.value,
                    e.guard_always_false,
                    e.cfi_verified,
                    e.call_site_id,
                ),
            )
        )
        object.__setattr__(self, "nodes", sorted_nodes)
        object.__setattr__(self, "edges", sorted_edges)

    def node_map(self) -> dict[str, FunctionNode]:
        return {node.symbol: node for node in self.nodes}

    def entry_points(self) -> tuple[str, ...]:
        return tuple(node.symbol for node in self.nodes if node.is_entry_point)

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
        }

    def digest(self) -> str:
        return sha256_canonical(self.to_dict())


@dataclass(frozen=True)
class ProtectionDomain:
    """Silicon-enforced isolation domain (e.g., x86_64 MPK/PKU key or ARM64 MTE tag)."""

    domain_id: str
    hardware_key: int
    symbols: tuple[str, ...]
    allowed_memory_regions: tuple[str, ...]
    allowed_syscalls: tuple[str, ...]
    transition_cycles: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "symbols", tuple(sorted(set(self.symbols))))
        object.__setattr__(
            self,
            "allowed_memory_regions",
            tuple(sorted(set(self.allowed_memory_regions))),
        )
        object.__setattr__(
            self, "allowed_syscalls", tuple(sorted(set(self.allowed_syscalls)))
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_id": self.domain_id,
            "hardware_key": self.hardware_key,
            "symbols": list(self.symbols),
            "allowed_memory_regions": list(self.allowed_memory_regions),
            "allowed_syscalls": list(self.allowed_syscalls),
            "transition_cycles": self.transition_cycles,
        }


@dataclass(frozen=True)
class SiliconSandboxPolicy:
    """Compiled hardware-enforced sandbox policy for a pruned binary."""

    target: HardwareTarget
    mechanism: str
    cfi_mechanism: str
    domains: tuple[ProtectionDomain, ...]
    pruned_symbols: tuple[str, ...]
    cfi_landing_pads: tuple[str, ...]
    authorized_gates: tuple[tuple[str, str], ...]
    transition_cycles_min: int
    transition_cycles_max: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "domains",
            tuple(sorted(self.domains, key=lambda d: (d.hardware_key, d.domain_id))),
        )
        object.__setattr__(
            self, "pruned_symbols", tuple(sorted(set(self.pruned_symbols)))
        )
        object.__setattr__(
            self, "cfi_landing_pads", tuple(sorted(set(self.cfi_landing_pads)))
        )
        object.__setattr__(
            self, "authorized_gates", tuple(sorted(set(self.authorized_gates)))
        )

    @property
    def transition_jitter_cycles(self) -> int:
        return self.transition_cycles_max - self.transition_cycles_min

    def domain_for_symbol(self, symbol: str) -> ProtectionDomain | None:
        for domain in self.domains:
            if symbol in domain.symbols:
                return domain
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.value,
            "mechanism": self.mechanism,
            "cfi_mechanism": self.cfi_mechanism,
            "domains": [d.to_dict() for d in self.domains],
            "pruned_symbols": list(self.pruned_symbols),
            "cfi_landing_pads": list(self.cfi_landing_pads),
            "authorized_gates": [[c, t] for c, t in self.authorized_gates],
            "transition_cycles_min": self.transition_cycles_min,
            "transition_cycles_max": self.transition_cycles_max,
            "transition_jitter_cycles": self.transition_jitter_cycles,
        }

    def digest(self) -> str:
        return sha256_canonical(self.to_dict())


@dataclass(frozen=True)
class VexStatement:
    """Single vulnerability exploitability statement grounded in compiler evidence."""

    cve_id: str
    product_id: str
    symbols: tuple[str, ...]
    status: VexStatus
    justification: VexJustification
    impact_statement: str
    evidence_hash: str
    enforcement_domains: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "symbols", tuple(sorted(set(self.symbols))))
        object.__setattr__(
            self, "enforcement_domains", tuple(sorted(set(self.enforcement_domains)))
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "product_id": self.product_id,
            "symbols": list(self.symbols),
            "status": self.status.value,
            "justification": self.justification.value,
            "impact_statement": self.impact_statement,
            "evidence_hash": self.evidence_hash,
            "enforcement_domains": list(self.enforcement_domains),
        }


@dataclass(frozen=True)
class VexDocument:
    """Canonical OpenVEX-compatible document produced by Zero-Jitter VEX."""

    document_id: str
    author: str
    timestamp: str
    product_id: str
    call_graph_digest: str
    sandbox_policy_digest: str
    statements: tuple[VexStatement, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "statements",
            tuple(sorted(self.statements, key=lambda s: (s.cve_id, s.product_id))),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": self.document_id,
            "author": self.author,
            "timestamp": self.timestamp,
            "product_id": self.product_id,
            "call_graph_digest": self.call_graph_digest,
            "sandbox_policy_digest": self.sandbox_policy_digest,
            "statements": [stmt.to_dict() for stmt in self.statements],
        }

    def digest(self) -> str:
        return sha256_canonical(self.to_dict())
