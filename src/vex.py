"""Deterministic OpenVEX-compatible statement generator and attestation verifier.

Binds every CVE in the original call graph to verifiable compiler-in-the-loop
pruning and silicon-enforced sandboxing evidence with fail-closed semantics.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.models import (
    CallGraph,
    SiliconSandboxPolicy,
    VexDocument,
    VexJustification,
    VexStatement,
    VexStatus,
    sha256_canonical,
)
from src.pruner import PruningResult


DEFAULT_AUTHOR = "zero-jitter-vex-compiler"
DEFAULT_TIMESTAMP = "1970-01-01T00:00:00Z"


def compute_evidence_hash(
    *,
    cve_id: str,
    symbols: tuple[str, ...],
    status: VexStatus,
    justification: VexJustification,
    enforcement_domains: tuple[str, ...],
    call_graph_digest: str,
    sandbox_policy_digest: str,
) -> str:
    """Compute a deterministic cryptographic evidence hash for a VEX statement."""
    payload = {
        "cve_id": cve_id,
        "symbols": sorted(set(symbols)),
        "status": status.value,
        "justification": justification.value,
        "enforcement_domains": sorted(set(enforcement_domains)),
        "call_graph_digest": call_graph_digest,
        "sandbox_policy_digest": sandbox_policy_digest,
    }
    return sha256_canonical(payload)


class VexGenerator:
    """Generates canonical, cryptographically attested VEX documents."""

    def __init__(
        self,
        *,
        author: str = DEFAULT_AUTHOR,
        timestamp: str = DEFAULT_TIMESTAMP,
    ) -> None:
        self.author = author
        self.timestamp = timestamp

    def generate(
        self,
        original_graph: CallGraph,
        pruning: PruningResult,
        policy: SiliconSandboxPolicy,
    ) -> VexDocument:
        call_graph_digest = original_graph.digest()
        if pruning.original_digest != call_graph_digest:
            raise ValueError(
                "PruningResult digest does not match original CallGraph digest"
            )
        policy_digest = policy.digest()
        pruned_set = set(pruning.pruned_symbols)

        cve_to_symbols: dict[str, list[str]] = {}
        for node in original_graph.nodes:
            for cve in node.cves:
                cve_to_symbols.setdefault(cve, []).append(node.symbol)

        statements: list[VexStatement] = []
        for cve_id in sorted(cve_to_symbols.keys()):
            symbols = tuple(sorted(set(cve_to_symbols[cve_id])))
            exposed: list[str] = []
            sandbox_domains: list[str] = []
            pruned_syms: list[str] = []

            for sym in symbols:
                if sym in pruned_set:
                    pruned_syms.append(sym)
                    continue
                domain = policy.domain_for_symbol(sym)
                if domain is not None and domain.hardware_key > 0:
                    sandbox_domains.append(domain.domain_id)
                else:
                    exposed.append(sym)

            domains_tuple = tuple(sorted(set(sandbox_domains)))

            if exposed:
                status = VexStatus.AFFECTED
                justification = VexJustification.NONE
                impact = (
                    f"Reachable vulnerable symbol(s) {', '.join(sorted(exposed))} "
                    f"could not be isolated in a silicon sandbox domain."
                )
            elif domains_tuple:
                status = VexStatus.NOT_AFFECTED
                justification = VexJustification.INLINE_MITIGATIONS_ALREADY_EXIST
                impact = (
                    f"Reachable vulnerable symbol(s) isolated via {policy.mechanism} "
                    f"and {policy.cfi_mechanism} in domain(s) {', '.join(domains_tuple)} "
                    f"with {policy.transition_jitter_cycles}-cycle jitter."
                )
            else:
                status = VexStatus.NOT_AFFECTED
                if pruning.strip_pruned_code:
                    justification = VexJustification.VULNERABLE_CODE_NOT_PRESENT
                    impact = (
                        f"Provably unreachable symbol(s) {', '.join(sorted(pruned_syms))} "
                        f"stripped by compiler-in-the-loop call-graph pruning."
                    )
                else:
                    justification = (
                        VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
                    )
                    impact = (
                        f"Provably unreachable symbol(s) {', '.join(sorted(pruned_syms))} "
                        f"excluded from all execution paths."
                    )

            evidence_hash = compute_evidence_hash(
                cve_id=cve_id,
                symbols=symbols,
                status=status,
                justification=justification,
                enforcement_domains=domains_tuple,
                call_graph_digest=call_graph_digest,
                sandbox_policy_digest=policy_digest,
            )

            statements.append(
                VexStatement(
                    cve_id=cve_id,
                    product_id=original_graph.product_id,
                    symbols=symbols,
                    status=status,
                    justification=justification,
                    impact_statement=impact,
                    evidence_hash=evidence_hash,
                    enforcement_domains=domains_tuple,
                )
            )

        doc_id_seed = sha256_canonical(
            {
                "product_id": original_graph.product_id,
                "call_graph_digest": call_graph_digest,
                "sandbox_policy_digest": policy_digest,
            }
        )[:16]
        document_id = f"urn:zero-jitter-vex:{original_graph.product_id}:{doc_id_seed}"

        return VexDocument(
            document_id=document_id,
            author=self.author,
            timestamp=self.timestamp,
            product_id=original_graph.product_id,
            call_graph_digest=call_graph_digest,
            sandbox_policy_digest=policy_digest,
            statements=tuple(statements),
        )


@dataclass(frozen=True)
class AttestationResult:
    """Result of verifying a VexDocument against its compiler artifacts."""

    valid: bool
    errors: tuple[str, ...]


def verify_vex_attestation(
    document: VexDocument,
    original_graph: CallGraph,
    policy: SiliconSandboxPolicy,
) -> AttestationResult:
    """Independently verify VEX document completeness and cryptographic integrity."""
    errors: list[str] = []

    expected_cg_digest = original_graph.digest()
    if document.call_graph_digest != expected_cg_digest:
        errors.append("CallGraph digest mismatch")

    expected_policy_digest = policy.digest()
    if document.sandbox_policy_digest != expected_policy_digest:
        errors.append("SiliconSandboxPolicy digest mismatch")

    expected_cves = sorted(
        {cve for node in original_graph.nodes for cve in node.cves}
    )
    actual_cves = sorted(stmt.cve_id for stmt in document.statements)
    if expected_cves != actual_cves:
        errors.append(
            f"CVE coverage mismatch: expected {expected_cves}, got {actual_cves}"
        )

    for stmt in document.statements:
        expected_hash = compute_evidence_hash(
            cve_id=stmt.cve_id,
            symbols=stmt.symbols,
            status=stmt.status,
            justification=stmt.justification,
            enforcement_domains=stmt.enforcement_domains,
            call_graph_digest=document.call_graph_digest,
            sandbox_policy_digest=document.sandbox_policy_digest,
        )
        if stmt.evidence_hash != expected_hash:
            errors.append(f"Evidence hash mismatch for {stmt.cve_id}")

    return AttestationResult(valid=len(errors) == 0, errors=tuple(errors))
