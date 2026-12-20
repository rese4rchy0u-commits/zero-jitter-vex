"""Silicon-Enforced Sandbox compiler and deterministic execution verifier.

Compiles pruned call graphs into hardware-enforced protection domains targeting
x86_64 (Intel MPK/PKU + CET-IBT) or arm64 (ARMv8.5+ MTE + BTI/PAC) with
constant-time (zero-jitter) domain transitions.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from src.models import (
    EdgeKind,
    HardwareTarget,
    ProtectionDomain,
    SiliconSandboxPolicy,
)
from src.pruner import PruningResult


class SandboxCapacityError(RuntimeError):
    """Raised when required isolated domains exceed hardware key/tag capacity."""


class WcetBudgetExceededError(RuntimeError):
    """Raised when silicon transition overhead exceeds the configured WCET budget."""


@dataclass(frozen=True)
class SiliconProfile:
    """Hardware enforcement characteristics for a target ISA."""

    target: HardwareTarget
    mechanism: str
    cfi_mechanism: str
    max_sandbox_keys: int
    transition_cycles: int


SILICON_PROFILES: dict[HardwareTarget, SiliconProfile] = {
    HardwareTarget.X86_64: SiliconProfile(
        target=HardwareTarget.X86_64,
        mechanism="Intel MPK/PKU (WRPKRU)",
        cfi_mechanism="Intel CET-IBT",
        max_sandbox_keys=15,
        transition_cycles=20,
    ),
    HardwareTarget.ARM64: SiliconProfile(
        target=HardwareTarget.ARM64,
        mechanism="ARMv8.5+ MTE (Tag-Enforced Domains)",
        cfi_mechanism="ARMv8.5+ BTI+PAC",
        max_sandbox_keys=15,
        transition_cycles=16,
    ),
}

_CAPABILITY_TO_SYSCALLS: dict[str, tuple[str, ...]] = {
    "fs_read": ("openat_ro", "read", "fstat", "close"),
    "fs_write": ("openat_rw", "write", "fsync", "close"),
    "net_socket": ("socket", "connect", "sendto", "recvfrom", "close"),
    "crypto": ("getrandom",),
    "ipc": ("futex", "pipe2"),
    "mmio": ("ioctl_mmio",),
}

_CORE_SYSCALLS: tuple[str, ...] = (
    "clock_gettime",
    "exit_group",
    "futex",
    "read",
    "write",
)


class SiliconSandboxCompiler:
    """Compiles a PruningResult into a deterministic SiliconSandboxPolicy."""

    def __init__(
        self,
        target: HardwareTarget = HardwareTarget.X86_64,
        max_wcet_overhead_cycles: int | None = None,
    ) -> None:
        self.profile = SILICON_PROFILES[target]
        self.max_wcet_overhead_cycles = max_wcet_overhead_cycles

    def compile(self, pruning: PruningResult) -> SiliconSandboxPolicy:
        nodes = pruning.pruned_graph.node_map()
        sandbox_set = set(pruning.sandbox_candidates)

        core_symbols = sorted(s for s in pruning.retained_symbols if s not in sandbox_set)

        # Group sandbox candidates deterministically by (module, capabilities)
        # so distinct modules or privilege sets never share a hardware key.
        grouped: dict[tuple[str, tuple[str, ...]], list[str]] = {}
        for sym in sorted(sandbox_set):
            node = nodes[sym]
            group_key = (node.module, node.capabilities)
            grouped.setdefault(group_key, []).append(sym)

        sorted_groups = sorted(grouped.items(), key=lambda item: item[0])
        if len(sorted_groups) > self.profile.max_sandbox_keys:
            raise SandboxCapacityError(
                f"Target {self.profile.target.value} supports at most "
                f"{self.profile.max_sandbox_keys} sandbox keys, but "
                f"{len(sorted_groups)} isolated domains are required"
            )

        domains: list[ProtectionDomain] = []
        symbol_to_domain: dict[str, str] = {}

        if core_symbols:
            core_domain = ProtectionDomain(
                domain_id="dom_0_trusted_core",
                hardware_key=0,
                symbols=tuple(core_symbols),
                allowed_memory_regions=("core_heap", "core_rodata", "core_stack"),
                allowed_syscalls=_CORE_SYSCALLS,
                transition_cycles=self.profile.transition_cycles,
            )
            domains.append(core_domain)
            for sym in core_symbols:
                symbol_to_domain[sym] = core_domain.domain_id

        for idx, ((module, caps), syms) in enumerate(sorted_groups, start=1):
            domain_id = f"dom_{idx}_{module}"
            syscalls: set[str] = {"clock_gettime"}
            for cap in caps:
                syscalls.update(_CAPABILITY_TO_SYSCALLS.get(cap, ()))
            mem_regions = (
                f"sandbox_{idx}_arena",
                f"sandbox_{idx}_stack",
                "shared_rodata",
            )
            domain = ProtectionDomain(
                domain_id=domain_id,
                hardware_key=idx,
                symbols=tuple(syms),
                allowed_memory_regions=mem_regions,
                allowed_syscalls=tuple(sorted(syscalls)),
                transition_cycles=self.profile.transition_cycles,
            )
            domains.append(domain)
            for sym in syms:
                symbol_to_domain[sym] = domain_id

        authorized_gates: list[tuple[str, str]] = []
        for edge in pruning.retained_edges:
            caller_dom = symbol_to_domain.get(edge.caller)
            callee_dom = symbol_to_domain.get(edge.callee)
            if caller_dom != callee_dom:
                authorized_gates.append((edge.caller, edge.callee))

        # Check WCET overhead budget (round-trip entry + exit per distinct gate)
        worst_case_overhead = (
            len(set(authorized_gates)) * 2 * self.profile.transition_cycles
        )
        if (
            self.max_wcet_overhead_cycles is not None
            and worst_case_overhead > self.max_wcet_overhead_cycles
        ):
            raise WcetBudgetExceededError(
                f"Compiled transition overhead ({worst_case_overhead} cycles) "
                f"exceeds WCET budget ({self.max_wcet_overhead_cycles} cycles)"
            )

        cfi_landing_pads = tuple(
            sorted(
                sym
                for sym in pruning.retained_symbols
                if nodes[sym].is_indirect_target
            )
        )

        return SiliconSandboxPolicy(
            target=self.profile.target,
            mechanism=self.profile.mechanism,
            cfi_mechanism=self.profile.cfi_mechanism,
            domains=tuple(domains),
            pruned_symbols=pruning.pruned_symbols,
            cfi_landing_pads=cfi_landing_pads,
            authorized_gates=tuple(authorized_gates),
            transition_cycles_min=self.profile.transition_cycles,
            transition_cycles_max=self.profile.transition_cycles,
        )


class ViolationKind(str, Enum):
    """Hardware-trapped security violation categories."""

    PRUNED_SYMBOL_EXECUTION = "pruned_symbol_execution"
    UNKNOWN_SYMBOL = "unknown_symbol"
    CFI_INDIRECT_VIOLATION = "cfi_indirect_violation"
    UNAUTHORIZED_DOMAIN_CROSSING = "unauthorized_domain_crossing"
    MEMORY_DOMAIN_VIOLATION = "memory_domain_violation"
    SYSCALL_POLICY_VIOLATION = "syscall_policy_violation"


@dataclass(frozen=True)
class ExecutionEvent:
    """Single runtime step evaluated against a SiliconSandboxPolicy."""

    caller: str
    callee: str
    edge_kind: EdgeKind = EdgeKind.DIRECT
    memory_region: str | None = None
    syscall: str | None = None


@dataclass(frozen=True)
class SandboxViolation:
    """Deterministic trap record emitted by SiliconSandboxSimulator."""

    step_index: int
    kind: ViolationKind
    caller: str
    callee: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "kind": self.kind.value,
            "caller": self.caller,
            "callee": self.callee,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SimulationReport:
    """Deterministic enforcement and timing report for an execution trace."""

    total_events: int
    allowed_events: int
    blocked_events: int
    domain_transitions: int
    total_transition_cycles: int
    min_transition_cycles: int
    max_transition_cycles: int
    violations: tuple[SandboxViolation, ...]

    @property
    def jitter_cycles(self) -> int:
        return self.max_transition_cycles - self.min_transition_cycles

    @property
    def passed(self) -> bool:
        return len(self.violations) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_events": self.total_events,
            "allowed_events": self.allowed_events,
            "blocked_events": self.blocked_events,
            "domain_transitions": self.domain_transitions,
            "total_transition_cycles": self.total_transition_cycles,
            "min_transition_cycles": self.min_transition_cycles,
            "max_transition_cycles": self.max_transition_cycles,
            "jitter_cycles": self.jitter_cycles,
            "passed": self.passed,
            "violations": [v.to_dict() for v in self.violations],
        }


class SiliconSandboxSimulator:
    """Deterministic verifier checking execution traces against silicon policy."""

    def __init__(self, policy: SiliconSandboxPolicy) -> None:
        self.policy = policy
        self._pruned_set = set(policy.pruned_symbols)
        self._landing_pads = set(policy.cfi_landing_pads)
        self._gates = set(policy.authorized_gates)

    def evaluate_trace(self, events: tuple[ExecutionEvent, ...] | list[ExecutionEvent]) -> SimulationReport:
        violations: list[SandboxViolation] = []
        allowed = 0
        transitions = 0
        transition_costs: list[int] = []

        for idx, event in enumerate(events):
            violation = self._check_event(idx, event)
            if violation is not None:
                violations.append(violation)
                continue

            allowed += 1
            caller_dom = self.policy.domain_for_symbol(event.caller)
            callee_dom = self.policy.domain_for_symbol(event.callee)
            if caller_dom is not None and callee_dom is not None and caller_dom.domain_id != callee_dom.domain_id:
                transitions += 1
                transition_costs.append(callee_dom.transition_cycles)

        min_cycles = min(transition_costs) if transition_costs else 0
        max_cycles = max(transition_costs) if transition_costs else 0

        return SimulationReport(
            total_events=len(events),
            allowed_events=allowed,
            blocked_events=len(violations),
            domain_transitions=transitions,
            total_transition_cycles=sum(transition_costs),
            min_transition_cycles=min_cycles,
            max_transition_cycles=max_cycles,
            violations=tuple(violations),
        )

    def _check_event(self, step_index: int, event: ExecutionEvent) -> SandboxViolation | None:
        if event.callee in self._pruned_set:
            return SandboxViolation(
                step_index=step_index,
                kind=ViolationKind.PRUNED_SYMBOL_EXECUTION,
                caller=event.caller,
                callee=event.callee,
                detail=f"Callee '{event.callee}' was pruned from binary",
            )

        caller_dom = self.policy.domain_for_symbol(event.caller)
        callee_dom = self.policy.domain_for_symbol(event.callee)
        if caller_dom is None or callee_dom is None:
            missing = event.caller if caller_dom is None else event.callee
            return SandboxViolation(
                step_index=step_index,
                kind=ViolationKind.UNKNOWN_SYMBOL,
                caller=event.caller,
                callee=event.callee,
                detail=f"Symbol '{missing}' not mapped to any protection domain",
            )

        if event.edge_kind in (EdgeKind.INDIRECT, EdgeKind.VIRTUAL, EdgeKind.CALLBACK):
            if event.callee not in self._landing_pads:
                return SandboxViolation(
                    step_index=step_index,
                    kind=ViolationKind.CFI_INDIRECT_VIOLATION,
                    caller=event.caller,
                    callee=event.callee,
                    detail=f"Indirect branch target '{event.callee}' lacks {self.policy.cfi_mechanism} landing pad",
                )

        if caller_dom.domain_id != callee_dom.domain_id:
            if (event.caller, event.callee) not in self._gates:
                return SandboxViolation(
                    step_index=step_index,
                    kind=ViolationKind.UNAUTHORIZED_DOMAIN_CROSSING,
                    caller=event.caller,
                    callee=event.callee,
                    detail=(
                        f"Cross-domain call {caller_dom.domain_id} -> "
                        f"{callee_dom.domain_id} has no authorized trampoline gate"
                    ),
                )

        if (
            event.memory_region is not None
            and event.memory_region not in callee_dom.allowed_memory_regions
        ):
            return SandboxViolation(
                step_index=step_index,
                kind=ViolationKind.MEMORY_DOMAIN_VIOLATION,
                caller=event.caller,
                callee=event.callee,
                detail=(
                    f"Region '{event.memory_region}' denied by {self.policy.mechanism} "
                    f"for domain '{callee_dom.domain_id}'"
                ),
            )

        if (
            event.syscall is not None
            and event.syscall not in callee_dom.allowed_syscalls
        ):
            return SandboxViolation(
                step_index=step_index,
                kind=ViolationKind.SYSCALL_POLICY_VIOLATION,
                caller=event.caller,
                callee=event.callee,
                detail=(
                    f"Syscall '{event.syscall}' denied for domain '{callee_dom.domain_id}'"
                ),
            )

        return None
