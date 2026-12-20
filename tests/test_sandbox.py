"""Deterministic unit tests for silicon-enforced sandboxing and runtime simulation."""

from __future__ import annotations

import unittest

from src.models import CallEdge, CallGraph, EdgeKind, FunctionNode, HardwareTarget
from src.pruner import CallGraphPruner
from src.sandbox import (
    ExecutionEvent,
    SandboxCapacityError,
    SiliconSandboxCompiler,
    SiliconSandboxSimulator,
    ViolationKind,
    WcetBudgetExceededError,
)


def _build_pruned_sample():
    graph = CallGraph(
        product_id="pkg:generic/edge-gateway@2.1.0",
        nodes=(
            FunctionNode(
                symbol="main",
                module="core",
                code_size_bytes=128,
                is_entry_point=True,
            ),
            FunctionNode(
                symbol="decode_frame",
                module="codec",
                code_size_bytes=512,
                is_indirect_target=True,
                cves=("CVE-2025-5001",),
                capabilities=("fs_read",),
            ),
            FunctionNode(
                symbol="verify_sig",
                module="crypto",
                code_size_bytes=384,
                is_indirect_target=False,
                cves=("CVE-2025-5002",),
                capabilities=("crypto",),
            ),
            FunctionNode(
                symbol="dead_telnet",
                module="legacy",
                code_size_bytes=900,
                cves=("CVE-2023-0001",),
            ),
        ),
        edges=(
            CallEdge(caller="main", callee="decode_frame", kind=EdgeKind.DIRECT),
            CallEdge(caller="decode_frame", callee="verify_sig", kind=EdgeKind.DIRECT),
        ),
    )
    return CallGraphPruner().prune(graph)


class TestSiliconSandbox(unittest.TestCase):
    def test_compile_x86_64_and_arm64_zero_jitter_policies(self) -> None:
        pruning = _build_pruned_sample()

        x86_policy = SiliconSandboxCompiler(HardwareTarget.X86_64).compile(pruning)
        self.assertEqual(x86_policy.mechanism, "Intel MPK/PKU (WRPKRU)")
        self.assertEqual(x86_policy.cfi_mechanism, "Intel CET-IBT")
        self.assertEqual(x86_policy.transition_jitter_cycles, 0)
        self.assertEqual(x86_policy.transition_cycles_min, 20)
        self.assertEqual(x86_policy.transition_cycles_max, 20)
        self.assertEqual(len(x86_policy.domains), 3)
        self.assertIn(("main", "decode_frame"), x86_policy.authorized_gates)
        self.assertIn(("decode_frame", "verify_sig"), x86_policy.authorized_gates)

        arm_policy = SiliconSandboxCompiler(HardwareTarget.ARM64).compile(pruning)
        self.assertEqual(arm_policy.mechanism, "ARMv8.5+ MTE (Tag-Enforced Domains)")
        self.assertEqual(arm_policy.cfi_mechanism, "ARMv8.5+ BTI+PAC")
        self.assertEqual(arm_policy.transition_jitter_cycles, 0)
        self.assertEqual(arm_policy.transition_cycles_min, 16)
        self.assertEqual(arm_policy.transition_cycles_max, 16)

    def test_simulator_allows_valid_trace_with_zero_jitter(self) -> None:
        pruning = _build_pruned_sample()
        policy = SiliconSandboxCompiler(HardwareTarget.X86_64).compile(pruning)
        decode_dom = policy.domain_for_symbol("decode_frame")
        crypto_dom = policy.domain_for_symbol("verify_sig")
        assert decode_dom is not None and crypto_dom is not None

        trace = (
            ExecutionEvent(
                caller="main",
                callee="decode_frame",
                edge_kind=EdgeKind.INDIRECT,
                memory_region=decode_dom.allowed_memory_regions[0],
                syscall="read",
            ),
            ExecutionEvent(
                caller="decode_frame",
                callee="verify_sig",
                edge_kind=EdgeKind.DIRECT,
                memory_region=crypto_dom.allowed_memory_regions[0],
                syscall="getrandom",
            ),
        )
        report = SiliconSandboxSimulator(policy).evaluate_trace(trace)
        self.assertTrue(report.passed)
        self.assertEqual(report.allowed_events, 2)
        self.assertEqual(report.blocked_events, 0)
        self.assertEqual(report.domain_transitions, 2)
        self.assertEqual(report.total_transition_cycles, 40)
        self.assertEqual(report.jitter_cycles, 0)

    def test_simulator_traps_all_adversarial_probes(self) -> None:
        pruning = _build_pruned_sample()
        policy = SiliconSandboxCompiler(HardwareTarget.ARM64).compile(pruning)
        decode_dom = policy.domain_for_symbol("decode_frame")
        assert decode_dom is not None

        adversarial_trace = (
            # 0: Attempt to jump to a pruned symbol
            ExecutionEvent(caller="main", callee="dead_telnet"),
            # 1: Indirect branch to symbol without BTI/IBT landing pad
            ExecutionEvent(
                caller="decode_frame",
                callee="verify_sig",
                edge_kind=EdgeKind.INDIRECT,
            ),
            # 2: Cross-domain call without an authorized trampoline gate
            ExecutionEvent(caller="main", callee="verify_sig"),
            # 3: Sandbox tries to touch core_heap (MPK/MTE memory violation)
            ExecutionEvent(
                caller="main",
                callee="decode_frame",
                memory_region="core_heap",
            ),
            # 4: Sandbox tries disallowed syscall (socket not in fs_read)
            ExecutionEvent(
                caller="main",
                callee="decode_frame",
                memory_region=decode_dom.allowed_memory_regions[0],
                syscall="socket",
            ),
            # 5: Unknown symbol injection
            ExecutionEvent(caller="main", callee="injected_shellcode"),
        )
        report = SiliconSandboxSimulator(policy).evaluate_trace(adversarial_trace)
        self.assertFalse(report.passed)
        self.assertEqual(report.allowed_events, 0)
        self.assertEqual(report.blocked_events, 6)
        self.assertEqual(
            [v.kind for v in report.violations],
            [
                ViolationKind.PRUNED_SYMBOL_EXECUTION,
                ViolationKind.CFI_INDIRECT_VIOLATION,
                ViolationKind.UNAUTHORIZED_DOMAIN_CROSSING,
                ViolationKind.MEMORY_DOMAIN_VIOLATION,
                ViolationKind.SYSCALL_POLICY_VIOLATION,
                ViolationKind.UNKNOWN_SYMBOL,
            ],
        )

    def test_capacity_limit_fails_closed(self) -> None:
        nodes = [
            FunctionNode(
                symbol="main", module="core", code_size_bytes=64, is_entry_point=True
            )
        ]
        edges = []
        for idx in range(16):
            sym = f"plugin_{idx}"
            nodes.append(
                FunctionNode(
                    symbol=sym,
                    module=f"mod_{idx}",
                    code_size_bytes=64,
                    cves=(f"CVE-2025-{7000 + idx}",),
                )
            )
            edges.append(CallEdge(caller="main", callee=sym))

        graph = CallGraph(
            product_id="pkg:generic/too-many-domains@1.0",
            nodes=tuple(nodes),
            edges=tuple(edges),
        )
        pruning = CallGraphPruner().prune(graph)
        with self.assertRaises(SandboxCapacityError):
            SiliconSandboxCompiler(HardwareTarget.X86_64).compile(pruning)

    def test_wcet_budget_exceeded_fails_closed(self) -> None:
        pruning = _build_pruned_sample()
        # 2 authorized gates * 2 * 20 cycles = 80 cycles on x86_64
        with self.assertRaises(WcetBudgetExceededError):
            SiliconSandboxCompiler(
                HardwareTarget.X86_64, max_wcet_overhead_cycles=60
            ).compile(pruning)

        # Exact budget of 80 cycles succeeds
        policy = SiliconSandboxCompiler(
            HardwareTarget.X86_64, max_wcet_overhead_cycles=80
        ).compile(pruning)
        self.assertEqual(policy.transition_jitter_cycles, 0)


if __name__ == "__main__":
    unittest.main()
