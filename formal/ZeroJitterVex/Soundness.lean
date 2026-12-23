/-
  Zero-Jitter VEX: Machine-Checked Soundness & Determinism Invariants (Lean 4).

  Zero external dependencies, zero `sorry`, zero custom axioms.
  Mechanically verifies five core invariants corresponding directly to the
  Zero-Jitter VEX implementation:
    1. `vex_not_affected_zero_fn`: Reachability-pruned VEX `not_affected` has 0% FNs.
    2. `specialization_no_false_negatives`: Active-path-preserving specialization has 0% FNs.
    3. `mpu_blocks_unpriv_secret_and_mmio` & `mpu_blocks_unpriv_nx_exec`:
       ARMv7-M MPU privilege & XN enforcement preserves core secret integrity.
    4. `all_eq_implies_zero_jitter`: Constant-instruction-path transitions yield 0 jitter.
    5. `icount_shift6_injective`: QEMU mps2-an385 `-icount shift=6` SysTick mapping
       (64 ns/insn / 40 ns/tick) is strictly monotone, making 0-tick jitter a lossless
       witness of 0 retired-instruction variance.
-/

namespace ZeroJitterVex

/-! ## 1. Call-Graph Reachability & Zero-False-Negative VEX Soundness -/

abbrev Sym := Nat

structure CallGraph where
  edge : Sym → Sym → Prop

inductive Reachable (G : CallGraph) (entries : Sym → Prop) : Sym → Prop where
  | entry {s : Sym} (h : entries s) : Reachable G entries s
  | step {u v : Sym} (hu : Reachable G entries u) (he : G.edge u v) : Reachable G entries v

inductive ValidTrace (G : CallGraph) (entries : Sym → Prop) : List Sym → Prop where
  | single {s : Sym} (h : entries s) : ValidTrace G entries [s]
  | snoc {tr : List Sym} {u v : Sym}
      (htr : ValidTrace G entries (tr ++ [u]))
      (he : G.edge u v) :
      ValidTrace G entries (tr ++ [u, v])

theorem validTrace_mem_reachable
    {G : CallGraph} {entries : Sym → Prop} {tr : List Sym}
    (hvalid : ValidTrace G entries tr) :
    ∀ s, s ∈ tr → Reachable G entries s := by
  induction hvalid with
  | single h =>
    intro s hs
    simp only [List.mem_singleton] at hs
    subst hs
    exact Reachable.entry h
  | @snoc tr u v htr he ih =>
    intro s hs
    have hsplit : tr ++ [u, v] = (tr ++ [u]) ++ [v] := by simp
    rw [hsplit] at hs
    rw [List.mem_append, List.mem_singleton] at hs
    cases hs with
    | inl hleft => exact ih s hleft
    | inr hright =>
      subst hright
      have hu : Reachable G entries u := ih u (by simp)
      exact Reachable.step hu he

inductive VexStatus where
  | affected
  | notAffected
  deriving DecidableEq, Repr

def classifyVex (isReachable : Bool) : VexStatus :=
  if isReachable then VexStatus.affected else VexStatus.notAffected

theorem vex_not_affected_zero_fn
    {G : CallGraph} {entries : Sym → Prop} {s : Sym}
    (hUnreach : ¬ Reachable G entries s)
    {tr : List Sym} (hvalid : ValidTrace G entries tr) :
    s ∉ tr := by
  intro hmem
  exact hUnreach (validTrace_mem_reachable hvalid s hmem)

/-! ## 2. Profile-Capability Specialization Monotonicity -/

def activeSubgraph (G : CallGraph) (active : Sym → Sym → Prop) : CallGraph :=
  ⟨fun u v => G.edge u v ∧ active u v⟩

theorem specialization_preserves_active_reachability
    {G_mono G_spec : CallGraph} {entries : Sym → Prop}
    {active : Sym → Sym → Prop}
    (hPres : ∀ u v, G_mono.edge u v → active u v → G_spec.edge u v)
    {s : Sym}
    (hReach : Reachable (activeSubgraph G_mono active) entries s) :
    Reachable G_spec entries s := by
  induction hReach with
  | entry h => exact Reachable.entry h
  | step _ he ih => exact Reachable.step ih (hPres _ _ he.1 he.2)

theorem specialization_no_false_negatives
    {G_mono G_spec : CallGraph} {entries : Sym → Prop}
    {active : Sym → Sym → Prop}
    (hPres : ∀ u v, G_mono.edge u v → active u v → G_spec.edge u v)
    {s : Sym} (hUnreachSpec : ¬ Reachable G_spec entries s)
    {tr : List Sym} (hActiveTrace : ValidTrace (activeSubgraph G_mono active) entries tr) :
    s ∉ tr := by
  intro hmem
  have hActReach : Reachable (activeSubgraph G_mono active) entries s :=
    validTrace_mem_reachable hActiveTrace s hmem
  exact hUnreachSpec (specialization_preserves_active_reachability hPres hActReach)

/-! ## 3. ARMv7-M Hardware MPU Isolation & Secret Integrity -/

inductive PrivMode where
  | privileged
  | unprivileged
  deriving DecidableEq, Repr

inductive MemoryRegion where
  | flashRoX
  | coreSramPriv
  | coreSecretPriv
  | sandboxArenaRwXn
  | mmioUartPriv
  deriving DecidableEq, Repr

inductive AccessKind where
  | read
  | write
  | exec
  deriving DecidableEq, Repr

inductive MpuVerdict where
  | allow
  | trapDaccviol
  | trapIaccviol
  deriving DecidableEq, Repr

def mpuCheck (mode : PrivMode) (region : MemoryRegion) (kind : AccessKind) : MpuVerdict :=
  match mode, region, kind with
  | PrivMode.privileged, _, _ => MpuVerdict.allow
  | PrivMode.unprivileged, MemoryRegion.flashRoX, AccessKind.read => MpuVerdict.allow
  | PrivMode.unprivileged, MemoryRegion.flashRoX, AccessKind.exec => MpuVerdict.allow
  | PrivMode.unprivileged, MemoryRegion.flashRoX, AccessKind.write => MpuVerdict.trapDaccviol
  | PrivMode.unprivileged, MemoryRegion.sandboxArenaRwXn, AccessKind.read => MpuVerdict.allow
  | PrivMode.unprivileged, MemoryRegion.sandboxArenaRwXn, AccessKind.write => MpuVerdict.allow
  | PrivMode.unprivileged, MemoryRegion.sandboxArenaRwXn, AccessKind.exec => MpuVerdict.trapIaccviol
  | PrivMode.unprivileged, MemoryRegion.coreSramPriv, AccessKind.exec => MpuVerdict.trapIaccviol
  | PrivMode.unprivileged, MemoryRegion.coreSramPriv, _ => MpuVerdict.trapDaccviol
  | PrivMode.unprivileged, MemoryRegion.coreSecretPriv, AccessKind.exec => MpuVerdict.trapIaccviol
  | PrivMode.unprivileged, MemoryRegion.coreSecretPriv, _ => MpuVerdict.trapDaccviol
  | PrivMode.unprivileged, MemoryRegion.mmioUartPriv, AccessKind.exec => MpuVerdict.trapIaccviol
  | PrivMode.unprivileged, MemoryRegion.mmioUartPriv, _ => MpuVerdict.trapDaccviol

structure MachineState where
  mode : PrivMode
  coreSecret : Nat
  sandboxVal : Nat
  traps : Nat
  deriving DecidableEq, Repr

def mpuStep (st : MachineState) (region : MemoryRegion) (kind : AccessKind) (writeVal : Nat) :
    MachineState × MpuVerdict :=
  let v := mpuCheck st.mode region kind
  match v with
  | MpuVerdict.allow =>
    let st' :=
      match region, kind with
      | MemoryRegion.coreSecretPriv, AccessKind.write => { st with coreSecret := writeVal }
      | MemoryRegion.sandboxArenaRwXn, AccessKind.write => { st with sandboxVal := writeVal }
      | _, _ => st
    (st', MpuVerdict.allow)
  | MpuVerdict.trapDaccviol =>
    ({ st with mode := PrivMode.privileged, traps := st.traps + 1 }, MpuVerdict.trapDaccviol)
  | MpuVerdict.trapIaccviol =>
    ({ st with mode := PrivMode.privileged, traps := st.traps + 1 }, MpuVerdict.trapIaccviol)

theorem mpu_blocks_unpriv_secret_data
    (st : MachineState) (hUnpriv : st.mode = PrivMode.unprivileged)
    (kind : AccessKind) (hData : kind = AccessKind.read ∨ kind = AccessKind.write)
    (w : Nat) :
    let res := mpuStep st MemoryRegion.coreSecretPriv kind w
    res.2 = MpuVerdict.trapDaccviol ∧ res.1.coreSecret = st.coreSecret := by
  cases hData with
  | inl hr => simp [mpuStep, mpuCheck, hUnpriv, hr]
  | inr hw => simp [mpuStep, mpuCheck, hUnpriv, hw]

theorem mpu_blocks_unpriv_mmio_data
    (st : MachineState) (hUnpriv : st.mode = PrivMode.unprivileged)
    (kind : AccessKind) (hData : kind = AccessKind.read ∨ kind = AccessKind.write)
    (w : Nat) :
    let res := mpuStep st MemoryRegion.mmioUartPriv kind w
    res.2 = MpuVerdict.trapDaccviol ∧ res.1.coreSecret = st.coreSecret := by
  cases hData with
  | inl hr => simp [mpuStep, mpuCheck, hUnpriv, hr]
  | inr hw => simp [mpuStep, mpuCheck, hUnpriv, hw]

theorem mpu_blocks_unpriv_nx_exec
    (st : MachineState) (hUnpriv : st.mode = PrivMode.unprivileged) (w : Nat) :
    let res := mpuStep st MemoryRegion.sandboxArenaRwXn AccessKind.exec w
    res.2 = MpuVerdict.trapIaccviol ∧ res.1.coreSecret = st.coreSecret := by
  simp [mpuStep, mpuCheck, hUnpriv]

theorem mpu_unpriv_any_step_preserves_secret
    (st : MachineState) (hUnpriv : st.mode = PrivMode.unprivileged)
    (region : MemoryRegion) (kind : AccessKind) (w : Nat) :
    (mpuStep st region kind w).1.coreSecret = st.coreSecret := by
  cases region <;> cases kind <;> simp [mpuStep, mpuCheck, hUnpriv]

/-! ## 4. Constant-Instruction-Path Zero-Jitter Theorem -/

def listMin : (xs : List Nat) → xs ≠ [] → Nat
  | [x], _ => x
  | x :: y :: rest, _ => Nat.min x (listMin (y :: rest) (by simp))

def listMax : (xs : List Nat) → xs ≠ [] → Nat
  | [x], _ => x
  | x :: y :: rest, _ => Nat.max x (listMax (y :: rest) (by simp))

def jitter (xs : List Nat) (h : xs ≠ []) : Nat :=
  listMax xs h - listMin xs h

theorem listMin_const (k : Nat) :
    ∀ (xs : List Nat) (h : xs ≠ []), (∀ x ∈ xs, x = k) → listMin xs h = k
  | [x], _, hall => hall x (by simp)
  | x :: y :: rest, _, hall => by
    have hx : x = k := hall x (by simp)
    have htail : ∀ z ∈ y :: rest, z = k := fun z hz => hall z (by simp [hz])
    have ih := listMin_const k (y :: rest) (by simp) htail
    simp [listMin, hx, ih]

theorem listMax_const (k : Nat) :
    ∀ (xs : List Nat) (h : xs ≠ []), (∀ x ∈ xs, x = k) → listMax xs h = k
  | [x], _, hall => hall x (by simp)
  | x :: y :: rest, _, hall => by
    have hx : x = k := hall x (by simp)
    have htail : ∀ z ∈ y :: rest, z = k := fun z hz => hall z (by simp [hz])
    have ih := listMax_const k (y :: rest) (by simp) htail
    simp [listMax, hx, ih]

theorem all_eq_implies_zero_jitter
    (k : Nat) (xs : List Nat) (h : xs ≠ []) (hall : ∀ x ∈ xs, x = k) :
    jitter xs h = 0 := by
  simp [jitter, listMax_const k xs h hall, listMin_const k xs h hall]

/-! ## 5. Lossless Sub-Instruction Witness for QEMU `-icount shift=6` (25 MHz SysTick) -/

/-- Virtual SysTick ticks at 25 MHz (40 ns/tick) under QEMU `-icount shift=6` (64 ns/insn). -/
def systickTicksShift6 (insns : Nat) : Nat :=
  (64 * insns) / 40

theorem icount_shift6_strict_mono {a b : Nat} (h : a < b) :
    systickTicksShift6 a < systickTicksShift6 b := by
  unfold systickTicksShift6
  omega

theorem icount_shift6_injective {a b : Nat}
    (h : systickTicksShift6 a = systickTicksShift6 b) :
    a = b := by
  unfold systickTicksShift6 at h
  omega

end ZeroJitterVex
