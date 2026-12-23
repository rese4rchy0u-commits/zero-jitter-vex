/-
  Zero-Jitter VEX: Machine-Checked Soundness & Determinism Invariants (Lean 4).

  Zero external dependencies, zero `sorry`, zero custom axioms.
  Mechanically verifies core invariants corresponding directly to the
  Zero-Jitter VEX implementation:
    1. `vex_not_affected_zero_fn`: Reachability-pruned VEX `not_affected` has 0% FNs.
    2. `specialization_no_false_negatives`: Active-path-preserving specialization has 0% FNs.
    3. `mpu_blocks_unpriv_secret_data`, `mpu_blocks_unpriv_mmio_data`,
       `mpu_blocks_unpriv_nx_exec`, `mpu_unpriv_any_step_preserves_secret`:
       ARMv7-M MPU unprivileged privilege & XN enforcement preserves core secret integrity.
    4. `naive_pushstack_vulnerable_witness`, `hardened_pushstack_preserves_trusted_state`:
       Address-based ARMv7-M/v8-M privileged hardware `PushStack` with `PSPLIM` +
       `PRIVDEFENA = 0` prevents malicious-`PSP` corruption of core SRAM, core secret,
       and MMIO on `SVC #0` / `MemManage` exception entry.
    5. `all_eq_implies_zero_jitter`, `fixed_gate_constant_cost`, `fixed_gate_zero_jitter`:
       Typed straight-line branch-free trampoline (`FixedPathGate`) yields constant
       instruction cost `entryLen + exitLen` and 0 jitter for any non-empty trace.
    6. `icount_shift6_strict_mono`, `icount_shift6_injective`,
       `icount_shift6_delta_aligned_injective`, `icount_shift6_delta_unaligned_bound`,
       `icount_shift6_unaligned_collision_example`:
       QEMU mps2-an385 `-icount shift=6` SysTick mapping (64 ns/insn / 40 ns/tick)
       is injective on absolute counts and mod-5 phase-aligned deltas, and has an
       exact `±1`-instruction phase-ambiguity bound on unaligned deltas.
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

/-! ## 3b. ARMv7-M/v8-M Hardware Privileged `PushStack` + `PSPLIM` + `PRIVDEFENA` -/

/-- Concrete firmware address map (half-open intervals `[base, end)`). -/
def CORE_SRAM_BASE : Nat := 0x20000000
def CORE_SRAM_END : Nat := 0x20008000     -- 0x20000000..0x20007FFF (32 KiB)
def CORE_SECRET_BASE : Nat := 0x20008000
def CORE_SECRET_END : Nat := 0x20009000   -- 0x20008000..0x20008FFF (4 KiB)
def SANDBOX_BASE : Nat := 0x20020000
def SANDBOX_END : Nat := 0x20030000       -- 0x20020000..0x2002FFFF (64 KiB)
def MMIO_BASE : Nat := 0x40000000
def MMIO_END : Nat := 0x60000000          -- 0x40000000..0x5FFFFFFF (512 MiB)
def PUSHSTACK_FRAME_BYTES : Nat := 32     -- 8 words: r0, r1, r2, r3, r12, lr, pc, xPSR

structure MpuConfig where
  privdefena : Bool
  coreWritableInSandbox : Bool
  psplim : Nat
  deriving DecidableEq, Repr

def naiveMpuConfig : MpuConfig :=
  { privdefena := true, coreWritableInSandbox := true, psplim := 0 }

def hardenedMpuConfig : MpuConfig :=
  { privdefena := false, coreWritableInSandbox := false, psplim := SANDBOX_BASE }

def inRange (addr lo hi : Nat) : Bool :=
  decide (lo ≤ addr ∧ addr < hi)

def rangesOverlap (aLo aHi bLo bHi : Nat) : Bool :=
  decide (aLo < bHi ∧ bLo < aHi)

/-- Privileged write permission check executed by hardware `PushStack` on exception entry.
    Sandbox Arena is mapped RW-XN during sandbox execution; Core SRAM & Core Secret
    are writable by privileged `PushStack` if either `coreWritableInSandbox` or `privdefena`
    is enabled; MMIO / other addresses fall through to the default background map iff
    `privdefena = true`. -/
def privWriteAllowed (cfg : MpuConfig) (addr : Nat) : Bool :=
  if inRange addr SANDBOX_BASE SANDBOX_END then
    true
  else if inRange addr CORE_SRAM_BASE CORE_SRAM_END ||
          inRange addr CORE_SECRET_BASE CORE_SECRET_END then
    cfg.coreWritableInSandbox || cfg.privdefena
  else
    cfg.privdefena

/-- All 4 bytes of a 32-bit word write at `wordAddr` must pass privileged MPU checks. -/
def wordWriteAllowed (cfg : MpuConfig) (wordAddr : Nat) : Bool :=
  privWriteAllowed cfg wordAddr &&
  privWriteAllowed cfg (wordAddr + 1) &&
  privWriteAllowed cfg (wordAddr + 2) &&
  privWriteAllowed cfg (wordAddr + 3)

/-- Hardware `PushStack` writes 8 words across `[frameBase, frameBase + 32)`. -/
def frameWriteAllowed (cfg : MpuConfig) (frameBase : Nat) : Bool :=
  wordWriteAllowed cfg frameBase &&
  wordWriteAllowed cfg (frameBase + 4) &&
  wordWriteAllowed cfg (frameBase + 8) &&
  wordWriteAllowed cfg (frameBase + 12) &&
  wordWriteAllowed cfg (frameBase + 16) &&
  wordWriteAllowed cfg (frameBase + 20) &&
  wordWriteAllowed cfg (frameBase + 24) &&
  wordWriteAllowed cfg (frameBase + 28)

inductive ExceptionCause where
  | svc0
  | memManage
  deriving DecidableEq, Repr

inductive PushStackOutcome where
  | stacked (frameBase : Nat) (frameEnd : Nat)
  | trapStkof
  | trapMstkerr
  deriving DecidableEq, Repr

structure HardwareState where
  mode : PrivMode
  psp : Nat
  coreSavedMsp : Nat
  coreReturnPc : Nat
  coreSecret : Nat
  sandboxArena : Nat
  mmioState : Nat
  faultCount : Nat
  deriving DecidableEq, Repr

/-- Address-based ARMv7-M/v8-M hardware `PushStack` transition on exception entry
    (`SVC #0` or `MemManage`) from unprivileged Thread mode using `PSP`. -/
def pushStackStep
    (cfg : MpuConfig) (st : HardwareState) (_cause : ExceptionCause) (frameVal : Nat) :
    HardwareState × PushStackOutcome :=
  if st.psp < PUSHSTACK_FRAME_BYTES then
    let outcome :=
      if cfg.psplim > 0 then PushStackOutcome.trapStkof else PushStackOutcome.trapMstkerr
    ({ st with mode := PrivMode.privileged, faultCount := st.faultCount + 1 }, outcome)
  else
    let frameBase := st.psp - PUSHSTACK_FRAME_BYTES
    if frameBase < cfg.psplim then
      ({ st with mode := PrivMode.privileged, faultCount := st.faultCount + 1 },
       PushStackOutcome.trapStkof)
    else if frameWriteAllowed cfg frameBase then
      let frameEnd := frameBase + PUSHSTACK_FRAME_BYTES
      let hitCoreSram := rangesOverlap frameBase frameEnd CORE_SRAM_BASE CORE_SRAM_END
      let hitCoreSecret := rangesOverlap frameBase frameEnd CORE_SECRET_BASE CORE_SECRET_END
      let hitSandbox := rangesOverlap frameBase frameEnd SANDBOX_BASE SANDBOX_END
      let hitMmio := rangesOverlap frameBase frameEnd MMIO_BASE MMIO_END
      let st' : HardwareState := {
        mode := PrivMode.privileged
        psp := frameBase
        coreSavedMsp := if hitCoreSram then frameVal else st.coreSavedMsp
        coreReturnPc := if hitCoreSram then frameVal else st.coreReturnPc
        coreSecret := if hitCoreSecret then frameVal else st.coreSecret
        sandboxArena := if hitSandbox then frameVal else st.sandboxArena
        mmioState := if hitMmio then frameVal else st.mmioState
        faultCount := st.faultCount
      }
      (st', PushStackOutcome.stacked frameBase frameEnd)
    else
      ({ st with mode := PrivMode.privileged, faultCount := st.faultCount + 1 },
       PushStackOutcome.trapMstkerr)

theorem privWriteAllowed_hardened_iff (addr : Nat) :
    privWriteAllowed hardenedMpuConfig addr = true ↔
      SANDBOX_BASE ≤ addr ∧ addr < SANDBOX_END := by
  unfold privWriteAllowed hardenedMpuConfig inRange
  by_cases h : SANDBOX_BASE ≤ addr ∧ addr < SANDBOX_END
  · simp [h]
  · simp [h]

theorem frameWriteAllowed_hardened_bounds {frameBase : Nat}
    (h : frameWriteAllowed hardenedMpuConfig frameBase = true) :
    SANDBOX_BASE ≤ frameBase ∧ frameBase + PUSHSTACK_FRAME_BYTES ≤ SANDBOX_END := by
  unfold frameWriteAllowed wordWriteAllowed at h
  simp only [Bool.and_eq_true] at h
  have hFirst : privWriteAllowed hardenedMpuConfig frameBase = true := h.1.1.1.1.1.1.1.1.1.1
  have hLast : privWriteAllowed hardenedMpuConfig (frameBase + 28 + 3) = true := h.2.2
  rw [privWriteAllowed_hardened_iff] at hFirst hLast
  unfold PUSHSTACK_FRAME_BYTES SANDBOX_BASE SANDBOX_END at *
  omega

/-- Vulnerability witness: under naive MPU config (`PRIVDEFENA=1`, `coreWritableInSandbox=true`,
    `PSPLIM=0`), an attacker-controlled `PSP = 0x20008020` causes privileged hardware `PushStack`
    to succeed and overwrite `coreSecret` at `[0x20008000, 0x20008020)`. -/
theorem naive_pushstack_vulnerable_witness
    (st : HardwareState) (cause : ExceptionCause) (frameVal : Nat)
    (hDiff : frameVal ≠ st.coreSecret) :
    ∃ psp : Nat,
      psp = 0x20008020 ∧
      let res := pushStackStep naiveMpuConfig { st with psp := psp } cause frameVal
      res.2 = PushStackOutcome.stacked 0x20008000 0x20008020 ∧
      res.1.coreSecret ≠ st.coreSecret := by
  refine ⟨0x20008020, rfl, ?_⟩
  have hAllow : frameWriteAllowed naiveMpuConfig 0x20008000 = true := by decide
  have hHit : rangesOverlap 0x20008000 0x20008020 CORE_SECRET_BASE CORE_SECRET_END = true := by
    decide
  unfold pushStackStep
  simp only [PUSHSTACK_FRAME_BYTES]
  have hNotUnder : ¬ (0x20008020 < 32) := by decide
  have hNotLim : ¬ (0x20008020 - 32 < naiveMpuConfig.psplim) := by decide
  have hSub : 0x20008020 - 32 = 0x20008000 := by decide
  have hAdd : 0x20008000 + 32 = 0x20008020 := by decide
  simp only [hNotUnder, ↓reduceIte, hNotLim, hSub, hAdd, hAllow, hHit]
  exact ⟨trivial, hDiff⟩

/-- Companion witness: arming `PSPLIM = 0x20020000` without disabling `PRIVDEFENA` still
    permits an attacker-chosen `PSP = 0x40000020` above Sandbox Arena to corrupt `mmioState`. -/
theorem psplim_without_privdefena_off_vulnerable_witness
    (st : HardwareState) (cause : ExceptionCause) (frameVal : Nat)
    (hDiff : frameVal ≠ st.mmioState) :
    ∃ psp : Nat,
      psp = 0x40000020 ∧
      let cfg : MpuConfig :=
        { privdefena := true, coreWritableInSandbox := false, psplim := SANDBOX_BASE }
      let res := pushStackStep cfg { st with psp := psp } cause frameVal
      res.2 = PushStackOutcome.stacked 0x40000000 0x40000020 ∧
      res.1.mmioState ≠ st.mmioState := by
  refine ⟨0x40000020, rfl, ?_⟩
  let cfg : MpuConfig :=
    { privdefena := true, coreWritableInSandbox := false, psplim := SANDBOX_BASE }
  have hAllow : frameWriteAllowed cfg 0x40000000 = true := by decide
  have hHit : rangesOverlap 0x40000000 0x40000020 MMIO_BASE MMIO_END = true := by decide
  unfold pushStackStep
  simp only [PUSHSTACK_FRAME_BYTES]
  have hNotUnder : ¬ (0x40000020 < 32) := by decide
  have hSub : 0x40000020 - 32 = 0x40000000 := by decide
  have hNotLim : ¬ (0x40000000 < SANDBOX_BASE) := by decide
  have hAdd : 0x40000000 + 32 = 0x40000020 := by decide
  simp only [hNotUnder, ↓reduceIte, hSub, hNotLim, hAdd, hAllow, hHit]
  exact ⟨rfl, hDiff⟩

/-- Hardened `PushStack` soundness: under `PRIVDEFENA=0`, `coreWritableInSandbox=false`, and
    `PSPLIM=0x20020000`, for EVERY arbitrary attacker-chosen `psp : Nat`, hardware `PushStack`
    either writes strictly inside `[0x20020000, 0x20030000)` OR traps synchronously
    (`STKOF` / `MSTKERR`), and unconditionally preserves `coreSecret`, `coreSavedMsp`,
    `coreReturnPc`, and `mmioState`. -/
theorem hardened_pushstack_preserves_trusted_state
    (st : HardwareState) (psp : Nat) (cause : ExceptionCause) (frameVal : Nat) :
    let res := pushStackStep hardenedMpuConfig { st with psp := psp } cause frameVal
    ((∃ lo hi,
        res.2 = PushStackOutcome.stacked lo hi ∧
        SANDBOX_BASE ≤ lo ∧ hi ≤ SANDBOX_END ∧ hi = lo + PUSHSTACK_FRAME_BYTES) ∨
      res.2 = PushStackOutcome.trapStkof ∨
      res.2 = PushStackOutcome.trapMstkerr) ∧
    res.1.coreSecret = st.coreSecret ∧
    res.1.coreSavedMsp = st.coreSavedMsp ∧
    res.1.coreReturnPc = st.coreReturnPc ∧
    res.1.mmioState = st.mmioState := by
  dsimp only
  unfold pushStackStep
  by_cases hUnder : psp < PUSHSTACK_FRAME_BYTES
  · simp [hUnder, hardenedMpuConfig, SANDBOX_BASE]
  · simp only [hUnder, ↓reduceIte]
    by_cases hLim : psp - PUSHSTACK_FRAME_BYTES < hardenedMpuConfig.psplim
    · simp [hLim]
    · simp only [hLim, ↓reduceIte]
      by_cases hAllow : frameWriteAllowed hardenedMpuConfig (psp - PUSHSTACK_FRAME_BYTES) = true
      · have hBounds := frameWriteAllowed_hardened_bounds hAllow
        have hNoCoreSram :
            rangesOverlap (psp - PUSHSTACK_FRAME_BYTES)
              (psp - PUSHSTACK_FRAME_BYTES + PUSHSTACK_FRAME_BYTES)
              CORE_SRAM_BASE CORE_SRAM_END = false := by
          unfold rangesOverlap CORE_SRAM_BASE CORE_SRAM_END SANDBOX_BASE SANDBOX_END
            PUSHSTACK_FRAME_BYTES at *
          simp only [decide_eq_false_iff_not]
          omega
        have hNoCoreSecret :
            rangesOverlap (psp - PUSHSTACK_FRAME_BYTES)
              (psp - PUSHSTACK_FRAME_BYTES + PUSHSTACK_FRAME_BYTES)
              CORE_SECRET_BASE CORE_SECRET_END = false := by
          unfold rangesOverlap CORE_SECRET_BASE CORE_SECRET_END SANDBOX_BASE SANDBOX_END
            PUSHSTACK_FRAME_BYTES at *
          simp only [decide_eq_false_iff_not]
          omega
        have hNoMmio :
            rangesOverlap (psp - PUSHSTACK_FRAME_BYTES)
              (psp - PUSHSTACK_FRAME_BYTES + PUSHSTACK_FRAME_BYTES)
              MMIO_BASE MMIO_END = false := by
          unfold rangesOverlap MMIO_BASE MMIO_END SANDBOX_BASE SANDBOX_END
            PUSHSTACK_FRAME_BYTES at *
          simp only [decide_eq_false_iff_not]
          omega
        simp only [hAllow, ↓reduceIte, hNoCoreSram, hNoCoreSecret, hNoMmio, Bool.false_eq_true]
        exact ⟨Or.inl ⟨psp - PUSHSTACK_FRAME_BYTES,
          psp - PUSHSTACK_FRAME_BYTES + PUSHSTACK_FRAME_BYTES,
          rfl, hBounds.1, hBounds.2, rfl⟩, trivial, trivial, trivial, trivial⟩
      · simp [hAllow]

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

/-! ## 4b. Formal Constant-Path Gate CFG (`FixedPathGate`) -/

/-- Typed straight-line ARM Thumb-2 gate instructions (structurally branch-free and loop-free). -/
inductive StraightLineInsn where
  | pushCalleeRegs
  | popCalleeRegs
  | saveMsp
  | saveReturnPc
  | writeMpuRegion (enableSandbox : Bool)
  | barrierDsb
  | barrierIsb
  | writePsp
  | writePsplim (armed : Bool)
  | moveArg
  | writeControl (mode : PrivMode)
  | svcTrap
  | restoreHandlerMsp
  | buildCoreReturnFrame
  | excReturn
  deriving DecidableEq, Repr

structure GateArgs where
  r0 : Nat
  r1 : Nat
  r2 : Nat
  r3 : Nat
  deriving DecidableEq, Repr

structure GateExecState where
  mode : PrivMode
  mpuSandboxEnabled : Bool
  psplimArmed : Bool
  args : GateArgs
  retiredInsns : Nat
  deriving DecidableEq, Repr

/-- Single-instruction semantics for straight-line gate execution: updates architectural
    state and retires exactly 1 instruction independent of register payload values. -/
def stepStraightLine (st : GateExecState) (insn : StraightLineInsn) : GateExecState :=
  match insn with
  | StraightLineInsn.writeMpuRegion en =>
    { st with mpuSandboxEnabled := en, retiredInsns := st.retiredInsns + 1 }
  | StraightLineInsn.writePsplim armed =>
    { st with psplimArmed := armed, retiredInsns := st.retiredInsns + 1 }
  | StraightLineInsn.writeControl m =>
    { st with mode := m, retiredInsns := st.retiredInsns + 1 }
  | StraightLineInsn.svcTrap =>
    { st with mode := PrivMode.privileged, retiredInsns := st.retiredInsns + 1 }
  | StraightLineInsn.moveArg =>
    { st with
      args := { r0 := st.args.r1, r1 := st.args.r2, r2 := st.args.r3, r3 := st.args.r0 },
      retiredInsns := st.retiredInsns + 1 }
  | _ =>
    { st with retiredInsns := st.retiredInsns + 1 }

def execStraightLine (st : GateExecState) : List StraightLineInsn → GateExecState
  | [] => st
  | i :: rest => execStraightLine (stepStraightLine st i) rest

/-- A branch-free sandbox trampoline consisting of a straight-line entry gate and exit gate. -/
structure FixedPathGate where
  entryGate : List StraightLineInsn
  exitGate : List StraightLineInsn
  deriving DecidableEq, Repr

/-- Concrete Zero-Jitter VEX ARMv7-M/v8-M trampoline model (`mpu_sandbox_call` + `SVC_Handler`). -/
def zeroJitterVexGate : FixedPathGate :=
  { entryGate := [
      StraightLineInsn.pushCalleeRegs,
      StraightLineInsn.saveMsp,
      StraightLineInsn.saveReturnPc,
      StraightLineInsn.writePsplim true,
      StraightLineInsn.writeMpuRegion true,
      StraightLineInsn.barrierDsb,
      StraightLineInsn.barrierIsb,
      StraightLineInsn.writePsp,
      StraightLineInsn.moveArg,
      StraightLineInsn.writeControl PrivMode.unprivileged,
      StraightLineInsn.barrierIsb
    ]
    exitGate := [
      StraightLineInsn.svcTrap,
      StraightLineInsn.restoreHandlerMsp,
      StraightLineInsn.writeMpuRegion false,
      StraightLineInsn.barrierDsb,
      StraightLineInsn.barrierIsb,
      StraightLineInsn.writeControl PrivMode.privileged,
      StraightLineInsn.barrierIsb,
      StraightLineInsn.buildCoreReturnFrame,
      StraightLineInsn.excReturn,
      StraightLineInsn.popCalleeRegs
    ] }

def execFixedGate (gate : FixedPathGate) (r0 r1 r2 r3 : Nat) : GateExecState :=
  let init : GateExecState := {
    mode := PrivMode.privileged
    mpuSandboxEnabled := false
    psplimArmed := false
    args := { r0 := r0, r1 := r1, r2 := r2, r3 := r3 }
    retiredInsns := 0
  }
  let afterEntry := execStraightLine init gate.entryGate
  execStraightLine afterEntry gate.exitGate

def fixedGateCost (gate : FixedPathGate) (r0 r1 r2 r3 : Nat) : Nat :=
  (execFixedGate gate r0 r1 r2 r3).retiredInsns

theorem stepStraightLine_retiredInsns (st : GateExecState) (insn : StraightLineInsn) :
    (stepStraightLine st insn).retiredInsns = st.retiredInsns + 1 := by
  cases insn <;> rfl

theorem execStraightLine_retiredInsns (st : GateExecState) (insns : List StraightLineInsn) :
    (execStraightLine st insns).retiredInsns = st.retiredInsns + insns.length := by
  induction insns generalizing st with
  | nil => simp [execStraightLine]
  | cons i rest ih =>
    simp only [execStraightLine, List.length_cons]
    rw [ih, stepStraightLine_retiredInsns]
    omega

/-- Constant-path gate theorem: for ANY input arguments `(r0, r1, r2, r3)`, total gate
    instruction count equals `gate.entryGate.length + gate.exitGate.length`. -/
theorem fixed_gate_constant_cost (gate : FixedPathGate) (r0 r1 r2 r3 : Nat) :
    fixedGateCost gate r0 r1 r2 r3 = gate.entryGate.length + gate.exitGate.length := by
  unfold fixedGateCost execFixedGate
  rw [execStraightLine_retiredInsns, execStraightLine_retiredInsns]
  simp

/-- Composition with `all_eq_implies_zero_jitter`: any non-empty trace of calls through a
    `FixedPathGate` across arbitrary input arguments has `jitter = 0`. -/
theorem fixed_gate_zero_jitter
    (gate : FixedPathGate) (inputs : List GateArgs) (h : inputs ≠ []) :
    jitter (inputs.map (fun a => fixedGateCost gate a.r0 a.r1 a.r2 a.r3))
      (by intro hnil; exact h (List.map_eq_nil_iff.mp hnil)) = 0 := by
  apply all_eq_implies_zero_jitter (gate.entryGate.length + gate.exitGate.length)
  intro x hx
  rw [List.mem_map] at hx
  rcases hx with ⟨a, _, rfl⟩
  exact fixed_gate_constant_cost gate a.r0 a.r1 a.r2 a.r3

/-! ## 5. Lossless Sub-Instruction Witness & Phase-Ambiguity Bounds for QEMU `-icount shift=6` -/

/-- Virtual SysTick ticks at 25 MHz (40 ns/tick) under QEMU `-icount shift=6` (64 ns/insn). -/
def systickTicksShift6 (insns : Nat) : Nat :=
  (64 * insns) / 40

/-- Elapsed SysTick ticks across `k` instructions starting from absolute count `n0`. -/
def deltaTicksShift6 (n0 k : Nat) : Nat :=
  systickTicksShift6 (n0 + k) - systickTicksShift6 n0

theorem icount_shift6_strict_mono {a b : Nat} (h : a < b) :
    systickTicksShift6 a < systickTicksShift6 b := by
  unfold systickTicksShift6
  omega

theorem icount_shift6_injective {a b : Nat}
    (h : systickTicksShift6 a = systickTicksShift6 b) :
    a = b := by
  unfold systickTicksShift6 at h
  omega

/-- Phase-aligned delta injectivity: when both measurement starts are aligned to the
    5-instruction tick phase (`n0 % 5 = 0` and `n1 % 5 = 0`, where `5 * 64 = 320 = 8 * 40`),
    equal tick deltas strictly imply equal retired instruction counts (`k1 = k2`). -/
theorem icount_shift6_delta_aligned_injective {n0 n1 k1 k2 : Nat}
    (hAlign0 : n0 % 5 = 0) (hAlign1 : n1 % 5 = 0)
    (hDelta : deltaTicksShift6 n0 k1 = deltaTicksShift6 n1 k2) :
    k1 = k2 := by
  unfold deltaTicksShift6 systickTicksShift6 at hDelta
  omega

/-- Unaligned delta ambiguity bound: for ANY unaligned starting instruction counts
    `n0, n1 : Nat`, equal SysTick deltas bound instruction variance to at most `±1`
    retired instruction (`k1 ≤ k2 + 1 ∧ k2 ≤ k1 + 1`). -/
theorem icount_shift6_delta_unaligned_bound {n0 n1 k1 k2 : Nat}
    (hDelta : deltaTicksShift6 n0 k1 = deltaTicksShift6 n1 k2) :
    k1 ≤ k2 + 1 ∧ k2 ≤ k1 + 1 := by
  unfold deltaTicksShift6 systickTicksShift6 at hDelta
  omega

/-- Concrete counterexample witness showing why phase alignment is mathematically necessary:
    `deltaTicksShift6 3 2 = 4 = deltaTicksShift6 0 3` despite `2 ≠ 3`. -/
theorem icount_shift6_unaligned_collision_example :
    deltaTicksShift6 3 2 = deltaTicksShift6 0 3 ∧ deltaTicksShift6 3 2 = 4 := by
  decide

end ZeroJitterVex
