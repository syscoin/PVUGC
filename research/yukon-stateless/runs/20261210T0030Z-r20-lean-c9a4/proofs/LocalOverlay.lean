import MemoryBridge

/-!
Local literal-memory checkpoints for the actual upstream symbolic executor.
The finite check visits only the local patch, rather than the entire global map.
All machine-state equalities remain parametric in untouched fallback state.
-/

namespace ShrincsGolfCandidate.R19.FiniteMemory

variable {α β : Type} [DecidableEq α] [DecidableEq β]

theorem lookup_append (xs ys : List (α × β)) (a : α) :
    lookup (xs ++ ys) a = (lookup xs a).or (lookup ys a) := by
  induction xs with
  | nil => rfl
  | cons kv rest ih =>
    obtain ⟨k, v⟩ := kv
    by_cases h : a = k
    · simp only [List.cons_append, lookup, if_pos h, Option.some_or]
    · simp only [List.cons_append, lookup, if_neg h, ih]

theorem overlay_comp (fallback : α → β) (xs ys : List (α × β)) :
    overlay (overlay fallback ys) xs = overlay fallback (xs ++ ys) := by
  funext a
  unfold overlay
  rw [lookup_append]
  cases lookup xs a <;> rfl

theorem overlay_eq_of_values (memory : α → β) (patch : List (α × β))
    (h : ∀ a v, (a, v) ∈ patch → memory a = v) :
    overlay memory patch = memory := by
  funext a
  induction patch with
  | nil => rfl
  | cons kv rest ih =>
    obtain ⟨k, v⟩ := kv
    change (if a = k then some v else lookup rest a).getD (memory a) = memory a
    by_cases hk : a = k
    · subst a
      simp only [if_pos rfl, Option.getD_some]
      exact (h k v (List.mem_cons_self)).symm
    · simp only [if_neg hk]
      exact ih (fun a w hw => h a w (List.mem_cons_of_mem (k, v) hw))

/-- Every local read pair is already represented by the global first-value map. -/
def agreesWith (patch global : List (α × β)) : Bool :=
  patch.all fun kv => decide (lookup global kv.1 = some kv.2)

theorem overlay_patch_eq (fallback : α → β) (patch global : List (α × β))
    (h : ∀ a v, (a, v) ∈ patch → lookup global a = some v) :
    overlay (overlay fallback global) patch = overlay fallback global := by
  apply overlay_eq_of_values
  intro a v hv
  simp only [overlay, h a v hv, Option.getD_some]

theorem overlay_patch_eq_of_check (fallback : α → β) (patch global : List (α × β))
    (h : agreesWith patch global = true) :
    overlay (overlay fallback global) patch = overlay fallback global := by
  apply overlay_patch_eq
  intro a v hv
  exact of_decide_eq_true (List.all_eq_true.mp h (a, v) hv)

theorem overlay_append_eq_of_check (fallback : α → β) (patch global : List (α × β))
    (h : agreesWith patch global = true) :
    overlay fallback (patch ++ global) = overlay fallback global := by
  rw [← overlay_comp]
  exact overlay_patch_eq_of_check fallback patch global h

end ShrincsGolfCandidate.R19.FiniteMemory

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19

theorem memEval_literal_function (s : MachineState) (words : List (Word × Word)) :
    memEval s (literalMem words) = FiniteMemory.overlay s.getMem words := by
  funext a
  exact memEval_literal s words a

/-- A finite local patch which agrees with the global map leaves all memory
unchanged, including every word outside both finite maps. -/
theorem local_mem_identity (fallback : MachineState) (pc : Word)
    (globalState : SymState) (patch global : List (Word × Word))
    (hglobal : globalState.mem = literalMem global)
    (hcheck : FiniteMemory.agreesWith patch global = true) :
    memEval (globalState.toState fallback pc) (literalMem patch) =
      (globalState.toState fallback pc).getMem := by
  funext a
  rw [memEval_literal]
  change FiniteMemory.overlay (memEval fallback globalState.mem) patch a =
    memEval fallback globalState.mem a
  rw [hglobal]
  rw [memEval_literal_function]
  exact congrFun (FiniteMemory.overlay_patch_eq_of_check fallback.getMem patch global hcheck) a

/-- Literal local register values are independent of the fallback registers. -/
def ConstantRegs (regs : RegFile) : Prop :=
  ∀ r, ∃ value, regs.get r = .c value

/-- Composition of the actual symbolic states: newer local words shadow the
global map, and all other machine metadata comes from the original fallback. -/
theorem local_state_comp_eval (fallback : MachineState) (pc pc' : Word)
    (localState globalState : SymState) (patch global : List (Word × Word))
    (hregs : ∀ r, (localState.regs.get r).eval (globalState.toState fallback pc) =
      (localState.regs.get r).eval fallback)
    (hlocal : localState.mem = literalMem patch)
    (hglobal : globalState.mem = literalMem global) :
    localState.toState (globalState.toState fallback pc) pc' =
      ({localState with mem := literalMem (patch ++ global)}).toState fallback pc' := by
  apply MachineState.ext' <;> try rfl
  · funext r
    by_cases hzero : r = .x0
    · subst r
      rfl
    · change (if r = .x0 then _ else (localState.regs.get r).eval _) =
        (if r = .x0 then _ else (localState.regs.get r).eval _)
      simp only [if_neg hzero]
      exact hregs r
  · funext a
    change memEval (globalState.toState fallback pc) localState.mem a =
      memEval fallback (literalMem (patch ++ global)) a
    rw [hlocal, memEval_literal, memEval_literal]
    change FiniteMemory.overlay (memEval fallback globalState.mem) patch a = _
    rw [hglobal]
    rw [memEval_literal_function]
    exact congrFun (FiniteMemory.overlay_comp fallback.getMem patch global) a

theorem local_state_comp (fallback : MachineState) (pc pc' : Word)
    (localState globalState : SymState) (patch global : List (Word × Word))
    (hregs : ConstantRegs localState.regs)
    (hlocal : localState.mem = literalMem patch)
    (hglobal : globalState.mem = literalMem global) :
    localState.toState (globalState.toState fallback pc) pc' =
      ({localState with mem := literalMem (patch ++ global)}).toState fallback pc' := by
  apply local_state_comp_eval fallback pc pc' localState globalState patch global
    (hlocal := hlocal) (hglobal := hglobal)
  intro r
  obtain ⟨value, hvalue⟩ := hregs r
  rw [hvalue]
  rfl

theorem local_state_identity_eval (fallback : MachineState) (pc pc' : Word)
    (localState globalState : SymState) (patch global : List (Word × Word))
    (hregs : ∀ r, (localState.regs.get r).eval (globalState.toState fallback pc) =
      (globalState.regs.get r).eval fallback)
    (hlocal : localState.mem = literalMem patch)
    (hglobal : globalState.mem = literalMem global)
    (hcheck : FiniteMemory.agreesWith patch global = true) :
    localState.toState (globalState.toState fallback pc) pc' =
      globalState.toState fallback pc' := by
  apply MachineState.ext' <;> try rfl
  · funext r
    by_cases hzero : r = .x0
    · subst r
      rfl
    · change (if r = .x0 then _ else (localState.regs.get r).eval _) =
        (if r = .x0 then _ else (globalState.regs.get r).eval _)
      simp only [if_neg hzero]
      exact hregs r
  · funext a
    change memEval (globalState.toState fallback pc) localState.mem a =
      memEval fallback globalState.mem a
    rw [hlocal]
    exact congrFun (local_mem_identity fallback pc globalState patch global hglobal hcheck) a

/-- Seed a local proof from a global literal checkpoint.  A small checked local
map and the checkpoint's literal registers reconstruct exactly that checkpoint;
only the supplied PC is selected. -/
theorem local_state_identity (fallback : MachineState) (pc pc' : Word)
    (globalState : SymState) (patch global : List (Word × Word))
    (hregs : ConstantRegs globalState.regs)
    (hglobal : globalState.mem = literalMem global)
    (hcheck : FiniteMemory.agreesWith patch global = true) :
    ({globalState with mem := literalMem patch}).toState
        (globalState.toState fallback pc) pc' = globalState.toState fallback pc' := by
  apply local_state_identity_eval fallback pc pc' {globalState with mem := literalMem patch}
    globalState patch global (hlocal := rfl) (hglobal := hglobal) (hcheck := hcheck)
  intro r
  obtain ⟨value, hvalue⟩ := hregs r
  change (globalState.regs.get r).eval _ = (globalState.regs.get r).eval _
  rw [hvalue]
  rfl

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
