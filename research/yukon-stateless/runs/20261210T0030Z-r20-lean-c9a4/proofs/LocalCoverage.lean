import LocalOverlay

/-! Linear-support checking of a sequence of local decoder memory updates. -/

namespace ShrincsGolfCandidate.R19.FiniteMemory

variable {α β : Type} [DecidableEq α] [DecidableEq β]

/-- Every source key is represented in the target map.  Values are checked
separately, once per target pair, by `agreesWith target source`. -/
def keysCovered (source target : List (α × β)) : Bool :=
  source.all fun kv => (lookup target kv.1).isSome

theorem lookup_some_mem {source : List (α × β)} {a : α} {v : β}
    (h : lookup source a = some v) : (a, v) ∈ source := by
  induction source with
  | nil => cases h
  | cons kv rest ih =>
    obtain ⟨k, value⟩ := kv
    by_cases hk : a = k
    · subst a
      have heq : value = v := by simpa [lookup] using h
      subst v
      exact List.mem_cons_self
    · simp only [lookup, if_neg hk] at h
      exact List.mem_cons_of_mem (k, value) (ih h)

theorem lookup_isSome_of_mem {source : List (α × β)} {a : α} {v : β}
    (h : (a, v) ∈ source) : (lookup source a).isSome = true := by
  induction source with
  | nil => cases h
  | cons kv rest ih =>
    obtain ⟨k, value⟩ := kv
    by_cases hk : a = k
    · simp only [lookup, if_pos hk, Option.isSome_some]
    · simp only [lookup, if_neg hk]
      apply ih
      rcases List.mem_cons.mp h with hhead | htail
      · exact False.elim (hk (congrArg Prod.fst hhead))
      · exact htail

theorem keysCovered_self (source : List (α × β)) : keysCovered source source = true := by
  apply List.all_eq_true.mpr
  intro kv hkv
  exact lookup_isSome_of_mem hkv

theorem keysCovered_append (first second target : List (α × β)) :
    keysCovered (first ++ second) target =
      (keysCovered first target && keysCovered second target) := by
  simp only [keysCovered, List.all_append]

theorem keysCovered_append_true {first second target : List (α × β)}
    (hfirst : keysCovered first target = true)
    (hsecond : keysCovered second target = true) :
    keysCovered (first ++ second) target = true := by
  rw [keysCovered_append, hfirst, hsecond]
  rfl

theorem keysCovered_congr_keys {first second : List (α × β)}
    (hkeys : first.map Prod.fst = second.map Prod.fst) (target : List (α × β)) :
    keysCovered first target = keysCovered second target := by
  have h := congrArg (fun keys => keys.all (fun a => (lookup target a).isSome)) hkeys
  simpa only [List.all_map, Function.comp_def, keysCovered] using h

theorem keysCovered_of_keys_eq {source target : List (α × β)}
    (hkeys : source.map Prod.fst = target.map Prod.fst) : keysCovered source target = true := by
  rw [keysCovered_congr_keys hkeys target]
  exact keysCovered_self target

/-- Complete map equality from target values and source-key coverage.
This avoids rechecking values for every duplicated source update. -/
theorem lookup_eq_of_coverage (source target : List (α × β))
    (hvalues : agreesWith target source = true)
    (hkeys : keysCovered source target = true) (a : α) :
    lookup source a = lookup target a := by
  cases ht : lookup target a with
  | none =>
    apply lookup_none_of_absent
    intro v hv
    have hc := List.all_eq_true.mp hkeys (a, v) hv
    change (lookup target a).isSome = true at hc
    rw [ht] at hc
    cases hc
  | some v =>
    have hv := lookup_some_mem ht
    exact of_decide_eq_true (List.all_eq_true.mp hvalues (a, v) hv)

theorem overlay_eq_of_coverage (source target : List (α × β))
    (hvalues : agreesWith target source = true)
    (hkeys : keysCovered source target = true) (fallback : α → β) :
    overlay fallback source = overlay fallback target := by
  funext a
  unfold overlay
  rw [lookup_eq_of_coverage source target hvalues hkeys a]

end ShrincsGolfCandidate.R19.FiniteMemory

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19

theorem memEval_eq_of_coverage (fallback : MachineState)
    (source target : List (Word × Word))
    (hvalues : FiniteMemory.agreesWith target source = true)
    (hkeys : FiniteMemory.keysCovered source target = true) :
    memEval fallback (literalMem source) = memEval fallback (literalMem target) := by
  rw [memEval_literal_function, memEval_literal_function]
  exact FiniteMemory.overlay_eq_of_coverage source target hvalues hkeys fallback.getMem

theorem state_eq_of_coverage (fallback : MachineState) (pc : Word)
    (sourceState targetState : SymState) (source target : List (Word × Word))
    (hregs : sourceState.regs = targetState.regs)
    (hsource : sourceState.mem = literalMem source)
    (htarget : targetState.mem = literalMem target)
    (hvalues : FiniteMemory.agreesWith target source = true)
    (hkeys : FiniteMemory.keysCovered source target = true) :
    sourceState.toState fallback pc = targetState.toState fallback pc := by
  apply SymState.toState_congr hregs
  rw [hsource, htarget]
  exact memEval_eq_of_coverage fallback source target hvalues hkeys

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
