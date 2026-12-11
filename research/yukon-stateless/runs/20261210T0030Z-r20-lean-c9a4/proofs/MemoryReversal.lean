import FiniteMemory
import Mathlib.Data.List.Nodup

/-! Reversing a finite memory table with distinct keys does not change lookup.
This replaces an extensional quadratic table check with a linear list equality
and a generic uniqueness proof. -/

namespace ShrincsGolfCandidate.R19.FiniteMemory

variable {α β : Type} [DecidableEq α] [DecidableEq β]

theorem lookup_eq_some_of_mem_unique {source : List (α × β)}
    (hkeys : (source.map Prod.fst).Nodup) {a : α} {v : β}
    (hmem : (a, v) ∈ source) : lookup source a = some v := by
  induction source with
  | nil => cases hmem
  | cons kv rest ih =>
    obtain ⟨k, value⟩ := kv
    have hk : k ∉ rest.map Prod.fst ∧ (rest.map Prod.fst).Nodup := by
      simpa only [List.map_cons, List.nodup_cons] using hkeys
    rcases List.mem_cons.mp hmem with hhead | htail
    · cases hhead
      simp [lookup]
    · have hne : a ≠ k := by
        intro heq
        subst a
        exact hk.1 (List.mem_map.mpr ⟨(k, v), htail, rfl⟩)
      simp only [lookup, if_neg hne]
      exact ih hk.2 htail

theorem lookup_mem_of_eq_some {source : List (α × β)} {a : α} {v : β}
    (h : lookup source a = some v) : (a, v) ∈ source := by
  induction source with
  | nil => cases h
  | cons kv rest ih =>
    obtain ⟨k, value⟩ := kv
    by_cases hk : a = k
    · subst a
      have hv : value = v := by simpa [lookup] using h
      subst v
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem (k, value) (ih (by simpa only [lookup, if_neg hk] using h))

theorem lookup_reverse_of_unique (source : List (α × β))
    (hkeys : (source.map Prod.fst).Nodup) (a : α) :
    lookup source.reverse a = lookup source a := by
  have hrev : (source.reverse.map Prod.fst).Nodup := by
    simpa only [List.map_reverse, List.nodup_reverse] using hkeys
  cases hlookup : lookup source a with
  | none =>
    apply lookup_none_of_absent
    intro v hv
    have heq := lookup_eq_some_of_mem_unique hkeys (List.mem_reverse.mp hv)
    rw [hlookup] at heq
    cases heq
  | some v =>
    exact lookup_eq_some_of_mem_unique hrev
      (List.mem_reverse.mpr (lookup_mem_of_eq_some hlookup))

theorem overlay_reverse_of_unique (source : List (α × β))
    (hkeys : (source.map Prod.fst).Nodup) (fallback : α → β) :
    overlay fallback source.reverse = overlay fallback source := by
  funext a
  unfold overlay
  rw [lookup_reverse_of_unique source hkeys]

end ShrincsGolfCandidate.R19.FiniteMemory
