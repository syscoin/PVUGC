import Std

/-! Finite memory overlays with a kernel-checkable extensional equality test.

The decoder touches a fixed finite set of words.  This lemma lets a computed
trace's word map be compared with the required restored map while leaving all
other addresses parametric.  No assumptions about untouched input words are
introduced.
-/

namespace ShrincsGolfCandidate.R19.FiniteMemory

variable {α β : Type} [DecidableEq α] [DecidableEq β]

def lookup (xs : List (α × β)) (a : α) : Option β :=
  match xs with
  | [] => none
  | (k, v) :: rest => if a = k then some v else lookup rest a

def equalOnSupport (xs ys : List (α × β)) : Bool :=
  (xs ++ ys).all fun kv => decide (lookup xs kv.1 = lookup ys kv.1)

theorem lookup_none_of_absent (xs : List (α × β)) (a : α)
    (h : ∀ v, (a, v) ∉ xs) : lookup xs a = none := by
  induction xs with
  | nil => rfl
  | cons kv rest ih =>
    obtain ⟨k, v⟩ := kv
    have hne : a ≠ k := by
      intro heq
      subst k
      exact h v (by simp)
    simp only [lookup, if_neg hne]
    apply ih
    intro w hw
    exact h w (List.mem_cons_of_mem (k, v) hw)

theorem lookup_eq_of_check (xs ys : List (α × β))
    (h : equalOnSupport xs ys = true) (a : α) :
    lookup xs a = lookup ys a := by
  by_cases hm : ∃ v, (a, v) ∈ xs ++ ys
  · obtain ⟨v, hv⟩ := hm
    have hv' := List.all_eq_true.mp h (a, v) hv
    exact of_decide_eq_true hv'
  · have hx : lookup xs a = none := lookup_none_of_absent xs a (by
      intro v hv
      exact hm ⟨v, List.mem_append_left ys hv⟩)
    have hy : lookup ys a = none := lookup_none_of_absent ys a (by
      intro v hv
      exact hm ⟨v, List.mem_append_right xs hv⟩)
    rw [hx, hy]

def overlay (fallback : α → β) (xs : List (α × β)) (a : α) : β :=
  (lookup xs a).getD (fallback a)

theorem overlay_eq_of_check (xs ys : List (α × β))
    (h : equalOnSupport xs ys = true) (fallback : α → β) :
    overlay fallback xs = overlay fallback ys := by
  funext a
  unfold overlay
  rw [lookup_eq_of_check xs ys h a]

end ShrincsGolfCandidate.R19.FiniteMemory
