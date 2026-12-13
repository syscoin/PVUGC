import ShrincsGolfCandidate.S2795.PairEJ3Data

/-! Proposed bounded proof of the unchanged PairEJ3 calculation.
The generic lemmas below only reassemble independently kernel-checked equalities.
The original upstream definitions and exported theorem types are preserved. -/

set_option Elab.async false
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000

namespace P512G.PairEJ3Bounded

/-- Reassemble finite lists from equal fixed-width blocks. -/
theorem eq_of_blocks {α : Type} (xs ys : List α) (width count : Nat)
    (hx : xs.length ≤ width * count) (hy : ys.length ≤ width * count)
    (h : ∀ i < count,
      (xs.drop (width * i)).take width = (ys.drop (width * i)).take width) :
    xs = ys := by
  induction count generalizing xs ys with
  | zero =>
    have ex : xs = [] := List.eq_nil_of_length_eq_zero (by simpa using hx)
    have ey : ys = [] := List.eq_nil_of_length_eq_zero (by simpa using hy)
    exact ex.trans ey.symm
  | succ count ih =>
    have hfirst : xs.take width = ys.take width := by
      simpa only [Nat.mul_zero, List.drop_zero] using h 0 (Nat.zero_lt_succ count)
    have hrest : xs.drop width = ys.drop width := by
      apply ih (xs.drop width) (ys.drop width)
      · simp only [List.length_drop, Nat.mul_succ] at hx ⊢
        omega
      · simp only [List.length_drop, Nat.mul_succ] at hy ⊢
        omega
      · intro i hi
        rw [List.drop_drop, List.drop_drop]
        simpa only [Nat.mul_succ, Nat.add_comm] using h (i + 1) (by omega)
    calc
      xs = xs.take width ++ xs.drop width := (List.take_append_drop width xs).symm
      _ = ys.take width ++ ys.drop width := congrArg₂ List.append hfirst hrest
      _ = ys := List.take_append_drop width ys

/-- A map can be checked in bounded blocks without one monolithic reduction. -/
theorem map_eq_of_blocks {α β : Type} (f : α → β) (xs : List α) (ys : List β)
    (width count : Nat) (hx : xs.length ≤ width * count)
    (hy : ys.length ≤ width * count)
    (h : ∀ i < count,
      (((xs.drop (width * i)).take width).map f) =
        (ys.drop (width * i)).take width) :
    xs.map f = ys := by
  apply eq_of_blocks (xs.map f) ys width count
  · simpa only [List.length_map] using hx
  · exact hy
  · intro i hi
    simpa only [List.map_take, List.map_drop] using h i hi

/-- Extensionality of the upstream tabulation helper through its proved getter. -/
theorem tab_eq_of_get {α : Type} (d : α) (n : Nat) (f : Nat → α) (ys : List α)
    (hlen : ys.length = n) (h : ∀ i < n, f i = get d ys i) :
    tab n f = ys := by
  apply List.ext_getElem
  · simp only [tab, mp_eq, List.length_map, List.length_range, hlen]
  · intro i hi hj
    have hn : i < n := by simpa only [tab, mp_eq, List.length_map, List.length_range] using hi
    calc
      (tab n f)[i] = get d (tab n f) i := by
        rw [get_eq, List.getD_eq_getElem _ _ hi]
      _ = f i := get_tab d f hn
      _ = get d ys i := h i hn
      _ = ys[i] := by rw [get_eq, List.getD_eq_getElem _ _ hj]

clit weight15 := mk WXa 16 B560 1
clit sums15 := swL weight15 0
clit choices15 := CBJ weight15 (sI 15)
clit owners15 := mp (tJ 8 R01 sums15 15) choices15
clit projected15 := mp (prJ 8 PI) owners15
clit grouped15 := GPJ projected15

theorem weight15_eq : mk WXa 16 B560 1 = weight15 :=
  eqL_eq (fun _ _ h => Nat.eq_of_beq_eq_true h) _ _ (by decide +kernel)

theorem sums15_eq : swL weight15 0 = sums15 :=
  eqL_eq (fun _ _ h => Nat.eq_of_beq_eq_true h) _ _ (by decide +kernel)

theorem choices15_eq : CBJ weight15 (sI 15) = choices15 :=
  eqL_eq (eqL_eq (fun _ _ h => Nat.eq_of_beq_eq_true h)) _ _ (by decide +kernel)

end P512G.PairEJ3Bounded
