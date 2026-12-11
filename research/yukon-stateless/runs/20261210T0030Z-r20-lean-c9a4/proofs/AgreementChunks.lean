import LocalOverlay

/-! Reassemble finite-map value checks without normalizing a concatenation of
the complete target table.  Each checked block remains an opaque theorem. -/

namespace ShrincsGolfCandidate.R19.FiniteMemory

variable {α β : Type} [DecidableEq α] [DecidableEq β]

theorem agreesWith_take_drop (source global : List (α × β)) (n : Nat)
    (hfirst : agreesWith (source.take n) global = true)
    (hrest : agreesWith (source.drop n) global = true) :
    agreesWith source global = true := by
  have hsplit : source.take n ++ source.drop n = source := List.take_append_drop n source
  rw [← hsplit]
  simp only [agreesWith, List.all_append] at hfirst hrest ⊢
  rw [hfirst, hrest]
  rfl

theorem agreesWith_of_blocks (source global : List (α × β))
    (blockSize count : Nat) (hlen : source.length ≤ blockSize * count)
    (hblocks : ∀ i < count,
      agreesWith ((source.drop (blockSize * i)).take blockSize) global = true) :
    agreesWith source global = true := by
  induction count generalizing source with
  | zero =>
    have hs : source = [] := List.eq_nil_of_length_eq_zero (by simpa using hlen)
    subst source
    rfl
  | succ count ih =>
    apply agreesWith_take_drop source global blockSize
    · simpa only [Nat.mul_zero, List.drop_zero] using hblocks 0 (Nat.zero_lt_succ count)
    · apply ih (source.drop blockSize)
      · simp only [List.length_drop, Nat.mul_succ] at hlen ⊢
        omega
      · intro i hi
        rw [List.drop_drop]
        simpa only [Nat.mul_succ, Nat.add_comm] using hblocks (i + 1) (by omega)

end ShrincsGolfCandidate.R19.FiniteMemory
