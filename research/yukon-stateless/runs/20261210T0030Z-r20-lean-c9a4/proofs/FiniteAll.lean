import LoadingBridge

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

theorem all_take_drop {α : Type} (xs : List α) (p : α → Bool) (n : Nat)
    (hfirst : (xs.take n).all p = true) (hrest : (xs.drop n).all p = true) :
    xs.all p = true := by
  have h := congrArg (fun ys : List α => ys.all p) (List.take_append_drop n xs)
  rw [List.all_append, hfirst, hrest] at h
  exact h.symm

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
