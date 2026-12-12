import ConcreteLoading

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory

theorem overlay_all_zero (xs : List (Word × Word))
    (h : xs.all (fun kv => decide (kv.2 = 0#64)) = true) :
    overlay (fun _ => 0#64) xs = (fun _ => 0#64) := by
  induction xs with
  | nil => rfl
  | cons kv rest ih =>
    obtain ⟨k, v⟩ := kv
    simp only [List.all_cons, Bool.and_eq_true] at h
    have hv : v = 0#64 := of_decide_eq_true h.1
    funext a
    change (if a = k then some v else lookup rest a).getD 0#64 = 0#64
    rw [hv]
    by_cases ha : a = k
    · simp only [if_pos ha, Option.getD_some]
    · simp only [if_neg ha]
      exact congrFun (ih h.2) a

theorem equalWithZero_of_eq (xs ys : List (Word × Word))
    (h : overlay (fun _ => 0#64) xs = overlay (fun _ => 0#64) ys) :
    equalWithZero xs ys = true := by
  apply List.all_eq_true.mpr
  intro kv _
  simpa only [decide_eq_true_eq] using congrFun h kv.1

theorem overlay_zero_prefix (zeros words : List (Word × Word)) (limit : Nat)
    (hz : zeros.all (fun kv => decide (kv.2 = 0#64)) = true)
    (hl : zeros.all (fun kv => decide (kv.1.toNat < limit)) = true)
    (hr : words.all (fun kv => decide (limit ≤ kv.1.toNat)) = true) :
    overlay (fun _ => 0#64) (zeros ++ words) = overlay (fun _ => 0#64) words := by
  rw [overlay_append, ← overlay_commute_of_separated (fun _ => 0#64) zeros words limit hl hr,
    overlay_all_zero zeros hz]

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
