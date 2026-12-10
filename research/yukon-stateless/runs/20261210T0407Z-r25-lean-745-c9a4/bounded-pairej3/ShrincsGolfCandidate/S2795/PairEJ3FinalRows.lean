import ShrincsGolfCandidate.S2795.PairEJ3Mapped

/-! Reassemble the grouped and final rows without recomputing earlier stages. -/
set_option Elab.async false
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
namespace P512G.PairEJ3Bounded

theorem grouped15_eq : GPJ projected15 = grouped15 :=
  eqL_eq e3_eq _ _ (by decide +kernel)

theorem final_row_0 :
    tab (Nat.mul 2 (Nat.succ 0))
      (fun m => lF 8 grouped15 0 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 0 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_1 :
    tab (Nat.mul 2 (Nat.succ 1))
      (fun m => lF 8 grouped15 1 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 1 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_2 :
    tab (Nat.mul 2 (Nat.succ 2))
      (fun m => lF 8 grouped15 2 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 2 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_3 :
    tab (Nat.mul 2 (Nat.succ 3))
      (fun m => lF 8 grouped15 3 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 3 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_4 :
    tab (Nat.mul 2 (Nat.succ 4))
      (fun m => lF 8 grouped15 4 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 4 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_5 :
    tab (Nat.mul 2 (Nat.succ 5))
      (fun m => lF 8 grouped15 5 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 5 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_6 :
    tab (Nat.mul 2 (Nat.succ 6))
      (fun m => lF 8 grouped15 6 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 6 :=
  e3_eq _ _ (by decide +kernel)

theorem final_row_7 :
    tab (Nat.mul 2 (Nat.succ 7))
      (fun m => lF 8 grouped15 7 (Nat.div m 2) (Nat.mod m 2)) =
        get [] tX15 7 :=
  e3_eq _ _ (by decide +kernel)

theorem rows15_eq :
    (tab 8 fun a => tab (Nat.mul 2 (Nat.succ a))
      (fun m => lF 8 grouped15 a (Nat.div m 2) (Nat.mod m 2))) = tX15 := by
  apply tab_eq_of_get [] 8 _ tX15 (by decide +kernel)
  intro i hi
  interval_cases i
  · exact final_row_0
  · exact final_row_1
  · exact final_row_2
  · exact final_row_3
  · exact final_row_4
  · exact final_row_5
  · exact final_row_6
  · exact final_row_7

theorem exJ15_eq : exJ 8 B560 PI R01 WXa 15 = tX15 := by
  rw [exJ, fL_eq, weight15_eq, fL_eq, sums15_eq, owners15_eq,
    fL3_eq, projected15_eq, fL3_eq, grouped15_eq, f4_eq]
  exact rows15_eq

end P512G.PairEJ3Bounded
