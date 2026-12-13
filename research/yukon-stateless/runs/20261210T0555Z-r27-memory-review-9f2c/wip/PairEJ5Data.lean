import ShrincsGolfCandidate.S2795.PairEJ3
import ShrincsGolfCandidate.S2795.PairEJ4
set_option Elab.async false
/-! # Two owners, round 0 (`PairEJ5.lean`) -/
/-! Two owners of one group, round 0 -/
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
def XX0 : List T4 := [tX0, tX1, tX2, tX3, tX4, tX5, tX6, tX7, tX8, tX9, tX10, tX11, tX12, tX13, tX14, tX15]
theorem XX0_eq : ∀ U < 16, exJ 8 B560 PI R01 (wL 0 1024 1434 1024) U = get [] XX0 U := by
  intro U hU
  interval_cases U
  exacts [tX0_eq, tX1_eq, tX2_eq, tX3_eq, tX4_eq, tX5_eq, tX6_eq, tX7_eq, tX8_eq, tX9_eq, tX10_eq, tX11_eq, tX12_eq, tX13_eq, tX14_eq, tX15_eq]
clit WtJ0 := wL 0 1024 1434 1024
def gnX (A n q c B P Q : ℕ) (XX : List T4) : List (List (List ℕ)) :=
  (List.range A).map fun a => (List.range (a + 1)).map fun a' => (cols n q (a + a')).map fun b => pk1 B P (c ^ (a + a' + 2) * 16384 ^ (a + a' + b)) (a + a' + b + 1) Q (vX XX a a' 0 b - vX XX a a' 1 b)
clit tJ0 := gnX 8 1 28 173 B560 P64 Q40 XX0
/- R27 WIP: exact chX decomposition, no change to checker or arithmetic. -/
def r27Cell (n q c B P Q : ℕ) (XX : List T4) (T : List (List (List ℕ))) (a a' : ℕ) : Bool :=
  al (fun b => fN (Nat.sub (vX XX a a' 0 b) (vX XX a a' 1 b)) fun N => fN (Nat.mul (Nat.pow c (Nat.add (Nat.add a a') 2)) (Nat.pow 16384 (Nat.add (Nat.add a a') b))) fun D =>
    ck1 B P D (Nat.succ (Nat.add (Nat.add a a') b)) Q N (get 0 (get [] (get [] T a) a') b)) (cols n q (Nat.add a a'))
def r27Row (n q c B P Q : ℕ) (XX : List T4) (T : List (List (List ℕ))) (a : ℕ) : Bool :=
  al (fun a' => r27Cell n q c B P Q XX T a a') (List.range (Nat.succ a))
theorem r27_chX_shape (A n q c B P Q : ℕ) (W : List ℕ) (XX : List T4) (T : List (List (List ℕ))) :
    chX A n q c B P Q W XX T =
    cond (ok0 (Nat.mul 2 A) c q B 0 W)
      (al (r27Row n q c B P Q XX T) (List.range A)) false := rfl
theorem r27_al_intro {α : Type} {f : α → Bool} {l : List α}
    (h : ∀ a ∈ l, f a = true) : al f l = true := by
  induction l with
  | nil => rfl
  | cons b l ih =>
    change cond (f b) (al f l) false = true
    rw [h b (by simp)]
    exact ih (fun a ha => h a (List.mem_cons_of_mem b ha))
theorem r27_guard : ok0 (Nat.mul 2 8) 173 28 B560 0 WtJ0 = true := by decide +kernel
end P512G
