import Std
import Init.Omega
/- The arithmetic of a research layout, not a signature or security certificate. -/
namespace Asym

def fixedBits : Nat := 120*133 + 4125 + 3 + 4*104 + 80 + 88 + 128
def headerRad : List Nat := [623523,1,1,1,11,11,11,14,45,2128,194,164,194,164,4,512,155]
def tailRad : Nat := headerRad.prod * 140 ^ (168-17)
def layoutSize : Nat := 2490

theorem min_bytes_in_model :
    2 ^ (8 * (layoutSize - 1)) <
      (2 ^ (fixedBits - 121 * 17)) * tailRad ∧
      (2 ^ (fixedBits - 121 * 17)) * tailRad ≤ 2 ^ (8 * layoutSize) := by decide +kernel

def pathShape : List Nat := [4,4,3,3,3,3,3,3,3]
def maxHash : Nat := 4121 * layoutSize / 5024
def verifierOuter : Nat := 1732 + 1 + 4
def ftsHash : Nat := pathShape.sum - 1 + 277

theorem hash_budget_full : pathShape.sum = 29 ∧
    verifierOuter + ftsHash = maxHash ∧ maxHash = 2042 := by decide
theorem own_cycles_remaining :
    layoutSize * 200 - 130 * maxHash = 232540 := by decide

-- Signer modeled compression counts with at most 64 first-round owners;
-- 512 in each later one. Last owner uses conservative one PRF per leaf.
def buildOwner (d : Nat) (bottom : Bool) : Nat :=
    (2 ^ d - 1) * 22 + (2 ^ d - 2) + 2 ^ d * (if bottom then 21 else 1)

def ftsBuildMax : Nat :=
    64 * buildOwner 4 false + 512 * (buildOwner 4 false + 6 * buildOwner 3 false + buildOwner 3 true)

theorem fts_work_model :
    ftsBuildMax = 891392 ∧ ftsBuildMax + 106140 ≤ 1002680 := by decide

-- Use multiplicative binomial, avoiding large naive recursion.
def c (n k : Nat) : Nat :=
  if n < k then 0 else ((List.range k).map (fun i => n-i)).prod / ((List.range k).map (·+1)).prod

def coef (n w sum : Nat) : Int :=
  ((List.range (min n (sum/(w+1)) + 1)).map fun j =>
    (if j%2=0 then (1:Int) else -1) * (c n j) *
      (c (sum - j*(w+1) + n - 1) (n-1))).sum

def wordsOnOneRoute : Int :=
  ((List.range 21).map fun g => coef 25 22 (189-g)).sum

theorem raw_count :
    wordsOnOneRoute = 45700035312058085334989955750251 ∧
    c 29 4 = 23751 ∧
    wordsOnOneRoute * c 29 4 = 1085421538696691584791346439024211501 := by decide +kernel

-- The exact subset coefficient is computed in certify.py; Lean checks
-- the following implication from a lower bound, not the enumeration.
def subsetCount : Nat := 4548553733091586323173316813221839742969181416236891126783691319496166084682103355
def perPath : Nat := 45700035312058085334989955750251

theorem paired_disclosure_screen_arithmetic :
    138600 * (64 * 23751) ^ 2 * perPath ^ 3 < (2^103) * subsetCount := by decide +kernel

-- Enumerated value is a premise, not reproduced by the kernel. The
-- inequalities pin the weighted-model band: 2^-108 < p < 2^-107.
def balancedJoint : Nat := 6512898590278104696019098311759935714885936106183798980434984528097
def balancedN : Nat := 2153352741026347952556871
def balancedDen : Nat := 138600 * 2^70 * balancedN^3

theorem balanced_guard_band :
    2^107 * balancedJoint < balancedDen ∧ balancedDen < 2^108 * balancedJoint := by decide +kernel

theorem independent_label_necessary_model :
    balancedDen * 2^18 < 2^127 * balancedJoint ∧
      2^127 * balancedJoint < balancedDen * 2^20 := by decide +kernel

inductive Dominates : List Nat → List Nat → Prop
  | nil : Dominates [] []
  | cons {a b : Nat} {l m : List Nat} : a ≤ b → Dominates l m → Dominates (a::l) (b::m)

theorem Dominates.sumLE {x y : List Nat} (h : Dominates x y) : x.sum ≤ y.sum := by
  induction h with
  | nil => decide
  | cons hab hrest ih => simp only [List.sum_cons]; omega

/-- On a fixed route a single disclosure cannot dominate another fixed
sum vector: strict slack at one coordinate cannot be canceled. -/
theorem same_sum_same_list {x y : List Nat}
    (h : Dominates x y) (hs : x.sum = y.sum) : x = y := by
  induction h with
  | nil => rfl
  | @cons a b l m hab hrest ih =>
    have hsum := hrest.sumLE
    simp only [List.sum_cons] at hs
    have h' : l.sum = m.sum := by omega
    have e : a = b := by omega
    rw [e, ih h']

#print axioms min_bytes_in_model
#print axioms raw_count
#print axioms same_sum_same_list
#print axioms paired_disclosure_screen_arithmetic
#print axioms balanced_guard_band
#print axioms independent_label_necessary_model

end Asym
