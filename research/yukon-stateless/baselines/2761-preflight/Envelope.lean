import Std
import Init.Omega

/-!
Yukon arithmetic preflight for Layr-Labs/shrincs.golf #698,
ff48d4aa0c615a2b764e5d5953c978b2abf8312e.
These are kernel-checked format, counting, and arithmetic facts.
They do not model the environment, security game, or signer.
-/

namespace YukonPreflight

def tailWithoutCounter : Nat :=
  ([1, 1, 1, 11, 11, 11, 14, 45, 2128, 194, 164, 194, 164, 4, 512, 155] ++
    List.replicate 168 140).prod

def oldTail : Nat := 623523 * tailWithoutCounter

def fixedBits : Nat := 120 * 133 + 4125 + 3 + 4 * 104 + 80 + 88 + 128

theorem original_minimum_in_this_layout :
    2 ^ (8 * 2761) < 2 ^ fixedBits * oldTail ∧
    2 ^ fixedBits * oldTail ≤ 2 ^ (8 * 2762) := by decide +kernel

theorem fixed_counter_minimum_if_matching_stays_at_19 :
    2 ^ (8 * 2759) < 2 ^ fixedBits * tailWithoutCounter ∧
    2 ^ fixedBits * tailWithoutCounter ≤ 2 ^ (8 * 2760) := by decide +kernel

theorem fixed_counter_minimum_if_matching_relaxes_to_8 :
    2 ^ (8 * 2760) < 2 ^ (fixedBits + 11) * tailWithoutCounter ∧
    2 ^ (fixedBits + 11) * tailWithoutCounter ≤ 2 ^ (8 * 2761) := by decide +kernel

theorem reserve_16_match_bits_fits_2760 :
    2 ^ (fixedBits + 3) * tailWithoutCounter ≤ 2 ^ (8 * 2760) := by decide +kernel

theorem reserve_15_match_bits_needs_2761 :
    2 ^ (8 * 2760) < 2 ^ (fixedBits + 4) * tailWithoutCounter := by decide +kernel

def hashCap (sigBytes : Nat) : Nat := 4121 * sigBytes / 5024

theorem budgets :
    hashCap 2762 = 2265 ∧ hashCap 2761 = 2264 ∧ hashCap 2760 = 2263 ∧
    hashCap 2757 = 2261 ∧ hashCap 2500 = 2050 ∧ hashCap 2499 = 2049 := by decide

theorem fold_blocks :
    (16 + 16 * 3 + 63) / 64 = 1 ∧ (16 + 16 * 7 + 63) / 64 = 2 := by decide

theorem conditional_2761_hash_budget :
    2265 - 1 ≤ hashCap 2761 := by decide

theorem conditional_2760_hash_budget :
    2265 - 2 ≤ hashCap 2760 := by decide

theorem quartet_radix_limb_bound :
    140 ^ 4 < 2 ^ 32 ∧ (140 ^ 4) * (2 ^ 32) < 2 ^ 64 := by decide +kernel

/-- Count for one digit pair of positive widths at fixed sum. -/
def pairCount (a b s : Nat) : Nat :=
  min (s + 1) (min (min a b) (a + b - 1 - s))

/-- Balancing two widths weakly improves this pointwise coefficient. -/
theorem pairCount_balance {a b s : Nat} (hab : a + 2 ≤ b) :
    pairCount a b s ≤ pairCount (a + 1) (b - 1) s := by
  have hle : a ≤ b := by omega
  have hle' : a + 1 ≤ b - 1 := by omega
  have heq : a + 1 + (b - 1) = a + b := by omega
  simp only [pairCount, Nat.min_eq_left hle, Nat.min_eq_left hle', heq]
  apply Nat.le_min.mpr
  refine ⟨Nat.min_le_left _ _, Nat.le_min.mpr ⟨?_, ?_⟩⟩
  · exact Nat.le_trans (Nat.min_le_right _ _) (Nat.le_trans (Nat.min_le_left _ _) (Nat.le_succ _))
  · exact Nat.le_trans (Nat.min_le_right _ _) (Nat.min_le_right _ _)

/-- Where a pair search feeds the WOTS judge: mean number of available
pairs for independent uniform lists; exact rational numerator/denominator only. -/
def expectedPairFraction (n n' b : Nat) : Nat × Nat := (n * n', 2 ^ b)

theorem nominal_2761_pair_headroom :
    (expectedPairFraction 13000 13000 8).2 * 623523 ≤
    (expectedPairFraction 13000 13000 8).1 := by decide

theorem nominal_same_lists_not_enough_at_2760 :
    (expectedPairFraction 13000 13000 16).1 <
    (expectedPairFraction 13000 13000 16).2 * 623523 := by decide

theorem nominal_2760_needs_above_202000_per_balanced_side :
    202146 * 202146 < 623523 * 2 ^ 16 ∧
    623523 * 2 ^ 16 ≤ 202147 * 202147 := by decide

/-- Keep a seven-bit counter on a pair; loosen its matching by four
bits. Equal entropy budget to the zero-counter, eight-match-bit version. -/
theorem bundled_2761_wire :
    2 ^ (8 * 2760) < 2 ^ (fixedBits + 4) * (128 * tailWithoutCounter) ∧
    2 ^ (fixedBits + 4) * (128 * tailWithoutCounter) ≤ 2 ^ (8 * 2761) := by decide +kernel

theorem bundled_offer_count :
    (623523 + 127) / 128 = 4872 ∧
    4871 * 128 < 623523 ∧
    623523 ≤ 4872 * 128 := by decide

/-- Recompute the source's conservative padded bound (not measured cycles). -/
def baselineHardBound : Nat :=
    2 ^ 26 * 260
    + 26 * (130 * 1002680 + (90000000 + 73000000) + 130 * 6250000
        + (590000000 + 82000000 + 101000000 + 79000000) + 2000)
    + (130 * (104 * (4 * (22 * 42 + 2) + 5) + 115116)
       + (104 * 214173 + 1000) + 75000000 + 42000 + 80000 + 5000)

theorem baseline_budget : baselineHardBound = 68514927792 ∧
    2 ^ 36 - baselineHardBound = 204548944 := by decide

theorem plain_port_overruns_existing_budget_arithmetic :
    2 ^ 36 < baselineHardBound + 26 * (140 - 62) * 623523 := by decide

/-- Conditional budget: keep original per-judge cost and cap; allowance
for per-pair bookkeeping and each extra child-list entry. These
allowances require a machine proof; Lean only checks the sum here. -/
def bundledHardModel : Nat := baselineHardBound +
    26 * (140 * 4872 + (130 + 206) * 4 * (13000 - 7991))

theorem bundled_budget_model : 2 ^ 36 - bundledHardModel = 11780368 := by decide

theorem short_counter_family_512_wire :
    2 ^ (fixedBits + 2) * (512 * tailWithoutCounter) =
    2 ^ (fixedBits + 4) * (128 * tailWithoutCounter) := by decide +kernel

def tunedHardModel : Nat := baselineHardBound +
    26 * (192 * (627150 - 623523) + 140 * ((627150 + 511) / 512)
      + (130 + 206) * 4 * (12960 - 7991))

theorem tuned_budget_model : tunedHardModel + 8347224 = 2 ^ 36 := by decide

/-- Only the ratio for the illustrative refusal tail: the counted codewords
are inputs from the finite Python enumeration, not formalized enumeration. -/
theorem refusal_ratio_compare :
    let total := 3932138059078085353945536883126920
    let oldBad := total - 3930526883419144316374457391066171
    let newBad := total - 3910937940789031133845710224538559
    newBad ^ 21 < oldBad ^ 14 * total ^ 7 := by decide +kernel

#print axioms original_minimum_in_this_layout
#print axioms fixed_counter_minimum_if_matching_relaxes_to_8
#print axioms pairCount_balance
#print axioms bundled_2761_wire
#print axioms bundled_budget_model
#print axioms tuned_budget_model
#print axioms refusal_ratio_compare
#print axioms nominal_2761_pair_headroom

end YukonPreflight
