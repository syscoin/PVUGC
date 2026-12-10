import LocalCoverage
import DecoderData

/-!
The exact signer target map covers two aligned word intervals.  Checking a
local update's addresses against these intervals avoids repeatedly reducing
the entire 1540-word target map.  The interval check is connected to actual
`wordsAt` membership and hence to the existing finite-map equality theorem.
-/

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19

theorem wordsAt_mem_of_bounds (base : Nat) (words : List Word) (a : Word)
    (hlo : base ≤ a.toNat) (hhi : a.toNat < base + 8 * words.length)
    (halign : (a.toNat - base) % 8 = 0) :
    ∃ value, (a, value) ∈ wordsAt (BitVec.ofNat 64 base) words := by
  let index := (a.toNat - base) / 8
  have hi : index < words.length := by dsimp [index]; omega
  have hnat : a.toNat = base + 8 * index := by dsimp [index]; omega
  have haddress : BitVec.ofNat 64 base + BitVec.ofNat 64 (8 * index) = a := by
    rw [← BitVec.ofNat_add, ← hnat]
    simp
  refine ⟨words[index], ?_⟩
  unfold wordsAt
  apply List.mem_map.mpr
  refine ⟨(words[index], index), ?_, ?_⟩
  · apply List.mk_mem_zipIdx_iff_getElem?.mpr
    exact List.getElem?_eq_getElem hi
  · simp only [haddress]

/-- Aligned addresses in the 6160-byte scratch area or the restored raw table. -/
def SignFootprint (a : Word) : Prop :=
  a.toNat % 8 = 0 ∧
    ((0x100000 ≤ a.toNat ∧ a.toNat < 0x101810) ∨
      (0xffe7f0 ≤ a.toNat ∧ a.toNat < 0x1000000))

instance (a : Word) : Decidable (SignFootprint a) :=
  inferInstanceAs (Decidable (_ ∧ ((_ ∧ _) ∨ (_ ∧ _))))

def signFootprintCheck (words : List (Word × Word)) : Bool :=
  words.all fun kv => decide (SignFootprint kv.1)

theorem sign_raw_words_length : signRawWords.length = 770 := by
  decide +kernel

theorem sign_target_contains (a : Word) (ha : SignFootprint a) :
    ∃ value, (a, value) ∈ signTargetWords := by
  obtain ⟨halign, hs | hr⟩ := ha
  · obtain ⟨value, hv⟩ := wordsAt_mem_of_bounds 0x100000 (List.replicate 770 0#64) a
      hs.1 (by simpa only [List.length_replicate] using hs.2) (by omega)
    exact ⟨value, List.mem_append_left _ hv⟩
  · obtain ⟨value, hv⟩ := wordsAt_mem_of_bounds 0xffe7f0 signRawWords a hr.1
      (by rw [sign_raw_words_length]; exact hr.2) (by omega)
    exact ⟨value, List.mem_append_right _ hv⟩

/-- The small per-chunk address check implies actual coverage by the complete
target map.  Its proof does not inspect any raw-table values. -/
theorem sign_keys_covered_of_footprint (words : List (Word × Word))
    (h : signFootprintCheck words = true) :
    FiniteMemory.keysCovered words signTargetWords = true := by
  apply List.all_eq_true.mpr
  intro kv hkv
  have ha : SignFootprint kv.1 := of_decide_eq_true (List.all_eq_true.mp h kv hkv)
  obtain ⟨value, hv⟩ := sign_target_contains kv.1 ha
  exact FiniteMemory.lookup_isSome_of_mem hv

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
