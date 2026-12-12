import MemoryReversal
import DecoderData

/-! Generic uniqueness of the aligned-word tables used by the concrete loader.
Only table length matters; table values and base addresses are arbitrary. -/

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19

theorem wordsAt_keys_unique (base : Word) (words : List Word)
    (hlen : words.length < 2 ^ 61) :
    ((wordsAt base words).map Prod.fst).Nodup := by
  have hmap : (wordsAt base words).map Prod.fst =
      (List.range' 0 words.length).map (fun i => base + BitVec.ofNat 64 (8 * i)) := by
    unfold wordsAt
    rw [List.map_map]
    change List.map ((fun i => base + BitVec.ofNat 64 (8 * i)) ∘ Prod.snd)
      words.zipIdx = _
    rw [← List.map_map, List.zipIdx_map_snd]
  rw [hmap]
  apply List.Nodup.map_on ?_ (List.nodup_range' _)
  intro i hi j hj heq
  have hi' : i < words.length := by simpa using hi
  have hj' : j < words.length := by simpa using hj
  have hib : 8 * i < 2 ^ 64 := by omega
  have hjb : 8 * j < 2 ^ 64 := by omega
  have hword : BitVec.ofNat 64 (8 * i) = BitVec.ofNat 64 (8 * j) := by
    have hs := congrArg (fun x : Word => x - base) heq
    simpa only [BitVec.add_comm base, BitVec.add_sub_cancel] using hs
  have hn := congrArg BitVec.toNat hword
  simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hib, Nat.mod_eq_of_lt hjb] at hn
  omega

theorem wordsAt_overlay_reverse (base : Word) (words : List Word)
    (hlen : words.length < 2 ^ 61) (fallback : Word → Word) :
    FiniteMemory.overlay fallback (wordsAt base words).reverse =
      FiniteMemory.overlay fallback (wordsAt base words) :=
  FiniteMemory.overlay_reverse_of_unique _ (wordsAt_keys_unique base words hlen) fallback

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
