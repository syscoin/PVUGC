import PartialWord
import ZeroPrefix
import FiniteAll

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory
set_option maxRecDepth 200000
set_option maxHeartbeats 0
theorem sign_initial_compact_check :
    equalWithZero
      (mixedWrites 0xfff690#64 (signPackedWords.take 300)
        ((bytes (n := 8) (signPackedWords.getD 300 0#64)).take 7))
      (wordsAt 0xfff690#64 signPackedWords) = true := by
  rw [sign_mixedWrites_full]
  unfold equalWithZero
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  decide +kernel

theorem sign_initial_memory_check :
    equalWithZero (byteWords 0xfff690#64 signPackedData) signInitialWords = true := by
  apply equalWithZero_of_eq
  rw [signPackedData_split, byteWords_flatMap_append]
  have hc := overlay_eq_of_zero_check _ _ sign_initial_compact_check
    (fun _ => 0#64) (fun _ _ _ => rfl)
  rw [hc]
  symm
  change overlay (fun _ => 0#64)
      ((zeroWordsAt 0x100000#64 770 ++ zeroWordsAt 0xffe7f0#64 468) ++
        wordsAt 0xfff690#64 signPackedWords) = _
  exact overlay_zero_prefix _ _ 0xfff690 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

theorem sign_target_compact_check :
    equalWithZero (mixedWrites 0xffe7f0#64 signRawWords [])
      (wordsAt 0xffe7f0#64 signRawWords) = true := by
  unfold equalWithZero
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  refine all_take_drop _ _ 32 ?_ ?_
  · decide +kernel
  try simp only [List.drop_drop]
  decide +kernel

theorem sign_target_memory_check :
    equalWithZero (byteWords 0xffe7f0#64 signRawData) signTargetWords = true := by
  apply equalWithZero_of_eq
  rw [signRawData, byteWords_flatMap]
  have hc := overlay_eq_of_zero_check _ _ sign_target_compact_check
    (fun _ => 0#64) (fun _ _ _ => rfl)
  rw [hc]
  symm
  exact overlay_zero_prefix _ _ 0xffe7f0 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
