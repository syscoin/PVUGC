import WordReversalChecks
import WordReversal
import ZeroPrefix

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem overlay_zero_suffix (words zeros : List (Word × Word))
    (hz : zeros.all (fun kv => decide (kv.2 = 0#64)) = true) :
    overlay (fun _ => 0#64) (words ++ zeros) = overlay (fun _ => 0#64) words := by
  rw [overlay_append, overlay_all_zero zeros hz]

theorem keygen_initial_memory_check :
    equalWithZero (byteWords 0xfffee0#64 keygenPackedData) keygenInitialWords = true := by
  apply equalWithZero_of_eq
  rw [keygenPackedData_split, byteWords_flatMap, keygen_packed_writes_reversed,
    wordsAt_overlay_reverse _ _ (by decide +kernel)]
  have hp : overlay (fun _ => 0#64) (wordsAt 0xfffee0#64 keygenPackedWords) =
      overlay (fun _ => 0#64) (wordsAt 0xfffee0#64 (keygenPackedWords.take 35)) := by
    rw [keygen_packed_word_tail]
    exact overlay_zero_suffix _ _ (by decide +kernel)
  rw [← hp]
  symm
  change overlay (fun _ => 0#64)
      ((zeroWordsAt 0x100000#64 96 ++ zeroWordsAt 0xfffd00#64 60) ++
        wordsAt 0xfffee0#64 keygenPackedWords) = _
  exact overlay_zero_prefix _ _ 0xfffee0 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

theorem keygen_target_memory_check :
    equalWithZero (byteWords 0xfffd00#64 keygenRawData) keygenTargetWords = true := by
  apply equalWithZero_of_eq
  rw [keygenRawData, byteWords_flatMap, keygen_raw_writes_reversed,
    wordsAt_overlay_reverse _ _ (by decide +kernel)]
  symm
  exact overlay_zero_prefix _ _ 0xfffd00 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

theorem sign_initial_memory_check :
    equalWithZero (byteWords 0xfff690#64 signPackedData) signInitialWords = true := by
  apply equalWithZero_of_eq
  rw [signPackedData_split, byteWords_flatMap_append, sign_mixedWrites_full,
    sign_packed_writes_reversed, wordsAt_overlay_reverse _ _ (by decide +kernel)]
  have hp : overlay (fun _ => 0#64) (wordsAt 0xfff690#64 signPackedWords) =
      overlay (fun _ => 0#64) (wordsAt 0xfff690#64 (signPackedWords.take 301)) := by
    rw [sign_packed_word_tail]
    exact overlay_zero_suffix _ _ (by decide +kernel)
  rw [← hp]
  symm
  change overlay (fun _ => 0#64)
      ((zeroWordsAt 0x100000#64 770 ++ zeroWordsAt 0xffe7f0#64 468) ++
        wordsAt 0xfff690#64 signPackedWords) = _
  exact overlay_zero_prefix _ _ 0xfff690 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

theorem sign_target_memory_check :
    equalWithZero (byteWords 0xffe7f0#64 signRawData) signTargetWords = true := by
  apply equalWithZero_of_eq
  rw [signRawData, byteWords_flatMap, sign_raw_writes_reversed,
    wordsAt_overlay_reverse _ _ (by decide +kernel)]
  symm
  exact overlay_zero_prefix _ _ 0xffe7f0 (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
