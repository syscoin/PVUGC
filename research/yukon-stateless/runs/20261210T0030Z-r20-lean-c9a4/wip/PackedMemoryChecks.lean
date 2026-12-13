import WordPacking

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory

set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem keygenPackedData_split :
    keygenPackedData = (keygenPackedWords.take 35).flatMap (fun w => bytes (n := 8) w) := by
  decide +kernel

theorem signPackedData_split :
    signPackedData = (signPackedWords.take 300).flatMap (fun w => bytes (n := 8) w) ++
      (bytes (n := 8) (signPackedWords.getD 300 0#64)).take 7 := by
  decide +kernel

/-- The compressed keygen bytes produce exactly the decoder's initial overlay. -/
theorem keygen_initial_memory_check :
    equalWithZero (byteWords 0xfffee0#64 keygenPackedData) keygenInitialWords = true := by
  rw [keygenPackedData_split, byteWords_flatMap]
  decide +kernel

theorem keygen_target_memory_check :
    equalWithZero (byteWords 0xfffd00#64 keygenRawData) keygenTargetWords = true := by
  rw [keygenRawData, byteWords_flatMap]
  decide +kernel

theorem sign_initial_memory_check :
    equalWithZero (byteWords 0xfff690#64 signPackedData) signInitialWords = true := by
  rw [signPackedData_split, byteWords_flatMap_append]
  decide +kernel

theorem sign_target_memory_check :
    equalWithZero (byteWords 0xffe7f0#64 signRawData) signTargetWords = true := by
  rw [signRawData, byteWords_flatMap]
  decide +kernel

theorem keygen_initial_words_high :
    keygenInitialWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem keygen_target_words_high :
    keygenTargetWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem sign_initial_words_high :
    signInitialWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem sign_target_words_high :
    signTargetWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
