import WordPacking
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem keygenPackedData_split :
    keygenPackedData = (keygenPackedWords.take 35).flatMap (fun w => bytes (n := 8) w) := by
  decide +kernel

theorem signPackedData_split :
    signPackedData = (signPackedWords.take 300).flatMap (fun w => bytes (n := 8) w) ++
      (bytes (n := 8) (signPackedWords.getD 300 0#64)).take 7 := by
  decide +kernel

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
