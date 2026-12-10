import SignMemoryChecks

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem keygen_initial_words_high :
    keygenInitialWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem keygen_target_words_high :
    keygenTargetWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem sign_initial_words_high :
    signInitialWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

theorem sign_target_words_high :
    signTargetWords.all (fun kv => decide (80 ≤ kv.1.toNat)) = true := by decide +kernel

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
