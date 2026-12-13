import SparseSign00
import LocalCoverage

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_initial_keys :
    signInitialWords.map Prod.fst = signTargetWords.map Prod.fst := by decide +kernel

theorem sign_initial_covered :
    FiniteMemory.keysCovered signInitialWords signTargetWords = true :=
  FiniteMemory.keysCovered_of_keys_eq sign_initial_keys

theorem sign_local_covered0 :
    FiniteMemory.keysCovered (literalWords signLocal0.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered0 :
    FiniteMemory.keysCovered sgGlobalWords0 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered0 sign_initial_covered

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
