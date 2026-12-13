import SparseSign03
import SignCoverage02

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered64 :
    FiniteMemory.keysCovered (literalWords signLocal64.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered64 :
    FiniteMemory.keysCovered sgGlobalWords64 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered64 sign_global_covered63

theorem sign_local_covered65 :
    FiniteMemory.keysCovered (literalWords signLocal65.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered65 :
    FiniteMemory.keysCovered sgGlobalWords65 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered65 sign_global_covered64

theorem sign_local_covered66 :
    FiniteMemory.keysCovered (literalWords signLocal66.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered66 :
    FiniteMemory.keysCovered sgGlobalWords66 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered66 sign_global_covered65

theorem sign_local_covered67 :
    FiniteMemory.keysCovered (literalWords signLocal67.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered67 :
    FiniteMemory.keysCovered sgGlobalWords67 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered67 sign_global_covered66

theorem sign_local_covered68 :
    FiniteMemory.keysCovered (literalWords signLocal68.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered68 :
    FiniteMemory.keysCovered sgGlobalWords68 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered68 sign_global_covered67

theorem sign_local_covered69 :
    FiniteMemory.keysCovered (literalWords signLocal69.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered69 :
    FiniteMemory.keysCovered sgGlobalWords69 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered69 sign_global_covered68

theorem sign_local_covered70 :
    FiniteMemory.keysCovered (literalWords signLocal70.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered70 :
    FiniteMemory.keysCovered sgGlobalWords70 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered70 sign_global_covered69

theorem sign_local_covered71 :
    FiniteMemory.keysCovered (literalWords signLocal71.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered71 :
    FiniteMemory.keysCovered sgGlobalWords71 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered71 sign_global_covered70

theorem sign_local_covered72 :
    FiniteMemory.keysCovered (literalWords signLocal72.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered72 :
    FiniteMemory.keysCovered sgGlobalWords72 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered72 sign_global_covered71

theorem sign_local_covered73 :
    FiniteMemory.keysCovered (literalWords signLocal73.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered73 :
    FiniteMemory.keysCovered sgGlobalWords73 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered73 sign_global_covered72

theorem sign_local_covered74 :
    FiniteMemory.keysCovered (literalWords signLocal74.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered74 :
    FiniteMemory.keysCovered sgGlobalWords74 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered74 sign_global_covered73

theorem sign_local_covered75 :
    FiniteMemory.keysCovered (literalWords signLocal75.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered75 :
    FiniteMemory.keysCovered sgGlobalWords75 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered75 sign_global_covered74

theorem sign_local_covered76 :
    FiniteMemory.keysCovered (literalWords signLocal76.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered76 :
    FiniteMemory.keysCovered sgGlobalWords76 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered76 sign_global_covered75

theorem sign_local_covered77 :
    FiniteMemory.keysCovered (literalWords signLocal77.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered77 :
    FiniteMemory.keysCovered sgGlobalWords77 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered77 sign_global_covered76

theorem sign_local_covered78 :
    FiniteMemory.keysCovered (literalWords signLocal78.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered78 :
    FiniteMemory.keysCovered sgGlobalWords78 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered78 sign_global_covered77

theorem sign_local_covered79 :
    FiniteMemory.keysCovered (literalWords signLocal79.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered79 :
    FiniteMemory.keysCovered sgGlobalWords79 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered79 sign_global_covered78

theorem sign_local_covered80 :
    FiniteMemory.keysCovered (literalWords signLocal80.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered80 :
    FiniteMemory.keysCovered sgGlobalWords80 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered80 sign_global_covered79

theorem sign_local_covered81 :
    FiniteMemory.keysCovered (literalWords signLocal81.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered81 :
    FiniteMemory.keysCovered sgGlobalWords81 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered81 sign_global_covered80

theorem sign_local_covered82 :
    FiniteMemory.keysCovered (literalWords signLocal82.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered82 :
    FiniteMemory.keysCovered sgGlobalWords82 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered82 sign_global_covered81

theorem sign_local_covered83 :
    FiniteMemory.keysCovered (literalWords signLocal83.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered83 :
    FiniteMemory.keysCovered sgGlobalWords83 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered83 sign_global_covered82

theorem sign_local_covered84 :
    FiniteMemory.keysCovered (literalWords signLocal84.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered84 :
    FiniteMemory.keysCovered sgGlobalWords84 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered84 sign_global_covered83

theorem sign_local_covered85 :
    FiniteMemory.keysCovered (literalWords signLocal85.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered85 :
    FiniteMemory.keysCovered sgGlobalWords85 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered85 sign_global_covered84

theorem sign_local_covered86 :
    FiniteMemory.keysCovered (literalWords signLocal86.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered86 :
    FiniteMemory.keysCovered sgGlobalWords86 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered86 sign_global_covered85

theorem sign_local_covered87 :
    FiniteMemory.keysCovered (literalWords signLocal87.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered87 :
    FiniteMemory.keysCovered sgGlobalWords87 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered87 sign_global_covered86

theorem sign_local_covered88 :
    FiniteMemory.keysCovered (literalWords signLocal88.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered88 :
    FiniteMemory.keysCovered sgGlobalWords88 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered88 sign_global_covered87

theorem sign_local_covered89 :
    FiniteMemory.keysCovered (literalWords signLocal89.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered89 :
    FiniteMemory.keysCovered sgGlobalWords89 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered89 sign_global_covered88

theorem sign_local_covered90 :
    FiniteMemory.keysCovered (literalWords signLocal90.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered90 :
    FiniteMemory.keysCovered sgGlobalWords90 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered90 sign_global_covered89

theorem sign_local_covered91 :
    FiniteMemory.keysCovered (literalWords signLocal91.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered91 :
    FiniteMemory.keysCovered sgGlobalWords91 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered91 sign_global_covered90

theorem sign_local_covered92 :
    FiniteMemory.keysCovered (literalWords signLocal92.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered92 :
    FiniteMemory.keysCovered sgGlobalWords92 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered92 sign_global_covered91

theorem sign_local_covered93 :
    FiniteMemory.keysCovered (literalWords signLocal93.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered93 :
    FiniteMemory.keysCovered sgGlobalWords93 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered93 sign_global_covered92

theorem sign_local_covered94 :
    FiniteMemory.keysCovered (literalWords signLocal94.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered94 :
    FiniteMemory.keysCovered sgGlobalWords94 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered94 sign_global_covered93

theorem sign_local_covered95 :
    FiniteMemory.keysCovered (literalWords signLocal95.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered95 :
    FiniteMemory.keysCovered sgGlobalWords95 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered95 sign_global_covered94

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
