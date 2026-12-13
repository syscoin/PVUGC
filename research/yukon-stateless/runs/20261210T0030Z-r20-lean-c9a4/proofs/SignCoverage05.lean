import SparseSign05
import SignCoverage04
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered128 :
    FiniteMemory.keysCovered (literalWords signLocal128.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered128 :
    FiniteMemory.keysCovered sgGlobalWords128 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered128 sign_global_covered127

theorem sign_local_covered129 :
    FiniteMemory.keysCovered (literalWords signLocal129.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered129 :
    FiniteMemory.keysCovered sgGlobalWords129 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered129 sign_global_covered128

theorem sign_local_covered130 :
    FiniteMemory.keysCovered (literalWords signLocal130.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered130 :
    FiniteMemory.keysCovered sgGlobalWords130 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered130 sign_global_covered129

theorem sign_local_covered131 :
    FiniteMemory.keysCovered (literalWords signLocal131.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered131 :
    FiniteMemory.keysCovered sgGlobalWords131 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered131 sign_global_covered130

theorem sign_local_covered132 :
    FiniteMemory.keysCovered (literalWords signLocal132.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered132 :
    FiniteMemory.keysCovered sgGlobalWords132 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered132 sign_global_covered131

theorem sign_local_covered133 :
    FiniteMemory.keysCovered (literalWords signLocal133.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered133 :
    FiniteMemory.keysCovered sgGlobalWords133 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered133 sign_global_covered132

theorem sign_local_covered134 :
    FiniteMemory.keysCovered (literalWords signLocal134.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered134 :
    FiniteMemory.keysCovered sgGlobalWords134 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered134 sign_global_covered133

theorem sign_local_covered135 :
    FiniteMemory.keysCovered (literalWords signLocal135.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered135 :
    FiniteMemory.keysCovered sgGlobalWords135 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered135 sign_global_covered134

theorem sign_local_covered136 :
    FiniteMemory.keysCovered (literalWords signLocal136.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered136 :
    FiniteMemory.keysCovered sgGlobalWords136 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered136 sign_global_covered135

theorem sign_local_covered137 :
    FiniteMemory.keysCovered (literalWords signLocal137.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered137 :
    FiniteMemory.keysCovered sgGlobalWords137 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered137 sign_global_covered136

theorem sign_local_covered138 :
    FiniteMemory.keysCovered (literalWords signLocal138.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered138 :
    FiniteMemory.keysCovered sgGlobalWords138 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered138 sign_global_covered137

theorem sign_local_covered139 :
    FiniteMemory.keysCovered (literalWords signLocal139.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered139 :
    FiniteMemory.keysCovered sgGlobalWords139 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered139 sign_global_covered138

theorem sign_local_covered140 :
    FiniteMemory.keysCovered (literalWords signLocal140.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered140 :
    FiniteMemory.keysCovered sgGlobalWords140 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered140 sign_global_covered139

theorem sign_local_covered141 :
    FiniteMemory.keysCovered (literalWords signLocal141.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered141 :
    FiniteMemory.keysCovered sgGlobalWords141 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered141 sign_global_covered140

theorem sign_local_covered142 :
    FiniteMemory.keysCovered (literalWords signLocal142.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered142 :
    FiniteMemory.keysCovered sgGlobalWords142 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered142 sign_global_covered141

theorem sign_local_covered143 :
    FiniteMemory.keysCovered (literalWords signLocal143.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered143 :
    FiniteMemory.keysCovered sgGlobalWords143 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered143 sign_global_covered142

theorem sign_local_covered144 :
    FiniteMemory.keysCovered (literalWords signLocal144.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered144 :
    FiniteMemory.keysCovered sgGlobalWords144 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered144 sign_global_covered143

theorem sign_local_covered145 :
    FiniteMemory.keysCovered (literalWords signLocal145.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered145 :
    FiniteMemory.keysCovered sgGlobalWords145 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered145 sign_global_covered144

theorem sign_local_covered146 :
    FiniteMemory.keysCovered (literalWords signLocal146.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered146 :
    FiniteMemory.keysCovered sgGlobalWords146 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered146 sign_global_covered145

theorem sign_local_covered147 :
    FiniteMemory.keysCovered (literalWords signLocal147.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered147 :
    FiniteMemory.keysCovered sgGlobalWords147 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered147 sign_global_covered146

theorem sign_local_covered148 :
    FiniteMemory.keysCovered (literalWords signLocal148.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered148 :
    FiniteMemory.keysCovered sgGlobalWords148 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered148 sign_global_covered147

theorem sign_local_covered149 :
    FiniteMemory.keysCovered (literalWords signLocal149.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered149 :
    FiniteMemory.keysCovered sgGlobalWords149 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered149 sign_global_covered148

theorem sign_local_covered150 :
    FiniteMemory.keysCovered (literalWords signLocal150.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered150 :
    FiniteMemory.keysCovered sgGlobalWords150 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered150 sign_global_covered149

theorem sign_local_covered151 :
    FiniteMemory.keysCovered (literalWords signLocal151.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered151 :
    FiniteMemory.keysCovered sgGlobalWords151 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered151 sign_global_covered150

theorem sign_local_covered152 :
    FiniteMemory.keysCovered (literalWords signLocal152.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered152 :
    FiniteMemory.keysCovered sgGlobalWords152 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered152 sign_global_covered151

theorem sign_local_covered153 :
    FiniteMemory.keysCovered (literalWords signLocal153.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered153 :
    FiniteMemory.keysCovered sgGlobalWords153 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered153 sign_global_covered152

theorem sign_local_covered154 :
    FiniteMemory.keysCovered (literalWords signLocal154.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered154 :
    FiniteMemory.keysCovered sgGlobalWords154 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered154 sign_global_covered153

theorem sign_local_covered155 :
    FiniteMemory.keysCovered (literalWords signLocal155.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered155 :
    FiniteMemory.keysCovered sgGlobalWords155 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered155 sign_global_covered154

theorem sign_local_covered156 :
    FiniteMemory.keysCovered (literalWords signLocal156.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered156 :
    FiniteMemory.keysCovered sgGlobalWords156 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered156 sign_global_covered155

theorem sign_local_covered157 :
    FiniteMemory.keysCovered (literalWords signLocal157.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered157 :
    FiniteMemory.keysCovered sgGlobalWords157 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered157 sign_global_covered156

theorem sign_local_covered158 :
    FiniteMemory.keysCovered (literalWords signLocal158.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered158 :
    FiniteMemory.keysCovered sgGlobalWords158 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered158 sign_global_covered157

theorem sign_local_covered159 :
    FiniteMemory.keysCovered (literalWords signLocal159.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered159 :
    FiniteMemory.keysCovered sgGlobalWords159 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered159 sign_global_covered158

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
