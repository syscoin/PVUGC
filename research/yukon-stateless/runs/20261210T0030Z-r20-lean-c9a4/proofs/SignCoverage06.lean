import SparseSign06
import SignCoverage05
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered160 :
    FiniteMemory.keysCovered (literalWords signLocal160.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered160 :
    FiniteMemory.keysCovered sgGlobalWords160 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered160 sign_global_covered159

theorem sign_local_covered161 :
    FiniteMemory.keysCovered (literalWords signLocal161.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered161 :
    FiniteMemory.keysCovered sgGlobalWords161 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered161 sign_global_covered160

theorem sign_local_covered162 :
    FiniteMemory.keysCovered (literalWords signLocal162.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered162 :
    FiniteMemory.keysCovered sgGlobalWords162 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered162 sign_global_covered161

theorem sign_local_covered163 :
    FiniteMemory.keysCovered (literalWords signLocal163.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered163 :
    FiniteMemory.keysCovered sgGlobalWords163 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered163 sign_global_covered162

theorem sign_local_covered164 :
    FiniteMemory.keysCovered (literalWords signLocal164.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered164 :
    FiniteMemory.keysCovered sgGlobalWords164 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered164 sign_global_covered163

theorem sign_local_covered165 :
    FiniteMemory.keysCovered (literalWords signLocal165.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered165 :
    FiniteMemory.keysCovered sgGlobalWords165 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered165 sign_global_covered164

theorem sign_local_covered166 :
    FiniteMemory.keysCovered (literalWords signLocal166.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered166 :
    FiniteMemory.keysCovered sgGlobalWords166 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered166 sign_global_covered165

theorem sign_local_covered167 :
    FiniteMemory.keysCovered (literalWords signLocal167.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered167 :
    FiniteMemory.keysCovered sgGlobalWords167 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered167 sign_global_covered166

theorem sign_local_covered168 :
    FiniteMemory.keysCovered (literalWords signLocal168.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered168 :
    FiniteMemory.keysCovered sgGlobalWords168 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered168 sign_global_covered167

theorem sign_local_covered169 :
    FiniteMemory.keysCovered (literalWords signLocal169.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered169 :
    FiniteMemory.keysCovered sgGlobalWords169 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered169 sign_global_covered168

theorem sign_local_covered170 :
    FiniteMemory.keysCovered (literalWords signLocal170.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered170 :
    FiniteMemory.keysCovered sgGlobalWords170 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered170 sign_global_covered169

theorem sign_local_covered171 :
    FiniteMemory.keysCovered (literalWords signLocal171.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered171 :
    FiniteMemory.keysCovered sgGlobalWords171 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered171 sign_global_covered170

theorem sign_local_covered172 :
    FiniteMemory.keysCovered (literalWords signLocal172.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered172 :
    FiniteMemory.keysCovered sgGlobalWords172 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered172 sign_global_covered171

theorem sign_local_covered173 :
    FiniteMemory.keysCovered (literalWords signLocal173.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered173 :
    FiniteMemory.keysCovered sgGlobalWords173 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered173 sign_global_covered172

theorem sign_local_covered174 :
    FiniteMemory.keysCovered (literalWords signLocal174.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered174 :
    FiniteMemory.keysCovered sgGlobalWords174 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered174 sign_global_covered173

theorem sign_local_covered175 :
    FiniteMemory.keysCovered (literalWords signLocal175.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered175 :
    FiniteMemory.keysCovered sgGlobalWords175 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered175 sign_global_covered174

theorem sign_local_covered176 :
    FiniteMemory.keysCovered (literalWords signLocal176.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered176 :
    FiniteMemory.keysCovered sgGlobalWords176 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered176 sign_global_covered175

theorem sign_local_covered177 :
    FiniteMemory.keysCovered (literalWords signLocal177.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered177 :
    FiniteMemory.keysCovered sgGlobalWords177 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered177 sign_global_covered176

theorem sign_local_covered178 :
    FiniteMemory.keysCovered (literalWords signLocal178.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered178 :
    FiniteMemory.keysCovered sgGlobalWords178 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered178 sign_global_covered177

theorem sign_local_covered179 :
    FiniteMemory.keysCovered (literalWords signLocal179.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered179 :
    FiniteMemory.keysCovered sgGlobalWords179 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered179 sign_global_covered178

theorem sign_local_covered180 :
    FiniteMemory.keysCovered (literalWords signLocal180.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered180 :
    FiniteMemory.keysCovered sgGlobalWords180 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered180 sign_global_covered179

theorem sign_local_covered181 :
    FiniteMemory.keysCovered (literalWords signLocal181.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered181 :
    FiniteMemory.keysCovered sgGlobalWords181 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered181 sign_global_covered180

theorem sign_local_covered182 :
    FiniteMemory.keysCovered (literalWords signLocal182.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered182 :
    FiniteMemory.keysCovered sgGlobalWords182 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered182 sign_global_covered181

theorem sign_local_covered183 :
    FiniteMemory.keysCovered (literalWords signLocal183.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered183 :
    FiniteMemory.keysCovered sgGlobalWords183 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered183 sign_global_covered182

theorem sign_local_covered184 :
    FiniteMemory.keysCovered (literalWords signLocal184.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered184 :
    FiniteMemory.keysCovered sgGlobalWords184 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered184 sign_global_covered183

theorem sign_local_covered185 :
    FiniteMemory.keysCovered (literalWords signLocal185.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered185 :
    FiniteMemory.keysCovered sgGlobalWords185 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered185 sign_global_covered184

theorem sign_local_covered186 :
    FiniteMemory.keysCovered (literalWords signLocal186.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered186 :
    FiniteMemory.keysCovered sgGlobalWords186 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered186 sign_global_covered185

theorem sign_local_covered187 :
    FiniteMemory.keysCovered (literalWords signLocal187.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered187 :
    FiniteMemory.keysCovered sgGlobalWords187 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered187 sign_global_covered186

theorem sign_local_covered188 :
    FiniteMemory.keysCovered (literalWords signLocal188.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered188 :
    FiniteMemory.keysCovered sgGlobalWords188 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered188 sign_global_covered187

theorem sign_local_covered189 :
    FiniteMemory.keysCovered (literalWords signLocal189.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered189 :
    FiniteMemory.keysCovered sgGlobalWords189 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered189 sign_global_covered188

theorem sign_local_covered190 :
    FiniteMemory.keysCovered (literalWords signLocal190.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered190 :
    FiniteMemory.keysCovered sgGlobalWords190 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered190 sign_global_covered189

theorem sign_local_covered191 :
    FiniteMemory.keysCovered (literalWords signLocal191.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered191 :
    FiniteMemory.keysCovered sgGlobalWords191 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered191 sign_global_covered190

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
