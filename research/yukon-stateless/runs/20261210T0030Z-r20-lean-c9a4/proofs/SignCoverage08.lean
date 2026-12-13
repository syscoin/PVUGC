import SparseSign08
import SignCoverage07
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered224 :
    FiniteMemory.keysCovered (literalWords signLocal224.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered224 :
    FiniteMemory.keysCovered sgGlobalWords224 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered224 sign_global_covered223

theorem sign_local_covered225 :
    FiniteMemory.keysCovered (literalWords signLocal225.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered225 :
    FiniteMemory.keysCovered sgGlobalWords225 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered225 sign_global_covered224

theorem sign_local_covered226 :
    FiniteMemory.keysCovered (literalWords signLocal226.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered226 :
    FiniteMemory.keysCovered sgGlobalWords226 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered226 sign_global_covered225

theorem sign_local_covered227 :
    FiniteMemory.keysCovered (literalWords signLocal227.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered227 :
    FiniteMemory.keysCovered sgGlobalWords227 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered227 sign_global_covered226

theorem sign_local_covered228 :
    FiniteMemory.keysCovered (literalWords signLocal228.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered228 :
    FiniteMemory.keysCovered sgGlobalWords228 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered228 sign_global_covered227

theorem sign_local_covered229 :
    FiniteMemory.keysCovered (literalWords signLocal229.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered229 :
    FiniteMemory.keysCovered sgGlobalWords229 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered229 sign_global_covered228

theorem sign_local_covered230 :
    FiniteMemory.keysCovered (literalWords signLocal230.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered230 :
    FiniteMemory.keysCovered sgGlobalWords230 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered230 sign_global_covered229

theorem sign_local_covered231 :
    FiniteMemory.keysCovered (literalWords signLocal231.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered231 :
    FiniteMemory.keysCovered sgGlobalWords231 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered231 sign_global_covered230

theorem sign_local_covered232 :
    FiniteMemory.keysCovered (literalWords signLocal232.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered232 :
    FiniteMemory.keysCovered sgGlobalWords232 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered232 sign_global_covered231

theorem sign_local_covered233 :
    FiniteMemory.keysCovered (literalWords signLocal233.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered233 :
    FiniteMemory.keysCovered sgGlobalWords233 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered233 sign_global_covered232

theorem sign_local_covered234 :
    FiniteMemory.keysCovered (literalWords signLocal234.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered234 :
    FiniteMemory.keysCovered sgGlobalWords234 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered234 sign_global_covered233

theorem sign_local_covered235 :
    FiniteMemory.keysCovered (literalWords signLocal235.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered235 :
    FiniteMemory.keysCovered sgGlobalWords235 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered235 sign_global_covered234

theorem sign_local_covered236 :
    FiniteMemory.keysCovered (literalWords signLocal236.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered236 :
    FiniteMemory.keysCovered sgGlobalWords236 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered236 sign_global_covered235

theorem sign_local_covered237 :
    FiniteMemory.keysCovered (literalWords signLocal237.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered237 :
    FiniteMemory.keysCovered sgGlobalWords237 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered237 sign_global_covered236

theorem sign_local_covered238 :
    FiniteMemory.keysCovered (literalWords signLocal238.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered238 :
    FiniteMemory.keysCovered sgGlobalWords238 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered238 sign_global_covered237

theorem sign_local_covered239 :
    FiniteMemory.keysCovered (literalWords signLocal239.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered239 :
    FiniteMemory.keysCovered sgGlobalWords239 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered239 sign_global_covered238

theorem sign_local_covered240 :
    FiniteMemory.keysCovered (literalWords signLocal240.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered240 :
    FiniteMemory.keysCovered sgGlobalWords240 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered240 sign_global_covered239

theorem sign_local_covered241 :
    FiniteMemory.keysCovered (literalWords signLocal241.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered241 :
    FiniteMemory.keysCovered sgGlobalWords241 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered241 sign_global_covered240

theorem sign_local_covered242 :
    FiniteMemory.keysCovered (literalWords signLocal242.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered242 :
    FiniteMemory.keysCovered sgGlobalWords242 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered242 sign_global_covered241

theorem sign_local_covered243 :
    FiniteMemory.keysCovered (literalWords signLocal243.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered243 :
    FiniteMemory.keysCovered sgGlobalWords243 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered243 sign_global_covered242

theorem sign_local_covered244 :
    FiniteMemory.keysCovered (literalWords signLocal244.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered244 :
    FiniteMemory.keysCovered sgGlobalWords244 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered244 sign_global_covered243

theorem sign_local_covered245 :
    FiniteMemory.keysCovered (literalWords signLocal245.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered245 :
    FiniteMemory.keysCovered sgGlobalWords245 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered245 sign_global_covered244

theorem sign_local_covered246 :
    FiniteMemory.keysCovered (literalWords signLocal246.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered246 :
    FiniteMemory.keysCovered sgGlobalWords246 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered246 sign_global_covered245

theorem sign_local_covered247 :
    FiniteMemory.keysCovered (literalWords signLocal247.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered247 :
    FiniteMemory.keysCovered sgGlobalWords247 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered247 sign_global_covered246

theorem sign_local_covered248 :
    FiniteMemory.keysCovered (literalWords signLocal248.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered248 :
    FiniteMemory.keysCovered sgGlobalWords248 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered248 sign_global_covered247

theorem sign_local_covered249 :
    FiniteMemory.keysCovered (literalWords signLocal249.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered249 :
    FiniteMemory.keysCovered sgGlobalWords249 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered249 sign_global_covered248

theorem sign_local_covered250 :
    FiniteMemory.keysCovered (literalWords signLocal250.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered250 :
    FiniteMemory.keysCovered sgGlobalWords250 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered250 sign_global_covered249

theorem sign_local_covered251 :
    FiniteMemory.keysCovered (literalWords signLocal251.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered251 :
    FiniteMemory.keysCovered sgGlobalWords251 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered251 sign_global_covered250

theorem sign_local_covered252 :
    FiniteMemory.keysCovered (literalWords signLocal252.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered252 :
    FiniteMemory.keysCovered sgGlobalWords252 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered252 sign_global_covered251

theorem sign_local_covered253 :
    FiniteMemory.keysCovered (literalWords signLocal253.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered253 :
    FiniteMemory.keysCovered sgGlobalWords253 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered253 sign_global_covered252

theorem sign_local_covered254 :
    FiniteMemory.keysCovered (literalWords signLocal254.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered254 :
    FiniteMemory.keysCovered sgGlobalWords254 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered254 sign_global_covered253

theorem sign_local_covered255 :
    FiniteMemory.keysCovered (literalWords signLocal255.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered255 :
    FiniteMemory.keysCovered sgGlobalWords255 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered255 sign_global_covered254

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
