import SparseSign07
import SignCoverage06
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered192 :
    FiniteMemory.keysCovered (literalWords signLocal192.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered192 :
    FiniteMemory.keysCovered sgGlobalWords192 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered192 sign_global_covered191

theorem sign_local_covered193 :
    FiniteMemory.keysCovered (literalWords signLocal193.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered193 :
    FiniteMemory.keysCovered sgGlobalWords193 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered193 sign_global_covered192

theorem sign_local_covered194 :
    FiniteMemory.keysCovered (literalWords signLocal194.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered194 :
    FiniteMemory.keysCovered sgGlobalWords194 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered194 sign_global_covered193

theorem sign_local_covered195 :
    FiniteMemory.keysCovered (literalWords signLocal195.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered195 :
    FiniteMemory.keysCovered sgGlobalWords195 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered195 sign_global_covered194

theorem sign_local_covered196 :
    FiniteMemory.keysCovered (literalWords signLocal196.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered196 :
    FiniteMemory.keysCovered sgGlobalWords196 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered196 sign_global_covered195

theorem sign_local_covered197 :
    FiniteMemory.keysCovered (literalWords signLocal197.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered197 :
    FiniteMemory.keysCovered sgGlobalWords197 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered197 sign_global_covered196

theorem sign_local_covered198 :
    FiniteMemory.keysCovered (literalWords signLocal198.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered198 :
    FiniteMemory.keysCovered sgGlobalWords198 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered198 sign_global_covered197

theorem sign_local_covered199 :
    FiniteMemory.keysCovered (literalWords signLocal199.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered199 :
    FiniteMemory.keysCovered sgGlobalWords199 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered199 sign_global_covered198

theorem sign_local_covered200 :
    FiniteMemory.keysCovered (literalWords signLocal200.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered200 :
    FiniteMemory.keysCovered sgGlobalWords200 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered200 sign_global_covered199

theorem sign_local_covered201 :
    FiniteMemory.keysCovered (literalWords signLocal201.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered201 :
    FiniteMemory.keysCovered sgGlobalWords201 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered201 sign_global_covered200

theorem sign_local_covered202 :
    FiniteMemory.keysCovered (literalWords signLocal202.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered202 :
    FiniteMemory.keysCovered sgGlobalWords202 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered202 sign_global_covered201

theorem sign_local_covered203 :
    FiniteMemory.keysCovered (literalWords signLocal203.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered203 :
    FiniteMemory.keysCovered sgGlobalWords203 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered203 sign_global_covered202

theorem sign_local_covered204 :
    FiniteMemory.keysCovered (literalWords signLocal204.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered204 :
    FiniteMemory.keysCovered sgGlobalWords204 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered204 sign_global_covered203

theorem sign_local_covered205 :
    FiniteMemory.keysCovered (literalWords signLocal205.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered205 :
    FiniteMemory.keysCovered sgGlobalWords205 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered205 sign_global_covered204

theorem sign_local_covered206 :
    FiniteMemory.keysCovered (literalWords signLocal206.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered206 :
    FiniteMemory.keysCovered sgGlobalWords206 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered206 sign_global_covered205

theorem sign_local_covered207 :
    FiniteMemory.keysCovered (literalWords signLocal207.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered207 :
    FiniteMemory.keysCovered sgGlobalWords207 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered207 sign_global_covered206

theorem sign_local_covered208 :
    FiniteMemory.keysCovered (literalWords signLocal208.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered208 :
    FiniteMemory.keysCovered sgGlobalWords208 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered208 sign_global_covered207

theorem sign_local_covered209 :
    FiniteMemory.keysCovered (literalWords signLocal209.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered209 :
    FiniteMemory.keysCovered sgGlobalWords209 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered209 sign_global_covered208

theorem sign_local_covered210 :
    FiniteMemory.keysCovered (literalWords signLocal210.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered210 :
    FiniteMemory.keysCovered sgGlobalWords210 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered210 sign_global_covered209

theorem sign_local_covered211 :
    FiniteMemory.keysCovered (literalWords signLocal211.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered211 :
    FiniteMemory.keysCovered sgGlobalWords211 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered211 sign_global_covered210

theorem sign_local_covered212 :
    FiniteMemory.keysCovered (literalWords signLocal212.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered212 :
    FiniteMemory.keysCovered sgGlobalWords212 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered212 sign_global_covered211

theorem sign_local_covered213 :
    FiniteMemory.keysCovered (literalWords signLocal213.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered213 :
    FiniteMemory.keysCovered sgGlobalWords213 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered213 sign_global_covered212

theorem sign_local_covered214 :
    FiniteMemory.keysCovered (literalWords signLocal214.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered214 :
    FiniteMemory.keysCovered sgGlobalWords214 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered214 sign_global_covered213

theorem sign_local_covered215 :
    FiniteMemory.keysCovered (literalWords signLocal215.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered215 :
    FiniteMemory.keysCovered sgGlobalWords215 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered215 sign_global_covered214

theorem sign_local_covered216 :
    FiniteMemory.keysCovered (literalWords signLocal216.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered216 :
    FiniteMemory.keysCovered sgGlobalWords216 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered216 sign_global_covered215

theorem sign_local_covered217 :
    FiniteMemory.keysCovered (literalWords signLocal217.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered217 :
    FiniteMemory.keysCovered sgGlobalWords217 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered217 sign_global_covered216

theorem sign_local_covered218 :
    FiniteMemory.keysCovered (literalWords signLocal218.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered218 :
    FiniteMemory.keysCovered sgGlobalWords218 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered218 sign_global_covered217

theorem sign_local_covered219 :
    FiniteMemory.keysCovered (literalWords signLocal219.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered219 :
    FiniteMemory.keysCovered sgGlobalWords219 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered219 sign_global_covered218

theorem sign_local_covered220 :
    FiniteMemory.keysCovered (literalWords signLocal220.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered220 :
    FiniteMemory.keysCovered sgGlobalWords220 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered220 sign_global_covered219

theorem sign_local_covered221 :
    FiniteMemory.keysCovered (literalWords signLocal221.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered221 :
    FiniteMemory.keysCovered sgGlobalWords221 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered221 sign_global_covered220

theorem sign_local_covered222 :
    FiniteMemory.keysCovered (literalWords signLocal222.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered222 :
    FiniteMemory.keysCovered sgGlobalWords222 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered222 sign_global_covered221

theorem sign_local_covered223 :
    FiniteMemory.keysCovered (literalWords signLocal223.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered223 :
    FiniteMemory.keysCovered sgGlobalWords223 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered223 sign_global_covered222

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
