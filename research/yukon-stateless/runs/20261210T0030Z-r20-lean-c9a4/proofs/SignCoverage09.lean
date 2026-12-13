import SparseSign09
import SignCoverage08
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered256 :
    FiniteMemory.keysCovered (literalWords signLocal256.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered256 :
    FiniteMemory.keysCovered sgGlobalWords256 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered256 sign_global_covered255

theorem sign_local_covered257 :
    FiniteMemory.keysCovered (literalWords signLocal257.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered257 :
    FiniteMemory.keysCovered sgGlobalWords257 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered257 sign_global_covered256

theorem sign_local_covered258 :
    FiniteMemory.keysCovered (literalWords signLocal258.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered258 :
    FiniteMemory.keysCovered sgGlobalWords258 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered258 sign_global_covered257

theorem sign_local_covered259 :
    FiniteMemory.keysCovered (literalWords signLocal259.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered259 :
    FiniteMemory.keysCovered sgGlobalWords259 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered259 sign_global_covered258

theorem sign_local_covered260 :
    FiniteMemory.keysCovered (literalWords signLocal260.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered260 :
    FiniteMemory.keysCovered sgGlobalWords260 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered260 sign_global_covered259

theorem sign_local_covered261 :
    FiniteMemory.keysCovered (literalWords signLocal261.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered261 :
    FiniteMemory.keysCovered sgGlobalWords261 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered261 sign_global_covered260

theorem sign_local_covered262 :
    FiniteMemory.keysCovered (literalWords signLocal262.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered262 :
    FiniteMemory.keysCovered sgGlobalWords262 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered262 sign_global_covered261

theorem sign_local_covered263 :
    FiniteMemory.keysCovered (literalWords signLocal263.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered263 :
    FiniteMemory.keysCovered sgGlobalWords263 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered263 sign_global_covered262

theorem sign_local_covered264 :
    FiniteMemory.keysCovered (literalWords signLocal264.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered264 :
    FiniteMemory.keysCovered sgGlobalWords264 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered264 sign_global_covered263

theorem sign_local_covered265 :
    FiniteMemory.keysCovered (literalWords signLocal265.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered265 :
    FiniteMemory.keysCovered sgGlobalWords265 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered265 sign_global_covered264

theorem sign_local_covered266 :
    FiniteMemory.keysCovered (literalWords signLocal266.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered266 :
    FiniteMemory.keysCovered sgGlobalWords266 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered266 sign_global_covered265

theorem sign_local_covered267 :
    FiniteMemory.keysCovered (literalWords signLocal267.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered267 :
    FiniteMemory.keysCovered sgGlobalWords267 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered267 sign_global_covered266

theorem sign_local_covered268 :
    FiniteMemory.keysCovered (literalWords signLocal268.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered268 :
    FiniteMemory.keysCovered sgGlobalWords268 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered268 sign_global_covered267

theorem sign_local_covered269 :
    FiniteMemory.keysCovered (literalWords signLocal269.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered269 :
    FiniteMemory.keysCovered sgGlobalWords269 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered269 sign_global_covered268

theorem sign_local_covered270 :
    FiniteMemory.keysCovered (literalWords signLocal270.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered270 :
    FiniteMemory.keysCovered sgGlobalWords270 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered270 sign_global_covered269

theorem sign_local_covered271 :
    FiniteMemory.keysCovered (literalWords signLocal271.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered271 :
    FiniteMemory.keysCovered sgGlobalWords271 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered271 sign_global_covered270

theorem sign_local_covered272 :
    FiniteMemory.keysCovered (literalWords signLocal272.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered272 :
    FiniteMemory.keysCovered sgGlobalWords272 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered272 sign_global_covered271

theorem sign_local_covered273 :
    FiniteMemory.keysCovered (literalWords signLocal273.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered273 :
    FiniteMemory.keysCovered sgGlobalWords273 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered273 sign_global_covered272

theorem sign_local_covered274 :
    FiniteMemory.keysCovered (literalWords signLocal274.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered274 :
    FiniteMemory.keysCovered sgGlobalWords274 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered274 sign_global_covered273

theorem sign_local_covered275 :
    FiniteMemory.keysCovered (literalWords signLocal275.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered275 :
    FiniteMemory.keysCovered sgGlobalWords275 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered275 sign_global_covered274

theorem sign_local_covered276 :
    FiniteMemory.keysCovered (literalWords signLocal276.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered276 :
    FiniteMemory.keysCovered sgGlobalWords276 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered276 sign_global_covered275

theorem sign_local_covered277 :
    FiniteMemory.keysCovered (literalWords signLocal277.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered277 :
    FiniteMemory.keysCovered sgGlobalWords277 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered277 sign_global_covered276

theorem sign_local_covered278 :
    FiniteMemory.keysCovered (literalWords signLocal278.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered278 :
    FiniteMemory.keysCovered sgGlobalWords278 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered278 sign_global_covered277

theorem sign_local_covered279 :
    FiniteMemory.keysCovered (literalWords signLocal279.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered279 :
    FiniteMemory.keysCovered sgGlobalWords279 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered279 sign_global_covered278

theorem sign_local_covered280 :
    FiniteMemory.keysCovered (literalWords signLocal280.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered280 :
    FiniteMemory.keysCovered sgGlobalWords280 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered280 sign_global_covered279

theorem sign_local_covered281 :
    FiniteMemory.keysCovered (literalWords signLocal281.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered281 :
    FiniteMemory.keysCovered sgGlobalWords281 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered281 sign_global_covered280

theorem sign_local_covered282 :
    FiniteMemory.keysCovered (literalWords signLocal282.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered282 :
    FiniteMemory.keysCovered sgGlobalWords282 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered282 sign_global_covered281

theorem sign_local_covered283 :
    FiniteMemory.keysCovered (literalWords signLocal283.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered283 :
    FiniteMemory.keysCovered sgGlobalWords283 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered283 sign_global_covered282

theorem sign_local_covered284 :
    FiniteMemory.keysCovered (literalWords signLocal284.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered284 :
    FiniteMemory.keysCovered sgGlobalWords284 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered284 sign_global_covered283

theorem sign_local_covered285 :
    FiniteMemory.keysCovered (literalWords signLocal285.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered285 :
    FiniteMemory.keysCovered sgGlobalWords285 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered285 sign_global_covered284

theorem sign_local_covered286 :
    FiniteMemory.keysCovered (literalWords signLocal286.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered286 :
    FiniteMemory.keysCovered sgGlobalWords286 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered286 sign_global_covered285

theorem sign_local_covered287 :
    FiniteMemory.keysCovered (literalWords signLocal287.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered287 :
    FiniteMemory.keysCovered sgGlobalWords287 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered287 sign_global_covered286

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
