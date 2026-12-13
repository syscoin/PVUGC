import SparseSign10
import SignCoverage09
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered288 :
    FiniteMemory.keysCovered (literalWords signLocal288.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered288 :
    FiniteMemory.keysCovered sgGlobalWords288 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered288 sign_global_covered287

theorem sign_local_covered289 :
    FiniteMemory.keysCovered (literalWords signLocal289.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered289 :
    FiniteMemory.keysCovered sgGlobalWords289 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered289 sign_global_covered288

theorem sign_local_covered290 :
    FiniteMemory.keysCovered (literalWords signLocal290.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered290 :
    FiniteMemory.keysCovered sgGlobalWords290 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered290 sign_global_covered289

theorem sign_local_covered291 :
    FiniteMemory.keysCovered (literalWords signLocal291.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered291 :
    FiniteMemory.keysCovered sgGlobalWords291 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered291 sign_global_covered290

theorem sign_local_covered292 :
    FiniteMemory.keysCovered (literalWords signLocal292.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered292 :
    FiniteMemory.keysCovered sgGlobalWords292 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered292 sign_global_covered291

theorem sign_local_covered293 :
    FiniteMemory.keysCovered (literalWords signLocal293.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered293 :
    FiniteMemory.keysCovered sgGlobalWords293 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered293 sign_global_covered292

theorem sign_local_covered294 :
    FiniteMemory.keysCovered (literalWords signLocal294.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered294 :
    FiniteMemory.keysCovered sgGlobalWords294 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered294 sign_global_covered293

theorem sign_local_covered295 :
    FiniteMemory.keysCovered (literalWords signLocal295.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered295 :
    FiniteMemory.keysCovered sgGlobalWords295 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered295 sign_global_covered294

theorem sign_local_covered296 :
    FiniteMemory.keysCovered (literalWords signLocal296.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered296 :
    FiniteMemory.keysCovered sgGlobalWords296 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered296 sign_global_covered295

theorem sign_local_covered297 :
    FiniteMemory.keysCovered (literalWords signLocal297.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered297 :
    FiniteMemory.keysCovered sgGlobalWords297 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered297 sign_global_covered296

theorem sign_local_covered298 :
    FiniteMemory.keysCovered (literalWords signLocal298.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered298 :
    FiniteMemory.keysCovered sgGlobalWords298 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered298 sign_global_covered297

theorem sign_local_covered299 :
    FiniteMemory.keysCovered (literalWords signLocal299.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered299 :
    FiniteMemory.keysCovered sgGlobalWords299 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered299 sign_global_covered298

theorem sign_local_covered300 :
    FiniteMemory.keysCovered (literalWords signLocal300.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered300 :
    FiniteMemory.keysCovered sgGlobalWords300 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered300 sign_global_covered299

theorem sign_local_covered301 :
    FiniteMemory.keysCovered (literalWords signLocal301.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered301 :
    FiniteMemory.keysCovered sgGlobalWords301 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered301 sign_global_covered300

theorem sign_local_covered302 :
    FiniteMemory.keysCovered (literalWords signLocal302.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered302 :
    FiniteMemory.keysCovered sgGlobalWords302 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered302 sign_global_covered301

theorem sign_local_covered303 :
    FiniteMemory.keysCovered (literalWords signLocal303.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered303 :
    FiniteMemory.keysCovered sgGlobalWords303 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered303 sign_global_covered302

theorem sign_local_covered304 :
    FiniteMemory.keysCovered (literalWords signLocal304.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered304 :
    FiniteMemory.keysCovered sgGlobalWords304 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered304 sign_global_covered303

theorem sign_local_covered305 :
    FiniteMemory.keysCovered (literalWords signLocal305.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered305 :
    FiniteMemory.keysCovered sgGlobalWords305 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered305 sign_global_covered304

theorem sign_local_covered306 :
    FiniteMemory.keysCovered (literalWords signLocal306.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered306 :
    FiniteMemory.keysCovered sgGlobalWords306 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered306 sign_global_covered305

theorem sign_local_covered307 :
    FiniteMemory.keysCovered (literalWords signLocal307.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered307 :
    FiniteMemory.keysCovered sgGlobalWords307 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered307 sign_global_covered306

theorem sign_local_covered308 :
    FiniteMemory.keysCovered (literalWords signLocal308.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered308 :
    FiniteMemory.keysCovered sgGlobalWords308 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered308 sign_global_covered307

theorem sign_local_covered309 :
    FiniteMemory.keysCovered (literalWords signLocal309.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered309 :
    FiniteMemory.keysCovered sgGlobalWords309 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered309 sign_global_covered308

theorem sign_local_covered310 :
    FiniteMemory.keysCovered (literalWords signLocal310.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered310 :
    FiniteMemory.keysCovered sgGlobalWords310 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered310 sign_global_covered309

theorem sign_local_covered311 :
    FiniteMemory.keysCovered (literalWords signLocal311.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered311 :
    FiniteMemory.keysCovered sgGlobalWords311 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered311 sign_global_covered310

theorem sign_local_covered312 :
    FiniteMemory.keysCovered (literalWords signLocal312.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered312 :
    FiniteMemory.keysCovered sgGlobalWords312 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered312 sign_global_covered311

theorem sign_local_covered313 :
    FiniteMemory.keysCovered (literalWords signLocal313.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered313 :
    FiniteMemory.keysCovered sgGlobalWords313 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered313 sign_global_covered312

theorem sign_local_covered314 :
    FiniteMemory.keysCovered (literalWords signLocal314.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered314 :
    FiniteMemory.keysCovered sgGlobalWords314 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered314 sign_global_covered313

theorem sign_local_covered315 :
    FiniteMemory.keysCovered (literalWords signLocal315.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered315 :
    FiniteMemory.keysCovered sgGlobalWords315 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered315 sign_global_covered314

theorem sign_local_covered316 :
    FiniteMemory.keysCovered (literalWords signLocal316.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered316 :
    FiniteMemory.keysCovered sgGlobalWords316 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered316 sign_global_covered315

theorem sign_local_covered317 :
    FiniteMemory.keysCovered (literalWords signLocal317.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered317 :
    FiniteMemory.keysCovered sgGlobalWords317 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered317 sign_global_covered316

theorem sign_local_covered318 :
    FiniteMemory.keysCovered (literalWords signLocal318.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered318 :
    FiniteMemory.keysCovered sgGlobalWords318 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered318 sign_global_covered317

theorem sign_local_covered319 :
    FiniteMemory.keysCovered (literalWords signLocal319.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered319 :
    FiniteMemory.keysCovered sgGlobalWords319 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered319 sign_global_covered318

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
