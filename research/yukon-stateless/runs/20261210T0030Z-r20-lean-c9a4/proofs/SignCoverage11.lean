import SparseSign11
import SignCoverage10
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered320 :
    FiniteMemory.keysCovered (literalWords signLocal320.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered320 :
    FiniteMemory.keysCovered sgGlobalWords320 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered320 sign_global_covered319

theorem sign_local_covered321 :
    FiniteMemory.keysCovered (literalWords signLocal321.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered321 :
    FiniteMemory.keysCovered sgGlobalWords321 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered321 sign_global_covered320

theorem sign_local_covered322 :
    FiniteMemory.keysCovered (literalWords signLocal322.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered322 :
    FiniteMemory.keysCovered sgGlobalWords322 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered322 sign_global_covered321

theorem sign_local_covered323 :
    FiniteMemory.keysCovered (literalWords signLocal323.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered323 :
    FiniteMemory.keysCovered sgGlobalWords323 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered323 sign_global_covered322

theorem sign_local_covered324 :
    FiniteMemory.keysCovered (literalWords signLocal324.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered324 :
    FiniteMemory.keysCovered sgGlobalWords324 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered324 sign_global_covered323

theorem sign_local_covered325 :
    FiniteMemory.keysCovered (literalWords signLocal325.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered325 :
    FiniteMemory.keysCovered sgGlobalWords325 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered325 sign_global_covered324

theorem sign_local_covered326 :
    FiniteMemory.keysCovered (literalWords signLocal326.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered326 :
    FiniteMemory.keysCovered sgGlobalWords326 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered326 sign_global_covered325

theorem sign_local_covered327 :
    FiniteMemory.keysCovered (literalWords signLocal327.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered327 :
    FiniteMemory.keysCovered sgGlobalWords327 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered327 sign_global_covered326

theorem sign_local_covered328 :
    FiniteMemory.keysCovered (literalWords signLocal328.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered328 :
    FiniteMemory.keysCovered sgGlobalWords328 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered328 sign_global_covered327

theorem sign_local_covered329 :
    FiniteMemory.keysCovered (literalWords signLocal329.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered329 :
    FiniteMemory.keysCovered sgGlobalWords329 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered329 sign_global_covered328

theorem sign_local_covered330 :
    FiniteMemory.keysCovered (literalWords signLocal330.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered330 :
    FiniteMemory.keysCovered sgGlobalWords330 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered330 sign_global_covered329

theorem sign_local_covered331 :
    FiniteMemory.keysCovered (literalWords signLocal331.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered331 :
    FiniteMemory.keysCovered sgGlobalWords331 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered331 sign_global_covered330

theorem sign_local_covered332 :
    FiniteMemory.keysCovered (literalWords signLocal332.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered332 :
    FiniteMemory.keysCovered sgGlobalWords332 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered332 sign_global_covered331

theorem sign_local_covered333 :
    FiniteMemory.keysCovered (literalWords signLocal333.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered333 :
    FiniteMemory.keysCovered sgGlobalWords333 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered333 sign_global_covered332

theorem sign_local_covered334 :
    FiniteMemory.keysCovered (literalWords signLocal334.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered334 :
    FiniteMemory.keysCovered sgGlobalWords334 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered334 sign_global_covered333

theorem sign_local_covered335 :
    FiniteMemory.keysCovered (literalWords signLocal335.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered335 :
    FiniteMemory.keysCovered sgGlobalWords335 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered335 sign_global_covered334

theorem sign_local_covered336 :
    FiniteMemory.keysCovered (literalWords signLocal336.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered336 :
    FiniteMemory.keysCovered sgGlobalWords336 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered336 sign_global_covered335

theorem sign_local_covered337 :
    FiniteMemory.keysCovered (literalWords signLocal337.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered337 :
    FiniteMemory.keysCovered sgGlobalWords337 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered337 sign_global_covered336

theorem sign_local_covered338 :
    FiniteMemory.keysCovered (literalWords signLocal338.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered338 :
    FiniteMemory.keysCovered sgGlobalWords338 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered338 sign_global_covered337

theorem sign_local_covered339 :
    FiniteMemory.keysCovered (literalWords signLocal339.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered339 :
    FiniteMemory.keysCovered sgGlobalWords339 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered339 sign_global_covered338

theorem sign_local_covered340 :
    FiniteMemory.keysCovered (literalWords signLocal340.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered340 :
    FiniteMemory.keysCovered sgGlobalWords340 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered340 sign_global_covered339

theorem sign_local_covered341 :
    FiniteMemory.keysCovered (literalWords signLocal341.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered341 :
    FiniteMemory.keysCovered sgGlobalWords341 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered341 sign_global_covered340

theorem sign_local_covered342 :
    FiniteMemory.keysCovered (literalWords signLocal342.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered342 :
    FiniteMemory.keysCovered sgGlobalWords342 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered342 sign_global_covered341

theorem sign_local_covered343 :
    FiniteMemory.keysCovered (literalWords signLocal343.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered343 :
    FiniteMemory.keysCovered sgGlobalWords343 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered343 sign_global_covered342

theorem sign_local_covered344 :
    FiniteMemory.keysCovered (literalWords signLocal344.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered344 :
    FiniteMemory.keysCovered sgGlobalWords344 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered344 sign_global_covered343

theorem sign_local_covered345 :
    FiniteMemory.keysCovered (literalWords signLocal345.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered345 :
    FiniteMemory.keysCovered sgGlobalWords345 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered345 sign_global_covered344

theorem sign_local_covered346 :
    FiniteMemory.keysCovered (literalWords signLocal346.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered346 :
    FiniteMemory.keysCovered sgGlobalWords346 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered346 sign_global_covered345

theorem sign_local_covered347 :
    FiniteMemory.keysCovered (literalWords signLocal347.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered347 :
    FiniteMemory.keysCovered sgGlobalWords347 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered347 sign_global_covered346

theorem sign_local_covered348 :
    FiniteMemory.keysCovered (literalWords signLocal348.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered348 :
    FiniteMemory.keysCovered sgGlobalWords348 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered348 sign_global_covered347

theorem sign_local_covered349 :
    FiniteMemory.keysCovered (literalWords signLocal349.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered349 :
    FiniteMemory.keysCovered sgGlobalWords349 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered349 sign_global_covered348

theorem sign_local_covered350 :
    FiniteMemory.keysCovered (literalWords signLocal350.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered350 :
    FiniteMemory.keysCovered sgGlobalWords350 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered350 sign_global_covered349

theorem sign_local_covered351 :
    FiniteMemory.keysCovered (literalWords signLocal351.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered351 :
    FiniteMemory.keysCovered sgGlobalWords351 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered351 sign_global_covered350

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
