import SparseSign12
import SignCoverage11
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered352 :
    FiniteMemory.keysCovered (literalWords signLocal352.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered352 :
    FiniteMemory.keysCovered sgGlobalWords352 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered352 sign_global_covered351

theorem sign_local_covered353 :
    FiniteMemory.keysCovered (literalWords signLocal353.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered353 :
    FiniteMemory.keysCovered sgGlobalWords353 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered353 sign_global_covered352

theorem sign_local_covered354 :
    FiniteMemory.keysCovered (literalWords signLocal354.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered354 :
    FiniteMemory.keysCovered sgGlobalWords354 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered354 sign_global_covered353

theorem sign_local_covered355 :
    FiniteMemory.keysCovered (literalWords signLocal355.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered355 :
    FiniteMemory.keysCovered sgGlobalWords355 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered355 sign_global_covered354

theorem sign_local_covered356 :
    FiniteMemory.keysCovered (literalWords signLocal356.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered356 :
    FiniteMemory.keysCovered sgGlobalWords356 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered356 sign_global_covered355

theorem sign_local_covered357 :
    FiniteMemory.keysCovered (literalWords signLocal357.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered357 :
    FiniteMemory.keysCovered sgGlobalWords357 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered357 sign_global_covered356

theorem sign_local_covered358 :
    FiniteMemory.keysCovered (literalWords signLocal358.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered358 :
    FiniteMemory.keysCovered sgGlobalWords358 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered358 sign_global_covered357

theorem sign_local_covered359 :
    FiniteMemory.keysCovered (literalWords signLocal359.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered359 :
    FiniteMemory.keysCovered sgGlobalWords359 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered359 sign_global_covered358

theorem sign_local_covered360 :
    FiniteMemory.keysCovered (literalWords signLocal360.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered360 :
    FiniteMemory.keysCovered sgGlobalWords360 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered360 sign_global_covered359

theorem sign_local_covered361 :
    FiniteMemory.keysCovered (literalWords signLocal361.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered361 :
    FiniteMemory.keysCovered sgGlobalWords361 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered361 sign_global_covered360

theorem sign_local_covered362 :
    FiniteMemory.keysCovered (literalWords signLocal362.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered362 :
    FiniteMemory.keysCovered sgGlobalWords362 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered362 sign_global_covered361

theorem sign_local_covered363 :
    FiniteMemory.keysCovered (literalWords signLocal363.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered363 :
    FiniteMemory.keysCovered sgGlobalWords363 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered363 sign_global_covered362

theorem sign_local_covered364 :
    FiniteMemory.keysCovered (literalWords signLocal364.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered364 :
    FiniteMemory.keysCovered sgGlobalWords364 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered364 sign_global_covered363

theorem sign_local_covered365 :
    FiniteMemory.keysCovered (literalWords signLocal365.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered365 :
    FiniteMemory.keysCovered sgGlobalWords365 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered365 sign_global_covered364

theorem sign_local_covered366 :
    FiniteMemory.keysCovered (literalWords signLocal366.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered366 :
    FiniteMemory.keysCovered sgGlobalWords366 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered366 sign_global_covered365

theorem sign_local_covered367 :
    FiniteMemory.keysCovered (literalWords signLocal367.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered367 :
    FiniteMemory.keysCovered sgGlobalWords367 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered367 sign_global_covered366

theorem sign_local_covered368 :
    FiniteMemory.keysCovered (literalWords signLocal368.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered368 :
    FiniteMemory.keysCovered sgGlobalWords368 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered368 sign_global_covered367

theorem sign_local_covered369 :
    FiniteMemory.keysCovered (literalWords signLocal369.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered369 :
    FiniteMemory.keysCovered sgGlobalWords369 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered369 sign_global_covered368

theorem sign_local_covered370 :
    FiniteMemory.keysCovered (literalWords signLocal370.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered370 :
    FiniteMemory.keysCovered sgGlobalWords370 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered370 sign_global_covered369

theorem sign_local_covered371 :
    FiniteMemory.keysCovered (literalWords signLocal371.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered371 :
    FiniteMemory.keysCovered sgGlobalWords371 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered371 sign_global_covered370

theorem sign_local_covered372 :
    FiniteMemory.keysCovered (literalWords signLocal372.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered372 :
    FiniteMemory.keysCovered sgGlobalWords372 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered372 sign_global_covered371

theorem sign_local_covered373 :
    FiniteMemory.keysCovered (literalWords signLocal373.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered373 :
    FiniteMemory.keysCovered sgGlobalWords373 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered373 sign_global_covered372

theorem sign_local_covered374 :
    FiniteMemory.keysCovered (literalWords signLocal374.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered374 :
    FiniteMemory.keysCovered sgGlobalWords374 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered374 sign_global_covered373

theorem sign_local_covered375 :
    FiniteMemory.keysCovered (literalWords signLocal375.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered375 :
    FiniteMemory.keysCovered sgGlobalWords375 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered375 sign_global_covered374

theorem sign_local_covered376 :
    FiniteMemory.keysCovered (literalWords signLocal376.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered376 :
    FiniteMemory.keysCovered sgGlobalWords376 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered376 sign_global_covered375

theorem sign_local_covered377 :
    FiniteMemory.keysCovered (literalWords signLocal377.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered377 :
    FiniteMemory.keysCovered sgGlobalWords377 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered377 sign_global_covered376

theorem sign_local_covered378 :
    FiniteMemory.keysCovered (literalWords signLocal378.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered378 :
    FiniteMemory.keysCovered sgGlobalWords378 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered378 sign_global_covered377

theorem sign_local_covered379 :
    FiniteMemory.keysCovered (literalWords signLocal379.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered379 :
    FiniteMemory.keysCovered sgGlobalWords379 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered379 sign_global_covered378

theorem sign_local_covered380 :
    FiniteMemory.keysCovered (literalWords signLocal380.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered380 :
    FiniteMemory.keysCovered sgGlobalWords380 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered380 sign_global_covered379

theorem sign_local_covered381 :
    FiniteMemory.keysCovered (literalWords signLocal381.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered381 :
    FiniteMemory.keysCovered sgGlobalWords381 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered381 sign_global_covered380

theorem sign_local_covered382 :
    FiniteMemory.keysCovered (literalWords signLocal382.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered382 :
    FiniteMemory.keysCovered sgGlobalWords382 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered382 sign_global_covered381

theorem sign_local_covered383 :
    FiniteMemory.keysCovered (literalWords signLocal383.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered383 :
    FiniteMemory.keysCovered sgGlobalWords383 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered383 sign_global_covered382

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
