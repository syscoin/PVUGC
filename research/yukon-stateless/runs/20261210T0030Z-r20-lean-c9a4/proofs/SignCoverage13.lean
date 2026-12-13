import SparseSign13
import SignCoverage12
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered384 :
    FiniteMemory.keysCovered (literalWords signLocal384.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered384 :
    FiniteMemory.keysCovered sgGlobalWords384 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered384 sign_global_covered383

theorem sign_local_covered385 :
    FiniteMemory.keysCovered (literalWords signLocal385.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered385 :
    FiniteMemory.keysCovered sgGlobalWords385 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered385 sign_global_covered384

theorem sign_local_covered386 :
    FiniteMemory.keysCovered (literalWords signLocal386.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered386 :
    FiniteMemory.keysCovered sgGlobalWords386 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered386 sign_global_covered385

theorem sign_local_covered387 :
    FiniteMemory.keysCovered (literalWords signLocal387.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered387 :
    FiniteMemory.keysCovered sgGlobalWords387 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered387 sign_global_covered386

theorem sign_local_covered388 :
    FiniteMemory.keysCovered (literalWords signLocal388.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered388 :
    FiniteMemory.keysCovered sgGlobalWords388 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered388 sign_global_covered387

theorem sign_local_covered389 :
    FiniteMemory.keysCovered (literalWords signLocal389.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered389 :
    FiniteMemory.keysCovered sgGlobalWords389 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered389 sign_global_covered388

theorem sign_local_covered390 :
    FiniteMemory.keysCovered (literalWords signLocal390.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered390 :
    FiniteMemory.keysCovered sgGlobalWords390 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered390 sign_global_covered389

theorem sign_local_covered391 :
    FiniteMemory.keysCovered (literalWords signLocal391.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered391 :
    FiniteMemory.keysCovered sgGlobalWords391 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered391 sign_global_covered390

theorem sign_local_covered392 :
    FiniteMemory.keysCovered (literalWords signLocal392.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered392 :
    FiniteMemory.keysCovered sgGlobalWords392 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered392 sign_global_covered391

theorem sign_local_covered393 :
    FiniteMemory.keysCovered (literalWords signLocal393.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered393 :
    FiniteMemory.keysCovered sgGlobalWords393 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered393 sign_global_covered392

theorem sign_local_covered394 :
    FiniteMemory.keysCovered (literalWords signLocal394.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered394 :
    FiniteMemory.keysCovered sgGlobalWords394 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered394 sign_global_covered393

theorem sign_local_covered395 :
    FiniteMemory.keysCovered (literalWords signLocal395.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered395 :
    FiniteMemory.keysCovered sgGlobalWords395 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered395 sign_global_covered394

theorem sign_local_covered396 :
    FiniteMemory.keysCovered (literalWords signLocal396.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered396 :
    FiniteMemory.keysCovered sgGlobalWords396 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered396 sign_global_covered395

theorem sign_local_covered397 :
    FiniteMemory.keysCovered (literalWords signLocal397.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered397 :
    FiniteMemory.keysCovered sgGlobalWords397 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered397 sign_global_covered396

theorem sign_local_covered398 :
    FiniteMemory.keysCovered (literalWords signLocal398.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered398 :
    FiniteMemory.keysCovered sgGlobalWords398 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered398 sign_global_covered397

theorem sign_local_covered399 :
    FiniteMemory.keysCovered (literalWords signLocal399.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered399 :
    FiniteMemory.keysCovered sgGlobalWords399 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered399 sign_global_covered398

theorem sign_local_covered400 :
    FiniteMemory.keysCovered (literalWords signLocal400.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered400 :
    FiniteMemory.keysCovered sgGlobalWords400 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered400 sign_global_covered399

theorem sign_local_covered401 :
    FiniteMemory.keysCovered (literalWords signLocal401.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered401 :
    FiniteMemory.keysCovered sgGlobalWords401 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered401 sign_global_covered400

theorem sign_local_covered402 :
    FiniteMemory.keysCovered (literalWords signLocal402.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered402 :
    FiniteMemory.keysCovered sgGlobalWords402 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered402 sign_global_covered401

theorem sign_local_covered403 :
    FiniteMemory.keysCovered (literalWords signLocal403.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered403 :
    FiniteMemory.keysCovered sgGlobalWords403 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered403 sign_global_covered402

theorem sign_local_covered404 :
    FiniteMemory.keysCovered (literalWords signLocal404.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered404 :
    FiniteMemory.keysCovered sgGlobalWords404 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered404 sign_global_covered403

theorem sign_local_covered405 :
    FiniteMemory.keysCovered (literalWords signLocal405.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered405 :
    FiniteMemory.keysCovered sgGlobalWords405 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered405 sign_global_covered404

theorem sign_local_covered406 :
    FiniteMemory.keysCovered (literalWords signLocal406.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered406 :
    FiniteMemory.keysCovered sgGlobalWords406 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered406 sign_global_covered405

theorem sign_local_covered407 :
    FiniteMemory.keysCovered (literalWords signLocal407.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered407 :
    FiniteMemory.keysCovered sgGlobalWords407 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered407 sign_global_covered406

theorem sign_local_covered408 :
    FiniteMemory.keysCovered (literalWords signLocal408.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered408 :
    FiniteMemory.keysCovered sgGlobalWords408 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered408 sign_global_covered407

theorem sign_local_covered409 :
    FiniteMemory.keysCovered (literalWords signLocal409.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered409 :
    FiniteMemory.keysCovered sgGlobalWords409 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered409 sign_global_covered408

theorem sign_local_covered410 :
    FiniteMemory.keysCovered (literalWords signLocal410.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered410 :
    FiniteMemory.keysCovered sgGlobalWords410 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered410 sign_global_covered409

theorem sign_local_covered411 :
    FiniteMemory.keysCovered (literalWords signLocal411.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered411 :
    FiniteMemory.keysCovered sgGlobalWords411 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered411 sign_global_covered410

theorem sign_local_covered412 :
    FiniteMemory.keysCovered (literalWords signLocal412.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered412 :
    FiniteMemory.keysCovered sgGlobalWords412 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered412 sign_global_covered411

theorem sign_local_covered413 :
    FiniteMemory.keysCovered (literalWords signLocal413.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered413 :
    FiniteMemory.keysCovered sgGlobalWords413 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered413 sign_global_covered412

theorem sign_local_covered414 :
    FiniteMemory.keysCovered (literalWords signLocal414.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered414 :
    FiniteMemory.keysCovered sgGlobalWords414 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered414 sign_global_covered413

theorem sign_local_covered415 :
    FiniteMemory.keysCovered (literalWords signLocal415.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered415 :
    FiniteMemory.keysCovered sgGlobalWords415 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered415 sign_global_covered414

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
