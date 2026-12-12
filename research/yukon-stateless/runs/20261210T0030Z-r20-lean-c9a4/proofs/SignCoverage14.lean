import SparseSign14
import SignCoverage13
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered416 :
    FiniteMemory.keysCovered (literalWords signLocal416.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered416 :
    FiniteMemory.keysCovered sgGlobalWords416 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered416 sign_global_covered415

theorem sign_local_covered417 :
    FiniteMemory.keysCovered (literalWords signLocal417.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered417 :
    FiniteMemory.keysCovered sgGlobalWords417 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered417 sign_global_covered416

theorem sign_local_covered418 :
    FiniteMemory.keysCovered (literalWords signLocal418.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered418 :
    FiniteMemory.keysCovered sgGlobalWords418 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered418 sign_global_covered417

theorem sign_local_covered419 :
    FiniteMemory.keysCovered (literalWords signLocal419.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered419 :
    FiniteMemory.keysCovered sgGlobalWords419 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered419 sign_global_covered418

theorem sign_local_covered420 :
    FiniteMemory.keysCovered (literalWords signLocal420.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered420 :
    FiniteMemory.keysCovered sgGlobalWords420 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered420 sign_global_covered419

theorem sign_local_covered421 :
    FiniteMemory.keysCovered (literalWords signLocal421.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered421 :
    FiniteMemory.keysCovered sgGlobalWords421 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered421 sign_global_covered420

theorem sign_local_covered422 :
    FiniteMemory.keysCovered (literalWords signLocal422.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered422 :
    FiniteMemory.keysCovered sgGlobalWords422 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered422 sign_global_covered421

theorem sign_local_covered423 :
    FiniteMemory.keysCovered (literalWords signLocal423.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered423 :
    FiniteMemory.keysCovered sgGlobalWords423 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered423 sign_global_covered422

theorem sign_local_covered424 :
    FiniteMemory.keysCovered (literalWords signLocal424.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered424 :
    FiniteMemory.keysCovered sgGlobalWords424 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered424 sign_global_covered423

theorem sign_local_covered425 :
    FiniteMemory.keysCovered (literalWords signLocal425.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered425 :
    FiniteMemory.keysCovered sgGlobalWords425 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered425 sign_global_covered424

theorem sign_local_covered426 :
    FiniteMemory.keysCovered (literalWords signLocal426.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered426 :
    FiniteMemory.keysCovered sgGlobalWords426 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered426 sign_global_covered425

theorem sign_local_covered427 :
    FiniteMemory.keysCovered (literalWords signLocal427.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered427 :
    FiniteMemory.keysCovered sgGlobalWords427 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered427 sign_global_covered426

theorem sign_local_covered428 :
    FiniteMemory.keysCovered (literalWords signLocal428.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered428 :
    FiniteMemory.keysCovered sgGlobalWords428 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered428 sign_global_covered427

theorem sign_local_covered429 :
    FiniteMemory.keysCovered (literalWords signLocal429.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered429 :
    FiniteMemory.keysCovered sgGlobalWords429 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered429 sign_global_covered428

theorem sign_local_covered430 :
    FiniteMemory.keysCovered (literalWords signLocal430.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered430 :
    FiniteMemory.keysCovered sgGlobalWords430 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered430 sign_global_covered429

theorem sign_local_covered431 :
    FiniteMemory.keysCovered (literalWords signLocal431.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered431 :
    FiniteMemory.keysCovered sgGlobalWords431 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered431 sign_global_covered430

theorem sign_local_covered432 :
    FiniteMemory.keysCovered (literalWords signLocal432.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered432 :
    FiniteMemory.keysCovered sgGlobalWords432 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered432 sign_global_covered431

theorem sign_local_covered433 :
    FiniteMemory.keysCovered (literalWords signLocal433.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered433 :
    FiniteMemory.keysCovered sgGlobalWords433 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered433 sign_global_covered432

theorem sign_local_covered434 :
    FiniteMemory.keysCovered (literalWords signLocal434.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered434 :
    FiniteMemory.keysCovered sgGlobalWords434 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered434 sign_global_covered433

theorem sign_local_covered435 :
    FiniteMemory.keysCovered (literalWords signLocal435.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered435 :
    FiniteMemory.keysCovered sgGlobalWords435 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered435 sign_global_covered434

theorem sign_local_covered436 :
    FiniteMemory.keysCovered (literalWords signLocal436.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered436 :
    FiniteMemory.keysCovered sgGlobalWords436 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered436 sign_global_covered435

theorem sign_local_covered437 :
    FiniteMemory.keysCovered (literalWords signLocal437.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered437 :
    FiniteMemory.keysCovered sgGlobalWords437 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered437 sign_global_covered436

theorem sign_local_covered438 :
    FiniteMemory.keysCovered (literalWords signLocal438.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered438 :
    FiniteMemory.keysCovered sgGlobalWords438 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered438 sign_global_covered437

theorem sign_local_covered439 :
    FiniteMemory.keysCovered (literalWords signLocal439.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered439 :
    FiniteMemory.keysCovered sgGlobalWords439 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered439 sign_global_covered438

theorem sign_local_covered440 :
    FiniteMemory.keysCovered (literalWords signLocal440.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered440 :
    FiniteMemory.keysCovered sgGlobalWords440 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered440 sign_global_covered439

theorem sign_local_covered441 :
    FiniteMemory.keysCovered (literalWords signLocal441.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered441 :
    FiniteMemory.keysCovered sgGlobalWords441 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered441 sign_global_covered440

theorem sign_local_covered442 :
    FiniteMemory.keysCovered (literalWords signLocal442.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered442 :
    FiniteMemory.keysCovered sgGlobalWords442 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered442 sign_global_covered441

theorem sign_local_covered443 :
    FiniteMemory.keysCovered (literalWords signLocal443.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered443 :
    FiniteMemory.keysCovered sgGlobalWords443 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered443 sign_global_covered442

theorem sign_local_covered444 :
    FiniteMemory.keysCovered (literalWords signLocal444.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered444 :
    FiniteMemory.keysCovered sgGlobalWords444 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered444 sign_global_covered443

theorem sign_local_covered445 :
    FiniteMemory.keysCovered (literalWords signLocal445.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered445 :
    FiniteMemory.keysCovered sgGlobalWords445 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered445 sign_global_covered444

theorem sign_local_covered446 :
    FiniteMemory.keysCovered (literalWords signLocal446.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered446 :
    FiniteMemory.keysCovered sgGlobalWords446 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered446 sign_global_covered445

theorem sign_local_covered447 :
    FiniteMemory.keysCovered (literalWords signLocal447.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered447 :
    FiniteMemory.keysCovered sgGlobalWords447 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered447 sign_global_covered446

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
