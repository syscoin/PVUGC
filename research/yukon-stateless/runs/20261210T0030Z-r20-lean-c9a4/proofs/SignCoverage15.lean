import SparseSign15
import SignCoverage14
import SignCoverageRange

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered448 :
    FiniteMemory.keysCovered (literalWords signLocal448.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered448 :
    FiniteMemory.keysCovered sgGlobalWords448 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered448 sign_global_covered447

theorem sign_local_covered449 :
    FiniteMemory.keysCovered (literalWords signLocal449.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered449 :
    FiniteMemory.keysCovered sgGlobalWords449 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered449 sign_global_covered448

theorem sign_local_covered450 :
    FiniteMemory.keysCovered (literalWords signLocal450.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered450 :
    FiniteMemory.keysCovered sgGlobalWords450 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered450 sign_global_covered449

theorem sign_local_covered451 :
    FiniteMemory.keysCovered (literalWords signLocal451.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered451 :
    FiniteMemory.keysCovered sgGlobalWords451 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered451 sign_global_covered450

theorem sign_local_covered452 :
    FiniteMemory.keysCovered (literalWords signLocal452.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered452 :
    FiniteMemory.keysCovered sgGlobalWords452 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered452 sign_global_covered451

theorem sign_local_covered453 :
    FiniteMemory.keysCovered (literalWords signLocal453.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered453 :
    FiniteMemory.keysCovered sgGlobalWords453 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered453 sign_global_covered452

theorem sign_local_covered454 :
    FiniteMemory.keysCovered (literalWords signLocal454.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered454 :
    FiniteMemory.keysCovered sgGlobalWords454 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered454 sign_global_covered453

theorem sign_local_covered455 :
    FiniteMemory.keysCovered (literalWords signLocal455.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered455 :
    FiniteMemory.keysCovered sgGlobalWords455 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered455 sign_global_covered454

theorem sign_local_covered456 :
    FiniteMemory.keysCovered (literalWords signLocal456.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered456 :
    FiniteMemory.keysCovered sgGlobalWords456 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered456 sign_global_covered455

theorem sign_local_covered457 :
    FiniteMemory.keysCovered (literalWords signLocal457.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered457 :
    FiniteMemory.keysCovered sgGlobalWords457 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered457 sign_global_covered456

theorem sign_local_covered458 :
    FiniteMemory.keysCovered (literalWords signLocal458.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered458 :
    FiniteMemory.keysCovered sgGlobalWords458 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered458 sign_global_covered457

theorem sign_local_covered459 :
    FiniteMemory.keysCovered (literalWords signLocal459.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered459 :
    FiniteMemory.keysCovered sgGlobalWords459 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered459 sign_global_covered458

theorem sign_local_covered460 :
    FiniteMemory.keysCovered (literalWords signLocal460.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered460 :
    FiniteMemory.keysCovered sgGlobalWords460 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered460 sign_global_covered459

theorem sign_local_covered461 :
    FiniteMemory.keysCovered (literalWords signLocal461.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered461 :
    FiniteMemory.keysCovered sgGlobalWords461 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered461 sign_global_covered460

theorem sign_local_covered462 :
    FiniteMemory.keysCovered (literalWords signLocal462.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered462 :
    FiniteMemory.keysCovered sgGlobalWords462 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered462 sign_global_covered461

theorem sign_local_covered463 :
    FiniteMemory.keysCovered (literalWords signLocal463.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered463 :
    FiniteMemory.keysCovered sgGlobalWords463 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered463 sign_global_covered462

theorem sign_local_covered464 :
    FiniteMemory.keysCovered (literalWords signLocal464.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered464 :
    FiniteMemory.keysCovered sgGlobalWords464 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered464 sign_global_covered463

theorem sign_local_covered465 :
    FiniteMemory.keysCovered (literalWords signLocal465.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered465 :
    FiniteMemory.keysCovered sgGlobalWords465 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered465 sign_global_covered464

theorem sign_local_covered466 :
    FiniteMemory.keysCovered (literalWords signLocal466.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered466 :
    FiniteMemory.keysCovered sgGlobalWords466 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered466 sign_global_covered465

theorem sign_local_covered467 :
    FiniteMemory.keysCovered (literalWords signLocal467.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered467 :
    FiniteMemory.keysCovered sgGlobalWords467 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered467 sign_global_covered466

theorem sign_local_covered468 :
    FiniteMemory.keysCovered (literalWords signLocal468.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered468 :
    FiniteMemory.keysCovered sgGlobalWords468 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered468 sign_global_covered467

theorem sign_local_covered469 :
    FiniteMemory.keysCovered (literalWords signLocal469.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered469 :
    FiniteMemory.keysCovered sgGlobalWords469 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered469 sign_global_covered468

theorem sign_local_covered470 :
    FiniteMemory.keysCovered (literalWords signLocal470.res.st.mem) signTargetWords = true :=
  sign_keys_covered_of_footprint _ (by decide +kernel)

theorem sign_global_covered470 :
    FiniteMemory.keysCovered sgGlobalWords470 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered470 sign_global_covered469

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
