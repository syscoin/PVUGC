import SparseSign01
import SignCoverage00

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered1 :
    FiniteMemory.keysCovered (literalWords signLocal1.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered1 :
    FiniteMemory.keysCovered sgGlobalWords1 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered1 sign_global_covered0

theorem sign_local_covered2 :
    FiniteMemory.keysCovered (literalWords signLocal2.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered2 :
    FiniteMemory.keysCovered sgGlobalWords2 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered2 sign_global_covered1

theorem sign_local_covered3 :
    FiniteMemory.keysCovered (literalWords signLocal3.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered3 :
    FiniteMemory.keysCovered sgGlobalWords3 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered3 sign_global_covered2

theorem sign_local_covered4 :
    FiniteMemory.keysCovered (literalWords signLocal4.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered4 :
    FiniteMemory.keysCovered sgGlobalWords4 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered4 sign_global_covered3

theorem sign_local_covered5 :
    FiniteMemory.keysCovered (literalWords signLocal5.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered5 :
    FiniteMemory.keysCovered sgGlobalWords5 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered5 sign_global_covered4

theorem sign_local_covered6 :
    FiniteMemory.keysCovered (literalWords signLocal6.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered6 :
    FiniteMemory.keysCovered sgGlobalWords6 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered6 sign_global_covered5

theorem sign_local_covered7 :
    FiniteMemory.keysCovered (literalWords signLocal7.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered7 :
    FiniteMemory.keysCovered sgGlobalWords7 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered7 sign_global_covered6

theorem sign_local_covered8 :
    FiniteMemory.keysCovered (literalWords signLocal8.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered8 :
    FiniteMemory.keysCovered sgGlobalWords8 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered8 sign_global_covered7

theorem sign_local_covered9 :
    FiniteMemory.keysCovered (literalWords signLocal9.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered9 :
    FiniteMemory.keysCovered sgGlobalWords9 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered9 sign_global_covered8

theorem sign_local_covered10 :
    FiniteMemory.keysCovered (literalWords signLocal10.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered10 :
    FiniteMemory.keysCovered sgGlobalWords10 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered10 sign_global_covered9

theorem sign_local_covered11 :
    FiniteMemory.keysCovered (literalWords signLocal11.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered11 :
    FiniteMemory.keysCovered sgGlobalWords11 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered11 sign_global_covered10

theorem sign_local_covered12 :
    FiniteMemory.keysCovered (literalWords signLocal12.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered12 :
    FiniteMemory.keysCovered sgGlobalWords12 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered12 sign_global_covered11

theorem sign_local_covered13 :
    FiniteMemory.keysCovered (literalWords signLocal13.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered13 :
    FiniteMemory.keysCovered sgGlobalWords13 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered13 sign_global_covered12

theorem sign_local_covered14 :
    FiniteMemory.keysCovered (literalWords signLocal14.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered14 :
    FiniteMemory.keysCovered sgGlobalWords14 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered14 sign_global_covered13

theorem sign_local_covered15 :
    FiniteMemory.keysCovered (literalWords signLocal15.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered15 :
    FiniteMemory.keysCovered sgGlobalWords15 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered15 sign_global_covered14

theorem sign_local_covered16 :
    FiniteMemory.keysCovered (literalWords signLocal16.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered16 :
    FiniteMemory.keysCovered sgGlobalWords16 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered16 sign_global_covered15

theorem sign_local_covered17 :
    FiniteMemory.keysCovered (literalWords signLocal17.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered17 :
    FiniteMemory.keysCovered sgGlobalWords17 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered17 sign_global_covered16

theorem sign_local_covered18 :
    FiniteMemory.keysCovered (literalWords signLocal18.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered18 :
    FiniteMemory.keysCovered sgGlobalWords18 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered18 sign_global_covered17

theorem sign_local_covered19 :
    FiniteMemory.keysCovered (literalWords signLocal19.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered19 :
    FiniteMemory.keysCovered sgGlobalWords19 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered19 sign_global_covered18

theorem sign_local_covered20 :
    FiniteMemory.keysCovered (literalWords signLocal20.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered20 :
    FiniteMemory.keysCovered sgGlobalWords20 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered20 sign_global_covered19

theorem sign_local_covered21 :
    FiniteMemory.keysCovered (literalWords signLocal21.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered21 :
    FiniteMemory.keysCovered sgGlobalWords21 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered21 sign_global_covered20

theorem sign_local_covered22 :
    FiniteMemory.keysCovered (literalWords signLocal22.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered22 :
    FiniteMemory.keysCovered sgGlobalWords22 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered22 sign_global_covered21

theorem sign_local_covered23 :
    FiniteMemory.keysCovered (literalWords signLocal23.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered23 :
    FiniteMemory.keysCovered sgGlobalWords23 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered23 sign_global_covered22

theorem sign_local_covered24 :
    FiniteMemory.keysCovered (literalWords signLocal24.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered24 :
    FiniteMemory.keysCovered sgGlobalWords24 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered24 sign_global_covered23

theorem sign_local_covered25 :
    FiniteMemory.keysCovered (literalWords signLocal25.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered25 :
    FiniteMemory.keysCovered sgGlobalWords25 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered25 sign_global_covered24

theorem sign_local_covered26 :
    FiniteMemory.keysCovered (literalWords signLocal26.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered26 :
    FiniteMemory.keysCovered sgGlobalWords26 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered26 sign_global_covered25

theorem sign_local_covered27 :
    FiniteMemory.keysCovered (literalWords signLocal27.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered27 :
    FiniteMemory.keysCovered sgGlobalWords27 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered27 sign_global_covered26

theorem sign_local_covered28 :
    FiniteMemory.keysCovered (literalWords signLocal28.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered28 :
    FiniteMemory.keysCovered sgGlobalWords28 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered28 sign_global_covered27

theorem sign_local_covered29 :
    FiniteMemory.keysCovered (literalWords signLocal29.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered29 :
    FiniteMemory.keysCovered sgGlobalWords29 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered29 sign_global_covered28

theorem sign_local_covered30 :
    FiniteMemory.keysCovered (literalWords signLocal30.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered30 :
    FiniteMemory.keysCovered sgGlobalWords30 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered30 sign_global_covered29

theorem sign_local_covered31 :
    FiniteMemory.keysCovered (literalWords signLocal31.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered31 :
    FiniteMemory.keysCovered sgGlobalWords31 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered31 sign_global_covered30

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
