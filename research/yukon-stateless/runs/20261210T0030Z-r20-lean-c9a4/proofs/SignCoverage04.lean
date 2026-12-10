import SparseSign04
import SignCoverage03

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered96 :
    FiniteMemory.keysCovered (literalWords signLocal96.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered96 :
    FiniteMemory.keysCovered sgGlobalWords96 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered96 sign_global_covered95

theorem sign_local_covered97 :
    FiniteMemory.keysCovered (literalWords signLocal97.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered97 :
    FiniteMemory.keysCovered sgGlobalWords97 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered97 sign_global_covered96

theorem sign_local_covered98 :
    FiniteMemory.keysCovered (literalWords signLocal98.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered98 :
    FiniteMemory.keysCovered sgGlobalWords98 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered98 sign_global_covered97

theorem sign_local_covered99 :
    FiniteMemory.keysCovered (literalWords signLocal99.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered99 :
    FiniteMemory.keysCovered sgGlobalWords99 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered99 sign_global_covered98

theorem sign_local_covered100 :
    FiniteMemory.keysCovered (literalWords signLocal100.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered100 :
    FiniteMemory.keysCovered sgGlobalWords100 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered100 sign_global_covered99

theorem sign_local_covered101 :
    FiniteMemory.keysCovered (literalWords signLocal101.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered101 :
    FiniteMemory.keysCovered sgGlobalWords101 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered101 sign_global_covered100

theorem sign_local_covered102 :
    FiniteMemory.keysCovered (literalWords signLocal102.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered102 :
    FiniteMemory.keysCovered sgGlobalWords102 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered102 sign_global_covered101

theorem sign_local_covered103 :
    FiniteMemory.keysCovered (literalWords signLocal103.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered103 :
    FiniteMemory.keysCovered sgGlobalWords103 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered103 sign_global_covered102

theorem sign_local_covered104 :
    FiniteMemory.keysCovered (literalWords signLocal104.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered104 :
    FiniteMemory.keysCovered sgGlobalWords104 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered104 sign_global_covered103

theorem sign_local_covered105 :
    FiniteMemory.keysCovered (literalWords signLocal105.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered105 :
    FiniteMemory.keysCovered sgGlobalWords105 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered105 sign_global_covered104

theorem sign_local_covered106 :
    FiniteMemory.keysCovered (literalWords signLocal106.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered106 :
    FiniteMemory.keysCovered sgGlobalWords106 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered106 sign_global_covered105

theorem sign_local_covered107 :
    FiniteMemory.keysCovered (literalWords signLocal107.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered107 :
    FiniteMemory.keysCovered sgGlobalWords107 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered107 sign_global_covered106

theorem sign_local_covered108 :
    FiniteMemory.keysCovered (literalWords signLocal108.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered108 :
    FiniteMemory.keysCovered sgGlobalWords108 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered108 sign_global_covered107

theorem sign_local_covered109 :
    FiniteMemory.keysCovered (literalWords signLocal109.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered109 :
    FiniteMemory.keysCovered sgGlobalWords109 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered109 sign_global_covered108

theorem sign_local_covered110 :
    FiniteMemory.keysCovered (literalWords signLocal110.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered110 :
    FiniteMemory.keysCovered sgGlobalWords110 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered110 sign_global_covered109

theorem sign_local_covered111 :
    FiniteMemory.keysCovered (literalWords signLocal111.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered111 :
    FiniteMemory.keysCovered sgGlobalWords111 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered111 sign_global_covered110

theorem sign_local_covered112 :
    FiniteMemory.keysCovered (literalWords signLocal112.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered112 :
    FiniteMemory.keysCovered sgGlobalWords112 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered112 sign_global_covered111

theorem sign_local_covered113 :
    FiniteMemory.keysCovered (literalWords signLocal113.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered113 :
    FiniteMemory.keysCovered sgGlobalWords113 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered113 sign_global_covered112

theorem sign_local_covered114 :
    FiniteMemory.keysCovered (literalWords signLocal114.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered114 :
    FiniteMemory.keysCovered sgGlobalWords114 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered114 sign_global_covered113

theorem sign_local_covered115 :
    FiniteMemory.keysCovered (literalWords signLocal115.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered115 :
    FiniteMemory.keysCovered sgGlobalWords115 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered115 sign_global_covered114

theorem sign_local_covered116 :
    FiniteMemory.keysCovered (literalWords signLocal116.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered116 :
    FiniteMemory.keysCovered sgGlobalWords116 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered116 sign_global_covered115

theorem sign_local_covered117 :
    FiniteMemory.keysCovered (literalWords signLocal117.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered117 :
    FiniteMemory.keysCovered sgGlobalWords117 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered117 sign_global_covered116

theorem sign_local_covered118 :
    FiniteMemory.keysCovered (literalWords signLocal118.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered118 :
    FiniteMemory.keysCovered sgGlobalWords118 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered118 sign_global_covered117

theorem sign_local_covered119 :
    FiniteMemory.keysCovered (literalWords signLocal119.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered119 :
    FiniteMemory.keysCovered sgGlobalWords119 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered119 sign_global_covered118

theorem sign_local_covered120 :
    FiniteMemory.keysCovered (literalWords signLocal120.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered120 :
    FiniteMemory.keysCovered sgGlobalWords120 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered120 sign_global_covered119

theorem sign_local_covered121 :
    FiniteMemory.keysCovered (literalWords signLocal121.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered121 :
    FiniteMemory.keysCovered sgGlobalWords121 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered121 sign_global_covered120

theorem sign_local_covered122 :
    FiniteMemory.keysCovered (literalWords signLocal122.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered122 :
    FiniteMemory.keysCovered sgGlobalWords122 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered122 sign_global_covered121

theorem sign_local_covered123 :
    FiniteMemory.keysCovered (literalWords signLocal123.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered123 :
    FiniteMemory.keysCovered sgGlobalWords123 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered123 sign_global_covered122

theorem sign_local_covered124 :
    FiniteMemory.keysCovered (literalWords signLocal124.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered124 :
    FiniteMemory.keysCovered sgGlobalWords124 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered124 sign_global_covered123

theorem sign_local_covered125 :
    FiniteMemory.keysCovered (literalWords signLocal125.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered125 :
    FiniteMemory.keysCovered sgGlobalWords125 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered125 sign_global_covered124

theorem sign_local_covered126 :
    FiniteMemory.keysCovered (literalWords signLocal126.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered126 :
    FiniteMemory.keysCovered sgGlobalWords126 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered126 sign_global_covered125

theorem sign_local_covered127 :
    FiniteMemory.keysCovered (literalWords signLocal127.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered127 :
    FiniteMemory.keysCovered sgGlobalWords127 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered127 sign_global_covered126

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
