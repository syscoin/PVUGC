import SparseSign02
import SignCoverage01

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem sign_local_covered32 :
    FiniteMemory.keysCovered (literalWords signLocal32.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered32 :
    FiniteMemory.keysCovered sgGlobalWords32 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered32 sign_global_covered31

theorem sign_local_covered33 :
    FiniteMemory.keysCovered (literalWords signLocal33.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered33 :
    FiniteMemory.keysCovered sgGlobalWords33 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered33 sign_global_covered32

theorem sign_local_covered34 :
    FiniteMemory.keysCovered (literalWords signLocal34.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered34 :
    FiniteMemory.keysCovered sgGlobalWords34 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered34 sign_global_covered33

theorem sign_local_covered35 :
    FiniteMemory.keysCovered (literalWords signLocal35.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered35 :
    FiniteMemory.keysCovered sgGlobalWords35 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered35 sign_global_covered34

theorem sign_local_covered36 :
    FiniteMemory.keysCovered (literalWords signLocal36.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered36 :
    FiniteMemory.keysCovered sgGlobalWords36 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered36 sign_global_covered35

theorem sign_local_covered37 :
    FiniteMemory.keysCovered (literalWords signLocal37.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered37 :
    FiniteMemory.keysCovered sgGlobalWords37 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered37 sign_global_covered36

theorem sign_local_covered38 :
    FiniteMemory.keysCovered (literalWords signLocal38.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered38 :
    FiniteMemory.keysCovered sgGlobalWords38 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered38 sign_global_covered37

theorem sign_local_covered39 :
    FiniteMemory.keysCovered (literalWords signLocal39.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered39 :
    FiniteMemory.keysCovered sgGlobalWords39 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered39 sign_global_covered38

theorem sign_local_covered40 :
    FiniteMemory.keysCovered (literalWords signLocal40.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered40 :
    FiniteMemory.keysCovered sgGlobalWords40 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered40 sign_global_covered39

theorem sign_local_covered41 :
    FiniteMemory.keysCovered (literalWords signLocal41.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered41 :
    FiniteMemory.keysCovered sgGlobalWords41 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered41 sign_global_covered40

theorem sign_local_covered42 :
    FiniteMemory.keysCovered (literalWords signLocal42.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered42 :
    FiniteMemory.keysCovered sgGlobalWords42 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered42 sign_global_covered41

theorem sign_local_covered43 :
    FiniteMemory.keysCovered (literalWords signLocal43.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered43 :
    FiniteMemory.keysCovered sgGlobalWords43 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered43 sign_global_covered42

theorem sign_local_covered44 :
    FiniteMemory.keysCovered (literalWords signLocal44.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered44 :
    FiniteMemory.keysCovered sgGlobalWords44 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered44 sign_global_covered43

theorem sign_local_covered45 :
    FiniteMemory.keysCovered (literalWords signLocal45.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered45 :
    FiniteMemory.keysCovered sgGlobalWords45 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered45 sign_global_covered44

theorem sign_local_covered46 :
    FiniteMemory.keysCovered (literalWords signLocal46.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered46 :
    FiniteMemory.keysCovered sgGlobalWords46 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered46 sign_global_covered45

theorem sign_local_covered47 :
    FiniteMemory.keysCovered (literalWords signLocal47.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered47 :
    FiniteMemory.keysCovered sgGlobalWords47 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered47 sign_global_covered46

theorem sign_local_covered48 :
    FiniteMemory.keysCovered (literalWords signLocal48.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered48 :
    FiniteMemory.keysCovered sgGlobalWords48 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered48 sign_global_covered47

theorem sign_local_covered49 :
    FiniteMemory.keysCovered (literalWords signLocal49.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered49 :
    FiniteMemory.keysCovered sgGlobalWords49 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered49 sign_global_covered48

theorem sign_local_covered50 :
    FiniteMemory.keysCovered (literalWords signLocal50.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered50 :
    FiniteMemory.keysCovered sgGlobalWords50 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered50 sign_global_covered49

theorem sign_local_covered51 :
    FiniteMemory.keysCovered (literalWords signLocal51.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered51 :
    FiniteMemory.keysCovered sgGlobalWords51 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered51 sign_global_covered50

theorem sign_local_covered52 :
    FiniteMemory.keysCovered (literalWords signLocal52.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered52 :
    FiniteMemory.keysCovered sgGlobalWords52 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered52 sign_global_covered51

theorem sign_local_covered53 :
    FiniteMemory.keysCovered (literalWords signLocal53.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered53 :
    FiniteMemory.keysCovered sgGlobalWords53 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered53 sign_global_covered52

theorem sign_local_covered54 :
    FiniteMemory.keysCovered (literalWords signLocal54.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered54 :
    FiniteMemory.keysCovered sgGlobalWords54 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered54 sign_global_covered53

theorem sign_local_covered55 :
    FiniteMemory.keysCovered (literalWords signLocal55.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered55 :
    FiniteMemory.keysCovered sgGlobalWords55 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered55 sign_global_covered54

theorem sign_local_covered56 :
    FiniteMemory.keysCovered (literalWords signLocal56.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered56 :
    FiniteMemory.keysCovered sgGlobalWords56 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered56 sign_global_covered55

theorem sign_local_covered57 :
    FiniteMemory.keysCovered (literalWords signLocal57.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered57 :
    FiniteMemory.keysCovered sgGlobalWords57 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered57 sign_global_covered56

theorem sign_local_covered58 :
    FiniteMemory.keysCovered (literalWords signLocal58.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered58 :
    FiniteMemory.keysCovered sgGlobalWords58 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered58 sign_global_covered57

theorem sign_local_covered59 :
    FiniteMemory.keysCovered (literalWords signLocal59.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered59 :
    FiniteMemory.keysCovered sgGlobalWords59 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered59 sign_global_covered58

theorem sign_local_covered60 :
    FiniteMemory.keysCovered (literalWords signLocal60.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered60 :
    FiniteMemory.keysCovered sgGlobalWords60 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered60 sign_global_covered59

theorem sign_local_covered61 :
    FiniteMemory.keysCovered (literalWords signLocal61.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered61 :
    FiniteMemory.keysCovered sgGlobalWords61 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered61 sign_global_covered60

theorem sign_local_covered62 :
    FiniteMemory.keysCovered (literalWords signLocal62.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered62 :
    FiniteMemory.keysCovered sgGlobalWords62 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered62 sign_global_covered61

theorem sign_local_covered63 :
    FiniteMemory.keysCovered (literalWords signLocal63.res.st.mem) signTargetWords = true := by decide +kernel

theorem sign_global_covered63 :
    FiniteMemory.keysCovered sgGlobalWords63 signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered63 sign_global_covered62

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
