import SparseSign02

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords64 : List (Word × Word) := [(0x100390#64, 0x1ba#64), (0x100398#64, 0x0#64), (0x1003a0#64, 0x0#64), (0xfff7c0#64, 0x15c04067f0101ba#64)]
def localInput64 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7c2#64)).set .x6 (.c 0x100396#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords64, []⟩

shrincs_block signLocal64 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput64

def sgGlobalWords64 : List (Word × Word) :=
  literalWords signLocal64.res.st.mem ++ sgGlobalWords63
def sgGlobal64 : SymState :=
  { signLocal64.res.st with mem := literalMem sgGlobalWords64 }

theorem local_agrees64 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords64 sgGlobalWords63 = true := by decide +kernel

theorem sparse_step64 (s : MachineState) :
    Steps signDecoderImage (sgGlobal63.toState s 0x1030#64)
      128 128 (sgGlobal64.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput64 sgGlobal63 signLocal64.res localInputWords64 sgGlobalWords63
    (literalWords signLocal64.res.st.mem) signLocal64 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees64 s

def localInputWords65 : List (Word × Word) := [(0x1003a0#64, 0x5c0400#64), (0x1003a8#64, 0x0#64), (0x1003b0#64, 0x0#64), (0xfff7c0#64, 0x15c04067f0101ba#64), (0xfff7c8#64, 0x5c44064ff0120e0a#64)]
def localInput65 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7c7#64)).set .x6 (.c 0x1003a5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords65, []⟩

shrincs_block signLocal65 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput65

def sgGlobalWords65 : List (Word × Word) :=
  literalWords signLocal65.res.st.mem ++ sgGlobalWords64
def sgGlobal65 : SymState :=
  { signLocal65.res.st with mem := literalMem sgGlobalWords65 }

theorem local_agrees65 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords65 sgGlobalWords64 = true := by decide +kernel

theorem sparse_step65 (s : MachineState) :
    Steps signDecoderImage (sgGlobal64.toState s 0x1038#64)
      128 128 (sgGlobal65.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput65 sgGlobal64 signLocal65.res localInputWords65 sgGlobalWords64
    (literalWords signLocal65.res.st.mem) signLocal65 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees65 s

def localInputWords66 : List (Word × Word) := [(0x1003b0#64, 0xf01200#64), (0x1003b8#64, 0x0#64), (0x1003c0#64, 0x0#64), (0xfff7c8#64, 0x5c44064ff0120e0a#64), (0xfff7d0#64, 0x33030032df9a007#64)]
def localInput66 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7cc#64)).set .x6 (.c 0x1003b3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xf0#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords66, []⟩

shrincs_block signLocal66 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput66

def sgGlobalWords66 : List (Word × Word) :=
  literalWords signLocal66.res.st.mem ++ sgGlobalWords65
def sgGlobal66 : SymState :=
  { signLocal66.res.st with mem := literalMem sgGlobalWords66 }

theorem local_agrees66 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords66 sgGlobalWords65 = true := by decide +kernel

theorem sparse_step66 (s : MachineState) :
    Steps signDecoderImage (sgGlobal65.toState s 0x1040#64)
      128 128 (sgGlobal66.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput66 sgGlobal65 signLocal66.res localInputWords66 sgGlobalWords65
    (literalWords signLocal66.res.st.mem) signLocal66 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees66 s

def localInputWords67 : List (Word × Word) := [(0x1003c0#64, 0xa0#64), (0x1003c8#64, 0x0#64), (0xfff7d0#64, 0x33030032df9a007#64)]
def localInput67 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7d2#64)).set .x6 (.c 0x1003c1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xa0#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords67, []⟩

shrincs_block signLocal67 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput67

def sgGlobalWords67 : List (Word × Word) :=
  literalWords signLocal67.res.st.mem ++ sgGlobalWords66
def sgGlobal67 : SymState :=
  { signLocal67.res.st with mem := literalMem sgGlobalWords67 }

theorem local_agrees67 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords67 sgGlobalWords66 = true := by decide +kernel

theorem sparse_step67 (s : MachineState) :
    Steps signDecoderImage (sgGlobal66.toState s 0x1040#64)
      128 128 (sgGlobal67.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput67 sgGlobal66 signLocal67.res localInputWords67 sgGlobalWords66
    (literalWords signLocal67.res.st.mem) signLocal67 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees67 s

def localInputWords68 : List (Word × Word) := [(0x1003c8#64, 0x3030#64), (0x1003d0#64, 0x0#64), (0x1003d8#64, 0x0#64), (0xfff7d0#64, 0x33030032df9a007#64), (0xfff7d8#64, 0x15c84063f010101#64)]
def localInput68 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7d7#64)).set .x6 (.c 0x1003cf#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords68, []⟩

shrincs_block signLocal68 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput68

def sgGlobalWords68 : List (Word × Word) :=
  literalWords signLocal68.res.st.mem ++ sgGlobalWords67
def sgGlobal68 : SymState :=
  { signLocal68.res.st with mem := literalMem sgGlobalWords68 }

theorem local_agrees68 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords68 sgGlobalWords67 = true := by decide +kernel

theorem sparse_step68 (s : MachineState) :
    Steps signDecoderImage (sgGlobal67.toState s 0x1030#64)
      128 128 (sgGlobal68.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput68 sgGlobal67 signLocal68.res localInputWords68 sgGlobalWords67
    (literalWords signLocal68.res.st.mem) signLocal68 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees68 s

def localInputWords69 : List (Word × Word) := [(0x1003d8#64, 0x3f#64), (0x1003e0#64, 0x0#64), (0x1003e8#64, 0x0#64), (0xfff7d8#64, 0x15c84063f010101#64), (0xfff7e0#64, 0x5cc4063fe0120e09#64)]
def localInput69 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7dc#64)).set .x6 (.c 0x1003de#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords69, []⟩

shrincs_block signLocal69 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput69

def sgGlobalWords69 : List (Word × Word) :=
  literalWords signLocal69.res.st.mem ++ sgGlobalWords68
def sgGlobal69 : SymState :=
  { signLocal69.res.st with mem := literalMem sgGlobalWords69 }

theorem local_agrees69 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords69 sgGlobalWords68 = true := by decide +kernel

theorem sparse_step69 (s : MachineState) :
    Steps signDecoderImage (sgGlobal68.toState s 0x1038#64)
      128 128 (sgGlobal69.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput69 sgGlobal68 signLocal69.res localInputWords69 sgGlobalWords68
    (literalWords signLocal69.res.st.mem) signLocal69 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees69 s

def localInputWords70 : List (Word × Word) := [(0x1003e8#64, 0x9#64), (0x1003f0#64, 0x0#64), (0x1003f8#64, 0x0#64), (0xfff7e0#64, 0x5cc4063fe0120e09#64)]
def localInput70 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7e1#64)).set .x6 (.c 0x1003ec#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords70, []⟩

shrincs_block signLocal70 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput70

def sgGlobalWords70 : List (Word × Word) :=
  literalWords signLocal70.res.st.mem ++ sgGlobalWords69
def sgGlobal70 : SymState :=
  { signLocal70.res.st with mem := literalMem sgGlobalWords70 }

theorem local_agrees70 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords70 sgGlobalWords69 = true := by decide +kernel

theorem sparse_step70 (s : MachineState) :
    Steps signDecoderImage (sgGlobal69.toState s 0x1040#64)
      128 128 (sgGlobal70.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput70 sgGlobal69 signLocal70.res localInputWords70 sgGlobalWords69
    (literalWords signLocal70.res.st.mem) signLocal70 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees70 s

def localInputWords71 : List (Word × Word) := [(0x1003f8#64, 0xc400#64), (0x100400#64, 0x0#64), (0xfff7e0#64, 0x5cc4063fe0120e09#64), (0xfff7e8#64, 0x116e003344da007#64)]
def localInput71 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7e7#64)).set .x6 (.c 0x1003fa#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xc4#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords71, []⟩

shrincs_block signLocal71 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput71

def sgGlobalWords71 : List (Word × Word) :=
  literalWords signLocal71.res.st.mem ++ sgGlobalWords70
def sgGlobal71 : SymState :=
  { signLocal71.res.st with mem := literalMem sgGlobalWords71 }

theorem local_agrees71 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords71 sgGlobalWords70 = true := by decide +kernel

theorem sparse_step71 (s : MachineState) :
    Steps signDecoderImage (sgGlobal70.toState s 0x1040#64)
      128 128 (sgGlobal71.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1018#64 128
    localInput71 sgGlobal70 signLocal71.res localInputWords71 sgGlobalWords70
    (literalWords signLocal71.res.st.mem) signLocal71 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees71 s

def localInputWords72 : List (Word × Word) := [(0x100408#64, 0x0#64), (0x100410#64, 0x0#64), (0xfff7e8#64, 0x116e003344da007#64), (0xfff7f0#64, 0x7015d24060f017a#64)]
def localInput72 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7ed#64)).set .x6 (.c 0x100408#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64), literalMem localInputWords72, []⟩

shrincs_block signLocal72 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput72

def sgGlobalWords72 : List (Word × Word) :=
  literalWords signLocal72.res.st.mem ++ sgGlobalWords71
def sgGlobal72 : SymState :=
  { signLocal72.res.st with mem := literalMem sgGlobalWords72 }

theorem local_agrees72 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords72 sgGlobalWords71 = true := by decide +kernel

theorem sparse_step72 (s : MachineState) :
    Steps signDecoderImage (sgGlobal71.toState s 0x1018#64)
      128 128 (sgGlobal72.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1038#64 128
    localInput72 sgGlobal71 signLocal72.res localInputWords72 sgGlobalWords71
    (literalWords signLocal72.res.st.mem) signLocal72 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees72 s

def localInputWords73 : List (Word × Word) := [(0x100410#64, 0x7a#64), (0x100418#64, 0x0#64), (0x100420#64, 0x0#64), (0xfff7f0#64, 0x7015d24060f017a#64)]
def localInput73 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7f1#64)).set .x6 (.c 0x100417#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords73, []⟩

shrincs_block signLocal73 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput73

def sgGlobalWords73 : List (Word × Word) :=
  literalWords signLocal73.res.st.mem ++ sgGlobalWords72
def sgGlobal73 : SymState :=
  { signLocal73.res.st with mem := literalMem sgGlobalWords73 }

theorem local_agrees73 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords73 sgGlobalWords72 = true := by decide +kernel

theorem sparse_step73 (s : MachineState) :
    Steps signDecoderImage (sgGlobal72.toState s 0x1038#64)
      128 128 (sgGlobal73.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput73 sgGlobal72 signLocal73.res localInputWords73 sgGlobalWords72
    (literalWords signLocal73.res.st.mem) signLocal73 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees73 s

def localInputWords74 : List (Word × Word) := [(0x100420#64, 0x5d2400#64), (0x100428#64, 0x0#64), (0x100430#64, 0x0#64), (0xfff7f0#64, 0x7015d24060f017a#64), (0xfff7f8#64, 0x75d44062fc0120e#64)]
def localInput74 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7f6#64)).set .x6 (.c 0x100425#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords74, []⟩

shrincs_block signLocal74 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput74

def sgGlobalWords74 : List (Word × Word) :=
  literalWords signLocal74.res.st.mem ++ sgGlobalWords73
def sgGlobal74 : SymState :=
  { signLocal74.res.st with mem := literalMem sgGlobalWords74 }

theorem local_agrees74 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords74 sgGlobalWords73 = true := by decide +kernel

theorem sparse_step74 (s : MachineState) :
    Steps signDecoderImage (sgGlobal73.toState s 0x1040#64)
      128 128 (sgGlobal74.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput74 sgGlobal73 signLocal74.res localInputWords74 sgGlobalWords73
    (literalWords signLocal74.res.st.mem) signLocal74 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees74 s

def localInputWords75 : List (Word × Word) := [(0x100430#64, 0xc01200#64), (0x100438#64, 0x0#64), (0x100440#64, 0x0#64), (0xfff7f8#64, 0x75d44062fc0120e#64), (0xfff800#64, 0x16001120236bda0#64)]
def localInput75 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7fb#64)).set .x6 (.c 0x100433#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xc0#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords75, []⟩

shrincs_block signLocal75 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput75

def sgGlobalWords75 : List (Word × Word) :=
  literalWords signLocal75.res.st.mem ++ sgGlobalWords74
def sgGlobal75 : SymState :=
  { signLocal75.res.st with mem := literalMem sgGlobalWords75 }

theorem local_agrees75 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords75 sgGlobalWords74 = true := by decide +kernel

theorem sparse_step75 (s : MachineState) :
    Steps signDecoderImage (sgGlobal74.toState s 0x1020#64)
      128 128 (sgGlobal75.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput75 sgGlobal74 signLocal75.res localInputWords75 sgGlobalWords74
    (literalWords signLocal75.res.st.mem) signLocal75 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees75 s

def localInputWords76 : List (Word × Word) := [(0x100440#64, 0xa0#64), (0x100448#64, 0x0#64), (0xfff800#64, 0x16001120236bda0#64)]
def localInput76 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff801#64)).set .x6 (.c 0x100441#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xa0#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords76, []⟩

shrincs_block signLocal76 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput76

def sgGlobalWords76 : List (Word × Word) :=
  literalWords signLocal76.res.st.mem ++ sgGlobalWords75
def sgGlobal76 : SymState :=
  { signLocal76.res.st with mem := literalMem sgGlobalWords76 }

theorem local_agrees76 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords76 sgGlobalWords75 = true := by decide +kernel

theorem sparse_step76 (s : MachineState) :
    Steps signDecoderImage (sgGlobal75.toState s 0x1020#64)
      128 128 (sgGlobal76.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput76 sgGlobal75 signLocal76.res localInputWords76 sgGlobalWords75
    (literalWords signLocal76.res.st.mem) signLocal76 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees76 s

def localInputWords77 : List (Word × Word) := [(0x100450#64, 0x0#64), (0x100458#64, 0x0#64), (0xfff800#64, 0x16001120236bda0#64), (0xfff808#64, 0x120e07015d44060f#64)]
def localInput77 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff805#64)).set .x6 (.c 0x100450#64)).set .x7 (.c 0x101810#64), literalMem localInputWords77, []⟩

shrincs_block signLocal77 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput77

def sgGlobalWords77 : List (Word × Word) :=
  literalWords signLocal77.res.st.mem ++ sgGlobalWords76
def sgGlobal77 : SymState :=
  { signLocal77.res.st with mem := literalMem sgGlobalWords77 }

theorem local_agrees77 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords77 sgGlobalWords76 = true := by decide +kernel

theorem sparse_step77 (s : MachineState) :
    Steps signDecoderImage (sgGlobal76.toState s 0x1040#64)
      128 128 (sgGlobal77.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput77 sgGlobal76 signLocal77.res localInputWords77 sgGlobalWords76
    (literalWords signLocal77.res.st.mem) signLocal77 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees77 s

def localInputWords78 : List (Word × Word) := [(0x100458#64, 0xf#64), (0x100460#64, 0x0#64), (0x100468#64, 0x0#64), (0xfff808#64, 0x120e07015d44060f#64)]
def localInput78 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff809#64)).set .x6 (.c 0x10045e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords78, []⟩

shrincs_block signLocal78 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput78

def sgGlobalWords78 : List (Word × Word) :=
  literalWords signLocal78.res.st.mem ++ sgGlobalWords77
def sgGlobal78 : SymState :=
  { signLocal78.res.st with mem := literalMem sgGlobalWords78 }

theorem local_agrees78 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords78 sgGlobalWords77 = true := by decide +kernel

theorem sparse_step78 (s : MachineState) :
    Steps signDecoderImage (sgGlobal77.toState s 0x1030#64)
      128 128 (sgGlobal78.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput78 sgGlobal77 signLocal78.res localInputWords78 sgGlobalWords77
    (literalWords signLocal78.res.st.mem) signLocal78 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees78 s

def localInputWords79 : List (Word × Word) := [(0x100468#64, 0x7#64), (0x100470#64, 0x0#64), (0x100478#64, 0x0#64), (0xfff808#64, 0x120e07015d44060f#64), (0xfff810#64, 0xda0075d84061f80#64)]
def localInput79 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff80e#64)).set .x6 (.c 0x10046d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords79, []⟩

shrincs_block signLocal79 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput79

def sgGlobalWords79 : List (Word × Word) :=
  literalWords signLocal79.res.st.mem ++ sgGlobalWords78
def sgGlobal79 : SymState :=
  { signLocal79.res.st with mem := literalMem sgGlobalWords79 }

theorem local_agrees79 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords79 sgGlobalWords78 = true := by decide +kernel

theorem sparse_step79 (s : MachineState) :
    Steps signDecoderImage (sgGlobal78.toState s 0x1038#64)
      128 128 (sgGlobal79.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput79 sgGlobal78 signLocal79.res localInputWords79 sgGlobalWords78
    (literalWords signLocal79.res.st.mem) signLocal79 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees79 s

def localInputWords80 : List (Word × Word) := [(0x100478#64, 0x8400#64), (0x100480#64, 0x0#64), (0xfff810#64, 0xda0075d84061f80#64), (0xfff818#64, 0xf01590110b00338#64)]
def localInput80 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff815#64)).set .x6 (.c 0x10047a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5d#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords80, []⟩

shrincs_block signLocal80 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput80

def sgGlobalWords80 : List (Word × Word) :=
  literalWords signLocal80.res.st.mem ++ sgGlobalWords79
def sgGlobal80 : SymState :=
  { signLocal80.res.st with mem := literalMem sgGlobalWords80 }

theorem local_agrees80 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords80 sgGlobalWords79 = true := by decide +kernel

theorem sparse_step80 (s : MachineState) :
    Steps signDecoderImage (sgGlobal79.toState s 0x1030#64)
      128 128 (sgGlobal80.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput80 sgGlobal79 signLocal80.res localInputWords80 sgGlobalWords79
    (literalWords signLocal80.res.st.mem) signLocal80 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees80 s

def localInputWords81 : List (Word × Word) := [(0x100488#64, 0x0#64), (0x100490#64, 0x0#64), (0xfff818#64, 0xf01590110b00338#64)]
def localInput81 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff81b#64)).set .x6 (.c 0x100488#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xb0#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords81, []⟩

shrincs_block signLocal81 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput81

def sgGlobalWords81 : List (Word × Word) :=
  literalWords signLocal81.res.st.mem ++ sgGlobalWords80
def sgGlobal81 : SymState :=
  { signLocal81.res.st with mem := literalMem sgGlobalWords81 }

theorem local_agrees81 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords81 sgGlobalWords80 = true := by decide +kernel

theorem sparse_step81 (s : MachineState) :
    Steps signDecoderImage (sgGlobal80.toState s 0x1030#64)
      128 128 (sgGlobal81.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput81 sgGlobal80 signLocal81.res localInputWords81 sgGlobalWords80
    (literalWords signLocal81.res.st.mem) signLocal81 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees81 s

def localInputWords82 : List (Word × Word) := [(0x100490#64, 0x59#64), (0x100498#64, 0x0#64), (0x1004a0#64, 0x0#64), (0xfff818#64, 0xf01590110b00338#64), (0xfff820#64, 0xf120a07015d8406#64)]
def localInput82 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff81e#64)).set .x6 (.c 0x100497#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords82, []⟩

shrincs_block signLocal82 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput82

def sgGlobalWords82 : List (Word × Word) :=
  literalWords signLocal82.res.st.mem ++ sgGlobalWords81
def sgGlobal82 : SymState :=
  { signLocal82.res.st with mem := literalMem sgGlobalWords82 }

theorem local_agrees82 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords82 sgGlobalWords81 = true := by decide +kernel

theorem sparse_step82 (s : MachineState) :
    Steps signDecoderImage (sgGlobal81.toState s 0x1030#64)
      128 128 (sgGlobal82.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput82 sgGlobal81 signLocal82.res localInputWords82 sgGlobalWords81
    (literalWords signLocal82.res.st.mem) signLocal82 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees82 s

def localInputWords83 : List (Word × Word) := [(0x1004a0#64, 0x5d8400#64), (0x1004a8#64, 0x0#64), (0x1004b0#64, 0x0#64), (0xfff820#64, 0xf120a07015d8406#64)]
def localInput83 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff823#64)).set .x6 (.c 0x1004a6#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords83, []⟩

shrincs_block signLocal83 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput83

def sgGlobalWords83 : List (Word × Word) :=
  literalWords signLocal83.res.st.mem ++ sgGlobalWords82
def sgGlobal83 : SymState :=
  { signLocal83.res.st with mem := literalMem sgGlobalWords83 }

theorem local_agrees83 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords83 sgGlobalWords82 = true := by decide +kernel

theorem sparse_step83 (s : MachineState) :
    Steps signDecoderImage (sgGlobal82.toState s 0x1038#64)
      128 128 (sgGlobal83.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput83 sgGlobal82 signLocal83.res localInputWords83 sgGlobalWords82
    (literalWords signLocal83.res.st.mem) signLocal83 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees83 s

def localInputWords84 : List (Word × Word) := [(0x1004b0#64, 0xf001200#64), (0x1004b8#64, 0x0#64), (0x1004c0#64, 0x0#64), (0xfff828#64, 0x3575da0075e0406#64)]
def localInput84 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff828#64)).set .x6 (.c 0x1004b4#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xf#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords84, []⟩

shrincs_block signLocal84 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput84

def sgGlobalWords84 : List (Word × Word) :=
  literalWords signLocal84.res.st.mem ++ sgGlobalWords83
def sgGlobal84 : SymState :=
  { signLocal84.res.st with mem := literalMem sgGlobalWords84 }

theorem local_agrees84 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords84 sgGlobalWords83 = true := by decide +kernel

theorem sparse_step84 (s : MachineState) :
    Steps signDecoderImage (sgGlobal83.toState s 0x1040#64)
      128 128 (sgGlobal84.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput84 sgGlobal83 signLocal84.res localInputWords84 sgGlobalWords83
    (literalWords signLocal84.res.st.mem) signLocal84 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees84 s

def localInputWords85 : List (Word × Word) := [(0x1004c0#64, 0x5da0#64), (0x1004c8#64, 0x0#64), (0xfff828#64, 0x3575da0075e0406#64), (0xfff830#64, 0x5ef406000b010108#64)]
def localInput85 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff82e#64)).set .x6 (.c 0x1004c2#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5d#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords85, []⟩

shrincs_block signLocal85 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput85

def sgGlobalWords85 : List (Word × Word) :=
  literalWords signLocal85.res.st.mem ++ sgGlobalWords84
def sgGlobal85 : SymState :=
  { signLocal85.res.st with mem := literalMem sgGlobalWords85 }

theorem local_agrees85 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords85 sgGlobalWords84 = true := by decide +kernel

theorem sparse_step85 (s : MachineState) :
    Steps signDecoderImage (sgGlobal84.toState s 0x1040#64)
      128 128 (sgGlobal85.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput85 sgGlobal84 signLocal85.res localInputWords85 sgGlobalWords84
    (literalWords signLocal85.res.st.mem) signLocal85 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees85 s

def localInputWords86 : List (Word × Word) := [(0x1004d0#64, 0x0#64), (0x1004d8#64, 0x0#64), (0xfff830#64, 0x5ef406000b010108#64)]
def localInput86 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff833#64)).set .x6 (.c 0x1004d0#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords86, []⟩

shrincs_block signLocal86 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput86

def sgGlobalWords86 : List (Word × Word) :=
  literalWords signLocal86.res.st.mem ++ sgGlobalWords85
def sgGlobal86 : SymState :=
  { signLocal86.res.st with mem := literalMem sgGlobalWords86 }

theorem local_agrees86 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords86 sgGlobalWords85 = true := by decide +kernel

theorem sparse_step86 (s : MachineState) :
    Steps signDecoderImage (sgGlobal85.toState s 0x1020#64)
      128 128 (sgGlobal86.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput86 sgGlobal85 signLocal86.res localInputWords86 sgGlobalWords85
    (literalWords signLocal86.res.st.mem) signLocal86 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees86 s

def localInputWords87 : List (Word × Word) := [(0x1004d8#64, 0x0#64), (0x1004e0#64, 0x0#64), (0x1004e8#64, 0x0#64), (0xfff830#64, 0x5ef406000b010108#64), (0xfff838#64, 0xfffffffe12fa0301#64)]
def localInput87 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff835#64)).set .x6 (.c 0x1004df#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords87, []⟩

shrincs_block signLocal87 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput87

def sgGlobalWords87 : List (Word × Word) :=
  literalWords signLocal87.res.st.mem ++ sgGlobalWords86
def sgGlobal87 : SymState :=
  { signLocal87.res.st with mem := literalMem sgGlobalWords87 }

theorem local_agrees87 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords87 sgGlobalWords86 = true := by decide +kernel

theorem sparse_step87 (s : MachineState) :
    Steps signDecoderImage (sgGlobal86.toState s 0x1030#64)
      128 128 (sgGlobal87.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput87 sgGlobal86 signLocal87.res localInputWords87 sgGlobalWords86
    (literalWords signLocal87.res.st.mem) signLocal87 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees87 s

def localInputWords88 : List (Word × Word) := [(0x1004e8#64, 0x3#64), (0x1004f0#64, 0x0#64), (0x1004f8#64, 0x0#64), (0xfff838#64, 0xfffffffe12fa0301#64), (0xfff840#64, 0xb0101025f0406ff#64)]
def localInput88 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff83a#64)).set .x6 (.c 0x1004ee#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords88, []⟩

shrincs_block signLocal88 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput88

def sgGlobalWords88 : List (Word × Word) :=
  literalWords signLocal88.res.st.mem ++ sgGlobalWords87
def sgGlobal88 : SymState :=
  { signLocal88.res.st with mem := literalMem sgGlobalWords88 }

theorem local_agrees88 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords88 sgGlobalWords87 = true := by decide +kernel

theorem sparse_step88 (s : MachineState) :
    Steps signDecoderImage (sgGlobal87.toState s 0x1038#64)
      128 128 (sgGlobal88.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput88 sgGlobal87 signLocal88.res localInputWords88 sgGlobalWords87
    (literalWords signLocal88.res.st.mem) signLocal88 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees88 s

def localInputWords89 : List (Word × Word) := [(0x1004f8#64, 0x5f0400#64), (0x100500#64, 0x0#64), (0x100508#64, 0x0#64), (0xfff840#64, 0xb0101025f0406ff#64)]
def localInput89 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff844#64)).set .x6 (.c 0x1004fb#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5f#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords89, []⟩

shrincs_block signLocal89 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput89

def sgGlobalWords89 : List (Word × Word) :=
  literalWords signLocal89.res.st.mem ++ sgGlobalWords88
def sgGlobal89 : SymState :=
  { signLocal89.res.st with mem := literalMem sgGlobalWords89 }

theorem local_agrees89 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords89 sgGlobalWords88 = true := by decide +kernel

theorem sparse_step89 (s : MachineState) :
    Steps signDecoderImage (sgGlobal88.toState s 0x1038#64)
      128 128 (sgGlobal89.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput89 sgGlobal88 signLocal89.res localInputWords89 sgGlobalWords88
    (literalWords signLocal89.res.st.mem) signLocal89 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees89 s

def localInputWords90 : List (Word × Word) := [(0x100508#64, 0xb#64), (0x100510#64, 0x0#64), (0xfff848#64, 0x700000000010100#64)]
def localInput90 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff848#64)).set .x6 (.c 0x100509#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xb#64)).set .x30 (.c 0x7#64), literalMem localInputWords90, []⟩

shrincs_block signLocal90 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput90

def sgGlobalWords90 : List (Word × Word) :=
  literalWords signLocal90.res.st.mem ++ sgGlobalWords89
def sgGlobal90 : SymState :=
  { signLocal90.res.st with mem := literalMem sgGlobalWords90 }

theorem local_agrees90 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords90 sgGlobalWords89 = true := by decide +kernel

theorem sparse_step90 (s : MachineState) :
    Steps signDecoderImage (sgGlobal89.toState s 0x1020#64)
      128 128 (sgGlobal90.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput90 sgGlobal89 signLocal90.res localInputWords90 sgGlobalWords89
    (literalWords signLocal90.res.st.mem) signLocal90 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees90 s

def localInputWords91 : List (Word × Word) := [(0x100518#64, 0x0#64), (0x100520#64, 0x0#64), (0xfff848#64, 0x700000000010100#64)]
def localInput91 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff84a#64)).set .x6 (.c 0x100518#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords91, []⟩

shrincs_block signLocal91 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput91

def sgGlobalWords91 : List (Word × Word) :=
  literalWords signLocal91.res.st.mem ++ sgGlobalWords90
def sgGlobal91 : SymState :=
  { signLocal91.res.st with mem := literalMem sgGlobalWords91 }

theorem local_agrees91 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords91 sgGlobalWords90 = true := by decide +kernel

theorem sparse_step91 (s : MachineState) :
    Steps signDecoderImage (sgGlobal90.toState s 0x1020#64)
      128 128 (sgGlobal91.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput91 sgGlobal90 signLocal91.res localInputWords91 sgGlobalWords90
    (literalWords signLocal91.res.st.mem) signLocal91 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees91 s

def localInputWords92 : List (Word × Word) := [(0x100520#64, 0x0#64), (0x100528#64, 0x0#64), (0x100530#64, 0x0#64), (0xfff848#64, 0x700000000010100#64)]
def localInput92 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff84c#64)).set .x6 (.c 0x100527#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords92, []⟩

shrincs_block signLocal92 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput92

def sgGlobalWords92 : List (Word × Word) :=
  literalWords signLocal92.res.st.mem ++ sgGlobalWords91
def sgGlobal92 : SymState :=
  { signLocal92.res.st with mem := literalMem sgGlobalWords92 }

theorem local_agrees92 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords92 sgGlobalWords91 = true := by decide +kernel

theorem sparse_step92 (s : MachineState) :
    Steps signDecoderImage (sgGlobal91.toState s 0x1030#64)
      128 128 (sgGlobal92.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput92 sgGlobal91 signLocal92.res localInputWords92 sgGlobalWords91
    (literalWords signLocal92.res.st.mem) signLocal92 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees92 s

def localInputWords93 : List (Word × Word) := [(0x100530#64, 0x0#64), (0x100538#64, 0x0#64), (0x100540#64, 0x0#64), (0xfff848#64, 0x700000000010100#64), (0xfff850#64, 0x3054090070e7ee0#64)]
def localInput93 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff84e#64)).set .x6 (.c 0x100536#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords93, []⟩

shrincs_block signLocal93 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput93

def sgGlobalWords93 : List (Word × Word) :=
  literalWords signLocal93.res.st.mem ++ sgGlobalWords92
def sgGlobal93 : SymState :=
  { signLocal93.res.st with mem := literalMem sgGlobalWords93 }

theorem local_agrees93 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords93 sgGlobalWords92 = true := by decide +kernel

theorem sparse_step93 (s : MachineState) :
    Steps signDecoderImage (sgGlobal92.toState s 0x1030#64)
      128 128 (sgGlobal93.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput93 sgGlobal92 signLocal93.res localInputWords93 sgGlobalWords92
    (literalWords signLocal93.res.st.mem) signLocal93 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees93 s

def localInputWords94 : List (Word × Word) := [(0x100540#64, 0xe7ee0#64), (0x100548#64, 0x0#64), (0x100550#64, 0x0#64), (0xfff850#64, 0x3054090070e7ee0#64), (0xfff858#64, 0x15b7e061f011c03#64)]
def localInput94 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff853#64)).set .x6 (.c 0x100545#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords94, []⟩

shrincs_block signLocal94 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput94

def sgGlobalWords94 : List (Word × Word) :=
  literalWords signLocal94.res.st.mem ++ sgGlobalWords93
def sgGlobal94 : SymState :=
  { signLocal94.res.st with mem := literalMem sgGlobalWords94 }

theorem local_agrees94 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords94 sgGlobalWords93 = true := by decide +kernel

theorem sparse_step94 (s : MachineState) :
    Steps signDecoderImage (sgGlobal93.toState s 0x1038#64)
      128 128 (sgGlobal94.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput94 sgGlobal93 signLocal94.res localInputWords94 sgGlobalWords93
    (literalWords signLocal94.res.st.mem) signLocal94 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees94 s

def localInputWords95 : List (Word × Word) := [(0x100550#64, 0x1c03#64), (0x100558#64, 0x0#64), (0x100560#64, 0x0#64), (0xfff858#64, 0x15b7e061f011c03#64)]
def localInput95 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff85a#64)).set .x6 (.c 0x100552#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords95, []⟩

shrincs_block signLocal95 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput95

def sgGlobalWords95 : List (Word × Word) :=
  literalWords signLocal95.res.st.mem ++ sgGlobalWords94
def sgGlobal95 : SymState :=
  { signLocal95.res.st with mem := literalMem sgGlobalWords95 }

theorem local_agrees95 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords95 sgGlobalWords94 = true := by decide +kernel

theorem sparse_step95 (s : MachineState) :
    Steps signDecoderImage (sgGlobal94.toState s 0x1030#64)
      128 128 (sgGlobal95.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput95 sgGlobal94 signLocal95.res localInputWords95 sgGlobalWords94
    (literalWords signLocal95.res.st.mem) signLocal95 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees95 s

theorem sign_sparse_steps_95 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      12288 12288 (sgGlobal95.toState s 0x1020#64) := by
  have previous := sign_sparse_steps_63 s
  have h64 := sparse_step64 s
  have h65 := sparse_step65 s
  have h66 := sparse_step66 s
  have h67 := sparse_step67 s
  have h68 := sparse_step68 s
  have h69 := sparse_step69 s
  have h70 := sparse_step70 s
  have h71 := sparse_step71 s
  have h72 := sparse_step72 s
  have h73 := sparse_step73 s
  have h74 := sparse_step74 s
  have h75 := sparse_step75 s
  have h76 := sparse_step76 s
  have h77 := sparse_step77 s
  have h78 := sparse_step78 s
  have h79 := sparse_step79 s
  have h80 := sparse_step80 s
  have h81 := sparse_step81 s
  have h82 := sparse_step82 s
  have h83 := sparse_step83 s
  have h84 := sparse_step84 s
  have h85 := sparse_step85 s
  have h86 := sparse_step86 s
  have h87 := sparse_step87 s
  have h88 := sparse_step88 s
  have h89 := sparse_step89 s
  have h90 := sparse_step90 s
  have h91 := sparse_step91 s
  have h92 := sparse_step92 s
  have h93 := sparse_step93 s
  have h94 := sparse_step94 s
  have h95 := sparse_step95 s
  exact (previous.trans (h64.trans (h65.trans (h66.trans (h67.trans (h68.trans (h69.trans (h70.trans (h71.trans (h72.trans (h73.trans (h74.trans (h75.trans (h76.trans (h77.trans (h78.trans (h79.trans (h80.trans (h81.trans (h82.trans (h83.trans (h84.trans (h85.trans (h86.trans (h87.trans (h88.trans (h89.trans (h90.trans (h91.trans (h92.trans (h93.trans (h94.trans h95))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
