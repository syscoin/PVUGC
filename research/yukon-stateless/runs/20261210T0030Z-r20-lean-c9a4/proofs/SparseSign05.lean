import SparseSign04

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords128 : List (Word × Word) := [(0x100728#64, 0x3#64), (0x100730#64, 0x0#64), (0xfff900#64, 0xff22fa03015dba06#64), (0xfff908#64, 0x5dc206ffffffff#64)]
def localInput128 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff905#64)).set .x6 (.c 0x100729#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords128, []⟩

shrincs_block signLocal128 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput128

def sgGlobalWords128 : List (Word × Word) :=
  literalWords signLocal128.res.st.mem ++ sgGlobalWords127
def sgGlobal128 : SymState :=
  { signLocal128.res.st with mem := literalMem sgGlobalWords128 }

theorem local_agrees128 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords128 sgGlobalWords127 = true := by decide +kernel

theorem sparse_step128 (s : MachineState) :
    Steps signDecoderImage (sgGlobal127.toState s 0x1040#64)
      128 128 (sgGlobal128.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput128 sgGlobal127 signLocal128.res localInputWords128 sgGlobalWords127
    (literalWords signLocal128.res.st.mem) signLocal128 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees128 s

def localInputWords129 : List (Word × Word) := [(0x100730#64, 0xffffffff002200#64), (0x100738#64, 0x0#64), (0x100740#64, 0x0#64), (0xfff908#64, 0x5dc206ffffffff#64)]
def localInput129 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff90b#64)).set .x6 (.c 0x100737#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xff#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords129, []⟩

shrincs_block signLocal129 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput129

def sgGlobalWords129 : List (Word × Word) :=
  literalWords signLocal129.res.st.mem ++ sgGlobalWords128
def sgGlobal129 : SymState :=
  { signLocal129.res.st with mem := literalMem sgGlobalWords129 }

theorem local_agrees129 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords129 sgGlobalWords128 = true := by decide +kernel

theorem sparse_step129 (s : MachineState) :
    Steps signDecoderImage (sgGlobal128.toState s 0x1020#64)
      128 128 (sgGlobal129.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput129 sgGlobal128 signLocal129.res localInputWords129 sgGlobalWords128
    (literalWords signLocal129.res.st.mem) signLocal129 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees129 s

def localInputWords130 : List (Word × Word) := [(0x100740#64, 0x0#64), (0x100748#64, 0x0#64), (0x100750#64, 0x0#64), (0xfff910#64, 0x100000000000000#64)]
def localInput130 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff910#64)).set .x6 (.c 0x100745#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords130, []⟩

shrincs_block signLocal130 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput130

def sgGlobalWords130 : List (Word × Word) :=
  literalWords signLocal130.res.st.mem ++ sgGlobalWords129
def sgGlobal130 : SymState :=
  { signLocal130.res.st with mem := literalMem sgGlobalWords130 }

theorem local_agrees130 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords130 sgGlobalWords129 = true := by decide +kernel

theorem sparse_step130 (s : MachineState) :
    Steps signDecoderImage (sgGlobal129.toState s 0x1030#64)
      128 128 (sgGlobal130.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput130 sgGlobal129 signLocal130.res localInputWords130 sgGlobalWords129
    (literalWords signLocal130.res.st.mem) signLocal130 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees130 s

def localInputWords131 : List (Word × Word) := [(0x100750#64, 0x0#64), (0x100758#64, 0x0#64), (0x100760#64, 0x0#64), (0xfff910#64, 0x100000000000000#64)]
def localInput131 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff912#64)).set .x6 (.c 0x100754#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords131, []⟩

shrincs_block signLocal131 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput131

def sgGlobalWords131 : List (Word × Word) :=
  literalWords signLocal131.res.st.mem ++ sgGlobalWords130
def sgGlobal131 : SymState :=
  { signLocal131.res.st with mem := literalMem sgGlobalWords131 }

theorem local_agrees131 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords131 sgGlobalWords130 = true := by decide +kernel

theorem sparse_step131 (s : MachineState) :
    Steps signDecoderImage (sgGlobal130.toState s 0x1030#64)
      128 128 (sgGlobal131.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput131 sgGlobal130 signLocal131.res localInputWords131 sgGlobalWords130
    (literalWords signLocal131.res.st.mem) signLocal131 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees131 s

def localInputWords132 : List (Word × Word) := [(0x100760#64, 0x0#64), (0x100768#64, 0x0#64), (0x100770#64, 0x0#64), (0xfff910#64, 0x100000000000000#64)]
def localInput132 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff914#64)).set .x6 (.c 0x100763#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords132, []⟩

shrincs_block signLocal132 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput132

def sgGlobalWords132 : List (Word × Word) :=
  literalWords signLocal132.res.st.mem ++ sgGlobalWords131
def sgGlobal132 : SymState :=
  { signLocal132.res.st with mem := literalMem sgGlobalWords132 }

theorem local_agrees132 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords132 sgGlobalWords131 = true := by decide +kernel

theorem sparse_step132 (s : MachineState) :
    Steps signDecoderImage (sgGlobal131.toState s 0x1030#64)
      128 128 (sgGlobal132.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput132 sgGlobal131 signLocal132.res localInputWords132 sgGlobalWords131
    (literalWords signLocal132.res.st.mem) signLocal132 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees132 s

def localInputWords133 : List (Word × Word) := [(0x100770#64, 0x0#64), (0x100778#64, 0x0#64), (0x100780#64, 0x0#64), (0xfff910#64, 0x100000000000000#64), (0xfff918#64, 0xf01ce#64)]
def localInput133 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff916#64)).set .x6 (.c 0x100772#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords133, []⟩

shrincs_block signLocal133 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput133

def sgGlobalWords133 : List (Word × Word) :=
  literalWords signLocal133.res.st.mem ++ sgGlobalWords132
def sgGlobal133 : SymState :=
  { signLocal133.res.st with mem := literalMem sgGlobalWords133 }

theorem local_agrees133 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords133 sgGlobalWords132 = true := by decide +kernel

theorem sparse_step133 (s : MachineState) :
    Steps signDecoderImage (sgGlobal132.toState s 0x1030#64)
      128 128 (sgGlobal133.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput133 sgGlobal132 signLocal133.res localInputWords133 sgGlobalWords132
    (literalWords signLocal133.res.st.mem) signLocal133 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees133 s

def localInputWords134 : List (Word × Word) := [(0x100780#64, 0xce#64), (0x100788#64, 0x0#64), (0xfff918#64, 0xf01ce#64)]
def localInput134 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff919#64)).set .x6 (.c 0x100781#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xce#64)).set .x30 (.c 0x7#64), literalMem localInputWords134, []⟩

shrincs_block signLocal134 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput134

def sgGlobalWords134 : List (Word × Word) :=
  literalWords signLocal134.res.st.mem ++ sgGlobalWords133
def sgGlobal134 : SymState :=
  { signLocal134.res.st with mem := literalMem sgGlobalWords134 }

theorem local_agrees134 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords134 sgGlobalWords133 = true := by decide +kernel

theorem sparse_step134 (s : MachineState) :
    Steps signDecoderImage (sgGlobal133.toState s 0x1020#64)
      128 128 (sgGlobal134.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1018#64 128
    localInput134 sgGlobal133 signLocal134.res localInputWords134 sgGlobalWords133
    (literalWords signLocal134.res.st.mem) signLocal134 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees134 s

def localInputWords135 : List (Word × Word) := [(0x100790#64, 0x0#64), (0x100798#64, 0x0#64), (0xfff918#64, 0xf01ce#64)]
def localInput135 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff91c#64)).set .x6 (.c 0x100790#64)).set .x7 (.c 0x101810#64), literalMem localInputWords135, []⟩

shrincs_block signLocal135 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput135

def sgGlobalWords135 : List (Word × Word) :=
  literalWords signLocal135.res.st.mem ++ sgGlobalWords134
def sgGlobal135 : SymState :=
  { signLocal135.res.st with mem := literalMem sgGlobalWords135 }

theorem local_agrees135 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords135 sgGlobalWords134 = true := by decide +kernel

theorem sparse_step135 (s : MachineState) :
    Steps signDecoderImage (sgGlobal134.toState s 0x1018#64)
      128 128 (sgGlobal135.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput135 sgGlobal134 signLocal135.res localInputWords135 sgGlobalWords134
    (literalWords signLocal135.res.st.mem) signLocal135 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees135 s

def localInputWords136 : List (Word × Word) := [(0x100798#64, 0x0#64), (0x1007a0#64, 0x0#64), (0x1007a8#64, 0x0#64), (0xfff918#64, 0xf01ce#64)]
def localInput136 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff91d#64)).set .x6 (.c 0x10079f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords136, []⟩

shrincs_block signLocal136 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput136

def sgGlobalWords136 : List (Word × Word) :=
  literalWords signLocal136.res.st.mem ++ sgGlobalWords135
def sgGlobal136 : SymState :=
  { signLocal136.res.st with mem := literalMem sgGlobalWords136 }

theorem local_agrees136 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords136 sgGlobalWords135 = true := by decide +kernel

theorem sparse_step136 (s : MachineState) :
    Steps signDecoderImage (sgGlobal135.toState s 0x1030#64)
      128 128 (sgGlobal136.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput136 sgGlobal135 signLocal136.res localInputWords136 sgGlobalWords135
    (literalWords signLocal136.res.st.mem) signLocal136 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees136 s

def localInputWords137 : List (Word × Word) := [(0x1007a8#64, 0x0#64), (0x1007b0#64, 0x0#64), (0x1007b8#64, 0x0#64), (0xfff918#64, 0xf01ce#64), (0xfff920#64, 0x42d0070e7a600700#64)]
def localInput137 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff91f#64)).set .x6 (.c 0x1007ae#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords137, []⟩

shrincs_block signLocal137 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput137

def sgGlobalWords137 : List (Word × Word) :=
  literalWords signLocal137.res.st.mem ++ sgGlobalWords136
def sgGlobal137 : SymState :=
  { signLocal137.res.st with mem := literalMem sgGlobalWords137 }

theorem local_agrees137 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords137 sgGlobalWords136 = true := by decide +kernel

theorem sparse_step137 (s : MachineState) :
    Steps signDecoderImage (sgGlobal136.toState s 0x1030#64)
      128 128 (sgGlobal137.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput137 sgGlobal136 signLocal137.res localInputWords137 sgGlobalWords136
    (literalWords signLocal137.res.st.mem) signLocal137 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees137 s

def localInputWords138 : List (Word × Word) := [(0x1007b8#64, 0x0#64), (0x1007c0#64, 0x0#64), (0x1007c8#64, 0x0#64), (0xfff920#64, 0x42d0070e7a600700#64), (0xfff928#64, 0x7ffff071c0f0305#64)]
def localInput138 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff921#64)).set .x6 (.c 0x1007bd#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords138, []⟩

shrincs_block signLocal138 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput138

def sgGlobalWords138 : List (Word × Word) :=
  literalWords signLocal138.res.st.mem ++ sgGlobalWords137
def sgGlobal138 : SymState :=
  { signLocal138.res.st with mem := literalMem sgGlobalWords138 }

theorem local_agrees138 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords138 sgGlobalWords137 = true := by decide +kernel

theorem sparse_step138 (s : MachineState) :
    Steps signDecoderImage (sgGlobal137.toState s 0x1030#64)
      128 128 (sgGlobal138.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput138 sgGlobal137 signLocal138.res localInputWords138 sgGlobalWords137
    (literalWords signLocal138.res.st.mem) signLocal138 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees138 s

def localInputWords139 : List (Word × Word) := [(0x1007c8#64, 0x542d0#64), (0x1007d0#64, 0x0#64), (0x1007d8#64, 0x0#64), (0xfff928#64, 0x7ffff071c0f0305#64)]
def localInput139 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff929#64)).set .x6 (.c 0x1007cb#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords139, []⟩

shrincs_block signLocal139 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput139

def sgGlobalWords139 : List (Word × Word) :=
  literalWords signLocal139.res.st.mem ++ sgGlobalWords138
def sgGlobal139 : SymState :=
  { signLocal139.res.st with mem := literalMem sgGlobalWords139 }

theorem local_agrees139 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords139 sgGlobalWords138 = true := by decide +kernel

theorem sparse_step139 (s : MachineState) :
    Steps signDecoderImage (sgGlobal138.toState s 0x1040#64)
      128 128 (sgGlobal139.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput139 sgGlobal138 signLocal139.res localInputWords139 sgGlobalWords138
    (literalWords signLocal139.res.st.mem) signLocal139 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees139 s

def localInputWords140 : List (Word × Word) := [(0x1007d8#64, 0xff#64), (0x1007e0#64, 0x0#64), (0xfff928#64, 0x7ffff071c0f0305#64), (0xfff930#64, 0xffffffffffdb80fe#64)]
def localInput140 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff92e#64)).set .x6 (.c 0x1007d9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xff#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords140, []⟩

shrincs_block signLocal140 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput140

def sgGlobalWords140 : List (Word × Word) :=
  literalWords signLocal140.res.st.mem ++ sgGlobalWords139
def sgGlobal140 : SymState :=
  { signLocal140.res.st with mem := literalMem sgGlobalWords140 }

theorem local_agrees140 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords140 sgGlobalWords139 = true := by decide +kernel

theorem sparse_step140 (s : MachineState) :
    Steps signDecoderImage (sgGlobal139.toState s 0x1020#64)
      128 128 (sgGlobal140.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput140 sgGlobal139 signLocal140.res localInputWords140 sgGlobalWords139
    (literalWords signLocal140.res.st.mem) signLocal140 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees140 s

def localInputWords141 : List (Word × Word) := [(0x1007e0#64, 0xffffffffdb8000#64), (0x1007e8#64, 0x0#64), (0x1007f0#64, 0x0#64), (0xfff930#64, 0xffffffffffdb80fe#64), (0xfff938#64, 0x80fe6ffe320e1601#64)]
def localInput141 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff937#64)).set .x6 (.c 0x1007e7#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xff#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords141, []⟩

shrincs_block signLocal141 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput141

def sgGlobalWords141 : List (Word × Word) :=
  literalWords signLocal141.res.st.mem ++ sgGlobalWords140
def sgGlobal141 : SymState :=
  { signLocal141.res.st with mem := literalMem sgGlobalWords141 }

theorem local_agrees141 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords141 sgGlobalWords140 = true := by decide +kernel

theorem sparse_step141 (s : MachineState) :
    Steps signDecoderImage (sgGlobal140.toState s 0x1038#64)
      128 128 (sgGlobal141.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput141 sgGlobal140 signLocal141.res localInputWords141 sgGlobalWords140
    (literalWords signLocal141.res.st.mem) signLocal141 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees141 s

def localInputWords142 : List (Word × Word) := [(0x1007f0#64, 0x6ffe3200#64), (0x1007f8#64, 0x0#64), (0x100800#64, 0x0#64), (0xfff938#64, 0x80fe6ffe320e1601#64), (0xfff940#64, 0xa007ffffffffffdb#64)]
def localInput142 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff93e#64)).set .x6 (.c 0x1007f4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords142, []⟩

shrincs_block signLocal142 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput142

def sgGlobalWords142 : List (Word × Word) :=
  literalWords signLocal142.res.st.mem ++ sgGlobalWords141
def sgGlobal142 : SymState :=
  { signLocal142.res.st with mem := literalMem sgGlobalWords142 }

theorem local_agrees142 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords142 sgGlobalWords141 = true := by decide +kernel

theorem sparse_step142 (s : MachineState) :
    Steps signDecoderImage (sgGlobal141.toState s 0x1030#64)
      128 128 (sgGlobal142.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput142 sgGlobal141 signLocal142.res localInputWords142 sgGlobalWords141
    (literalWords signLocal142.res.st.mem) signLocal142 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees142 s

def localInputWords143 : List (Word × Word) := [(0x100800#64, 0xa0#64), (0x100808#64, 0x0#64), (0xfff948#64, 0xdc03014940071e60#64)]
def localInput143 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff948#64)).set .x6 (.c 0x100801#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords143, []⟩

shrincs_block signLocal143 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput143

def sgGlobalWords143 : List (Word × Word) :=
  literalWords signLocal143.res.st.mem ++ sgGlobalWords142
def sgGlobal143 : SymState :=
  { signLocal143.res.st with mem := literalMem sgGlobalWords143 }

theorem local_agrees143 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords143 sgGlobalWords142 = true := by decide +kernel

theorem sparse_step143 (s : MachineState) :
    Steps signDecoderImage (sgGlobal142.toState s 0x1028#64)
      128 128 (sgGlobal143.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput143 sgGlobal142 signLocal143.res localInputWords143 sgGlobalWords142
    (literalWords signLocal143.res.st.mem) signLocal143 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees143 s

def localInputWords144 : List (Word × Word) := [(0x100810#64, 0x0#64), (0x100818#64, 0x0#64), (0xfff948#64, 0xdc03014940071e60#64), (0xfff950#64, 0xb01db6006ff0106#64)]
def localInput144 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff94e#64)).set .x6 (.c 0x100810#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords144, []⟩

shrincs_block signLocal144 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput144

def sgGlobalWords144 : List (Word × Word) :=
  literalWords signLocal144.res.st.mem ++ sgGlobalWords143
def sgGlobal144 : SymState :=
  { signLocal144.res.st with mem := literalMem sgGlobalWords144 }

theorem local_agrees144 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords144 sgGlobalWords143 = true := by decide +kernel

theorem sparse_step144 (s : MachineState) :
    Steps signDecoderImage (sgGlobal143.toState s 0x1038#64)
      128 128 (sgGlobal144.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput144 sgGlobal143 signLocal144.res localInputWords144 sgGlobalWords143
    (literalWords signLocal144.res.st.mem) signLocal144 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees144 s

def localInputWords145 : List (Word × Word) := [(0x100818#64, 0xff#64), (0x100820#64, 0x0#64), (0x100828#64, 0x0#64), (0xfff950#64, 0xb01db6006ff0106#64)]
def localInput145 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff953#64)).set .x6 (.c 0x10081e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords145, []⟩

shrincs_block signLocal145 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput145

def sgGlobalWords145 : List (Word × Word) :=
  literalWords signLocal145.res.st.mem ++ sgGlobalWords144
def sgGlobal145 : SymState :=
  { signLocal145.res.st with mem := literalMem sgGlobalWords145 }

theorem local_agrees145 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords145 sgGlobalWords144 = true := by decide +kernel

theorem sparse_step145 (s : MachineState) :
    Steps signDecoderImage (sgGlobal144.toState s 0x1040#64)
      128 128 (sgGlobal145.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput145 sgGlobal144 signLocal145.res localInputWords145 sgGlobalWords144
    (literalWords signLocal145.res.st.mem) signLocal145 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees145 s

def localInputWords146 : List (Word × Word) := [(0x100828#64, 0xb#64), (0x100830#64, 0x0#64), (0x100838#64, 0x0#64), (0xfff958#64, 0x7db80065ffc320e#64)]
def localInput146 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff958#64)).set .x6 (.c 0x10082c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords146, []⟩

shrincs_block signLocal146 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput146

def sgGlobalWords146 : List (Word × Word) :=
  literalWords signLocal146.res.st.mem ++ sgGlobalWords145
def sgGlobal146 : SymState :=
  { signLocal146.res.st with mem := literalMem sgGlobalWords146 }

theorem local_agrees146 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords146 sgGlobalWords145 = true := by decide +kernel

theorem sparse_step146 (s : MachineState) :
    Steps signDecoderImage (sgGlobal145.toState s 0x1020#64)
      128 128 (sgGlobal146.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput146 sgGlobal145 signLocal146.res localInputWords146 sgGlobalWords145
    (literalWords signLocal146.res.st.mem) signLocal146 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees146 s

def localInputWords147 : List (Word × Word) := [(0x100838#64, 0x8000#64), (0x100840#64, 0x0#64), (0xfff958#64, 0x7db80065ffc320e#64), (0xfff960#64, 0xda0388e0032463a0#64)]
def localInput147 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff95e#64)).set .x6 (.c 0x10083a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x80#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords147, []⟩

shrincs_block signLocal147 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput147

def sgGlobalWords147 : List (Word × Word) :=
  literalWords signLocal147.res.st.mem ++ sgGlobalWords146
def sgGlobal147 : SymState :=
  { signLocal147.res.st with mem := literalMem sgGlobalWords147 }

theorem local_agrees147 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords147 sgGlobalWords146 = true := by decide +kernel

theorem sparse_step147 (s : MachineState) :
    Steps signDecoderImage (sgGlobal146.toState s 0x1020#64)
      128 128 (sgGlobal147.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput147 sgGlobal146 signLocal147.res localInputWords147 sgGlobalWords146
    (literalWords signLocal147.res.st.mem) signLocal147 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees147 s

def localInputWords148 : List (Word × Word) := [(0x100848#64, 0x0#64), (0x100850#64, 0x0#64), (0xfff960#64, 0xda0388e0032463a0#64), (0xfff968#64, 0xa01dba0067f0102#64)]
def localInput148 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff964#64)).set .x6 (.c 0x100848#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords148, []⟩

shrincs_block signLocal148 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput148

def sgGlobalWords148 : List (Word × Word) :=
  literalWords signLocal148.res.st.mem ++ sgGlobalWords147
def sgGlobal148 : SymState :=
  { signLocal148.res.st with mem := literalMem sgGlobalWords148 }

theorem local_agrees148 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords148 sgGlobalWords147 = true := by decide +kernel

theorem sparse_step148 (s : MachineState) :
    Steps signDecoderImage (sgGlobal147.toState s 0x1020#64)
      128 128 (sgGlobal148.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput148 sgGlobal147 signLocal148.res localInputWords148 sgGlobalWords147
    (literalWords signLocal148.res.st.mem) signLocal148 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees148 s

def localInputWords149 : List (Word × Word) := [(0x100850#64, 0x2da#64), (0x100858#64, 0x0#64), (0x100860#64, 0x0#64), (0xfff968#64, 0xa01dba0067f0102#64)]
def localInput149 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff969#64)).set .x6 (.c 0x100857#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords149, []⟩

shrincs_block signLocal149 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput149

def sgGlobalWords149 : List (Word × Word) :=
  literalWords signLocal149.res.st.mem ++ sgGlobalWords148
def sgGlobal149 : SymState :=
  { signLocal149.res.st with mem := literalMem sgGlobalWords149 }

theorem local_agrees149 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords149 sgGlobalWords148 = true := by decide +kernel

theorem sparse_step149 (s : MachineState) :
    Steps signDecoderImage (sgGlobal148.toState s 0x1038#64)
      128 128 (sgGlobal149.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput149 sgGlobal148 signLocal149.res localInputWords149 sgGlobalWords148
    (literalWords signLocal149.res.st.mem) signLocal149 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees149 s

def localInputWords150 : List (Word × Word) := [(0x100860#64, 0xdba000#64), (0x100868#64, 0x0#64), (0x100870#64, 0x0#64), (0xfff968#64, 0xa01dba0067f0102#64), (0xfff970#64, 0x7dbc0064ff8320e#64)]
def localInput150 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff96e#64)).set .x6 (.c 0x100865#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords150, []⟩

shrincs_block signLocal150 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput150

def sgGlobalWords150 : List (Word × Word) :=
  literalWords signLocal150.res.st.mem ++ sgGlobalWords149
def sgGlobal150 : SymState :=
  { signLocal150.res.st with mem := literalMem sgGlobalWords150 }

theorem local_agrees150 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords150 sgGlobalWords149 = true := by decide +kernel

theorem sparse_step150 (s : MachineState) :
    Steps signDecoderImage (sgGlobal149.toState s 0x1040#64)
      128 128 (sgGlobal150.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput150 sgGlobal149 signLocal150.res localInputWords150 sgGlobalWords149
    (literalWords signLocal150.res.st.mem) signLocal150 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees150 s

def localInputWords151 : List (Word × Word) := [(0x100870#64, 0xf83200#64), (0x100878#64, 0x0#64), (0x100880#64, 0x0#64), (0xfff970#64, 0x7dbc0064ff8320e#64), (0xfff978#64, 0x93034b90032838a0#64)]
def localInput151 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff973#64)).set .x6 (.c 0x100873#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xf8#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords151, []⟩

shrincs_block signLocal151 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput151

def sgGlobalWords151 : List (Word × Word) :=
  literalWords signLocal151.res.st.mem ++ sgGlobalWords150
def sgGlobal151 : SymState :=
  { signLocal151.res.st with mem := literalMem sgGlobalWords151 }

theorem local_agrees151 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords151 sgGlobalWords150 = true := by decide +kernel

theorem sparse_step151 (s : MachineState) :
    Steps signDecoderImage (sgGlobal150.toState s 0x1020#64)
      128 128 (sgGlobal151.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput151 sgGlobal150 signLocal151.res localInputWords151 sgGlobalWords150
    (literalWords signLocal151.res.st.mem) signLocal151 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees151 s

def localInputWords152 : List (Word × Word) := [(0x100880#64, 0xa0#64), (0x100888#64, 0x0#64), (0xfff978#64, 0x93034b90032838a0#64)]
def localInput152 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff979#64)).set .x6 (.c 0x100881#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xa0#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords152, []⟩

shrincs_block signLocal152 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput152

def sgGlobalWords152 : List (Word × Word) :=
  literalWords signLocal152.res.st.mem ++ sgGlobalWords151
def sgGlobal152 : SymState :=
  { signLocal152.res.st with mem := literalMem sgGlobalWords152 }

theorem local_agrees152 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords152 sgGlobalWords151 = true := by decide +kernel

theorem sparse_step152 (s : MachineState) :
    Steps signDecoderImage (sgGlobal151.toState s 0x1020#64)
      128 128 (sgGlobal152.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput152 sgGlobal151 signLocal152.res localInputWords152 sgGlobalWords151
    (literalWords signLocal152.res.st.mem) signLocal152 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees152 s

def localInputWords153 : List (Word × Word) := [(0x100890#64, 0x0#64), (0x100898#64, 0x0#64), (0xfff978#64, 0x93034b90032838a0#64), (0xfff980#64, 0x901dbe0063f0101#64)]
def localInput153 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff97e#64)).set .x6 (.c 0x100890#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords153, []⟩

shrincs_block signLocal153 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput153

def sgGlobalWords153 : List (Word × Word) :=
  literalWords signLocal153.res.st.mem ++ sgGlobalWords152
def sgGlobal153 : SymState :=
  { signLocal153.res.st with mem := literalMem sgGlobalWords153 }

theorem local_agrees153 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords153 sgGlobalWords152 = true := by decide +kernel

theorem sparse_step153 (s : MachineState) :
    Steps signDecoderImage (sgGlobal152.toState s 0x1038#64)
      128 128 (sgGlobal153.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput153 sgGlobal152 signLocal153.res localInputWords153 sgGlobalWords152
    (literalWords signLocal153.res.st.mem) signLocal153 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees153 s

def localInputWords154 : List (Word × Word) := [(0x100898#64, 0x3f#64), (0x1008a0#64, 0x0#64), (0x1008a8#64, 0x0#64), (0xfff980#64, 0x901dbe0063f0101#64)]
def localInput154 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff983#64)).set .x6 (.c 0x10089e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords154, []⟩

shrincs_block signLocal154 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput154

def sgGlobalWords154 : List (Word × Word) :=
  literalWords signLocal154.res.st.mem ++ sgGlobalWords153
def sgGlobal154 : SymState :=
  { signLocal154.res.st with mem := literalMem sgGlobalWords154 }

theorem local_agrees154 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords154 sgGlobalWords153 = true := by decide +kernel

theorem sparse_step154 (s : MachineState) :
    Steps signDecoderImage (sgGlobal153.toState s 0x1040#64)
      128 128 (sgGlobal154.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput154 sgGlobal153 signLocal154.res localInputWords154 sgGlobalWords153
    (literalWords signLocal154.res.st.mem) signLocal154 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees154 s

def localInputWords155 : List (Word × Word) := [(0x1008a8#64, 0x9#64), (0x1008b0#64, 0x0#64), (0x1008b8#64, 0x0#64), (0xfff988#64, 0xa007dc043ff0320e#64)]
def localInput155 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff988#64)).set .x6 (.c 0x1008ac#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords155, []⟩

shrincs_block signLocal155 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput155

def sgGlobalWords155 : List (Word × Word) :=
  literalWords signLocal155.res.st.mem ++ sgGlobalWords154
def sgGlobal155 : SymState :=
  { signLocal155.res.st with mem := literalMem sgGlobalWords155 }

theorem local_agrees155 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords155 sgGlobalWords154 = true := by decide +kernel

theorem sparse_step155 (s : MachineState) :
    Steps signDecoderImage (sgGlobal154.toState s 0x1020#64)
      128 128 (sgGlobal155.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1028#64 128
    localInput155 sgGlobal154 signLocal155.res localInputWords155 sgGlobalWords154
    (literalWords signLocal155.res.st.mem) signLocal155 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees155 s

def localInputWords156 : List (Word × Word) := [(0x1008b8#64, 0x0#64), (0x1008c0#64, 0x0#64), (0xfff988#64, 0xa007dc043ff0320e#64), (0xfff990#64, 0xf01d00127022cca#64)]
def localInput156 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff98d#64)).set .x6 (.c 0x1008ba#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords156, []⟩

shrincs_block signLocal156 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput156

def sgGlobalWords156 : List (Word × Word) :=
  literalWords signLocal156.res.st.mem ++ sgGlobalWords155
def sgGlobal156 : SymState :=
  { signLocal156.res.st with mem := literalMem sgGlobalWords156 }

theorem local_agrees156 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords156 sgGlobalWords155 = true := by decide +kernel

theorem sparse_step156 (s : MachineState) :
    Steps signDecoderImage (sgGlobal155.toState s 0x1028#64)
      128 128 (sgGlobal156.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1030#64 128
    localInput156 sgGlobal155 signLocal156.res localInputWords156 sgGlobalWords155
    (literalWords signLocal156.res.st.mem) signLocal156 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees156 s

def localInputWords157 : List (Word × Word) := [(0x1008c8#64, 0x0#64), (0x1008d0#64, 0x0#64), (0xfff990#64, 0xf01d00127022cca#64)]
def localInput157 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff993#64)).set .x6 (.c 0x1008c8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x2#64)).set .x30 (.c 0x8#64), literalMem localInputWords157, []⟩

shrincs_block signLocal157 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput157

def sgGlobalWords157 : List (Word × Word) :=
  literalWords signLocal157.res.st.mem ++ sgGlobalWords156
def sgGlobal157 : SymState :=
  { signLocal157.res.st with mem := literalMem sgGlobalWords157 }

theorem local_agrees157 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords157 sgGlobalWords156 = true := by decide +kernel

theorem sparse_step157 (s : MachineState) :
    Steps signDecoderImage (sgGlobal156.toState s 0x1030#64)
      128 128 (sgGlobal157.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput157 sgGlobal156 signLocal157.res localInputWords157 sgGlobalWords156
    (literalWords signLocal157.res.st.mem) signLocal157 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees157 s

def localInputWords158 : List (Word × Word) := [(0x1008d0#64, 0xd0#64), (0x1008d8#64, 0x0#64), (0x1008e0#64, 0x0#64), (0xfff990#64, 0xf01d00127022cca#64), (0xfff998#64, 0xe0320e0701dc3006#64)]
def localInput158 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff996#64)).set .x6 (.c 0x1008d7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords158, []⟩

shrincs_block signLocal158 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput158

def sgGlobalWords158 : List (Word × Word) :=
  literalWords signLocal158.res.st.mem ++ sgGlobalWords157
def sgGlobal158 : SymState :=
  { signLocal158.res.st with mem := literalMem sgGlobalWords158 }

theorem local_agrees158 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords158 sgGlobalWords157 = true := by decide +kernel

theorem sparse_step158 (s : MachineState) :
    Steps signDecoderImage (sgGlobal157.toState s 0x1030#64)
      128 128 (sgGlobal158.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput158 sgGlobal157 signLocal158.res localInputWords158 sgGlobalWords157
    (literalWords signLocal158.res.st.mem) signLocal158 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees158 s

def localInputWords159 : List (Word × Word) := [(0x1008e0#64, 0xdc3000#64), (0x1008e8#64, 0x0#64), (0x1008f0#64, 0x0#64), (0xfff998#64, 0xe0320e0701dc3006#64), (0xfff9a0#64, 0x2e4aa007dc40062f#64)]
def localInput159 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff99b#64)).set .x6 (.c 0x1008e6#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords159, []⟩

shrincs_block signLocal159 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput159

def sgGlobalWords159 : List (Word × Word) :=
  literalWords signLocal159.res.st.mem ++ sgGlobalWords158
def sgGlobal159 : SymState :=
  { signLocal159.res.st with mem := literalMem sgGlobalWords159 }

theorem local_agrees159 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords159 sgGlobalWords158 = true := by decide +kernel

theorem sparse_step159 (s : MachineState) :
    Steps signDecoderImage (sgGlobal158.toState s 0x1038#64)
      128 128 (sgGlobal159.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput159 sgGlobal158 signLocal159.res localInputWords159 sgGlobalWords158
    (literalWords signLocal159.res.st.mem) signLocal159 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees159 s

theorem sign_sparse_steps_159 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      20480 20480 (sgGlobal159.toState s 0x1038#64) := by
  have previous := sign_sparse_steps_127 s
  have h128 := sparse_step128 s
  have h129 := sparse_step129 s
  have h130 := sparse_step130 s
  have h131 := sparse_step131 s
  have h132 := sparse_step132 s
  have h133 := sparse_step133 s
  have h134 := sparse_step134 s
  have h135 := sparse_step135 s
  have h136 := sparse_step136 s
  have h137 := sparse_step137 s
  have h138 := sparse_step138 s
  have h139 := sparse_step139 s
  have h140 := sparse_step140 s
  have h141 := sparse_step141 s
  have h142 := sparse_step142 s
  have h143 := sparse_step143 s
  have h144 := sparse_step144 s
  have h145 := sparse_step145 s
  have h146 := sparse_step146 s
  have h147 := sparse_step147 s
  have h148 := sparse_step148 s
  have h149 := sparse_step149 s
  have h150 := sparse_step150 s
  have h151 := sparse_step151 s
  have h152 := sparse_step152 s
  have h153 := sparse_step153 s
  have h154 := sparse_step154 s
  have h155 := sparse_step155 s
  have h156 := sparse_step156 s
  have h157 := sparse_step157 s
  have h158 := sparse_step158 s
  have h159 := sparse_step159 s
  exact (previous.trans (h128.trans (h129.trans (h130.trans (h131.trans (h132.trans (h133.trans (h134.trans (h135.trans (h136.trans (h137.trans (h138.trans (h139.trans (h140.trans (h141.trans (h142.trans (h143.trans (h144.trans (h145.trans (h146.trans (h147.trans (h148.trans (h149.trans (h150.trans (h151.trans (h152.trans (h153.trans (h154.trans (h155.trans (h156.trans (h157.trans (h158.trans h159))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
