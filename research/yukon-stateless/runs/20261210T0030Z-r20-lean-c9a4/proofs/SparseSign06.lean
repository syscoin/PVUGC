import SparseSign05

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords160 : List (Word × Word) := [(0x1008f0#64, 0x2fe03200#64), (0x1008f8#64, 0x0#64), (0x100900#64, 0x0#64), (0xfff9a0#64, 0x2e4aa007dc40062f#64)]
def localInput160 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9a1#64)).set .x6 (.c 0x1008f4#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x2f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords160, []⟩

shrincs_block signLocal160 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput160

def sgGlobalWords160 : List (Word × Word) :=
  literalWords signLocal160.res.st.mem ++ sgGlobalWords159
def sgGlobal160 : SymState :=
  { signLocal160.res.st with mem := literalMem sgGlobalWords160 }

theorem local_agrees160 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords160 sgGlobalWords159 = true := by decide +kernel

theorem sparse_step160 (s : MachineState) :
    Steps signDecoderImage (sgGlobal159.toState s 0x1038#64)
      128 128 (sgGlobal160.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput160 sgGlobal159 signLocal160.res localInputWords160 sgGlobalWords159
    (literalWords signLocal160.res.st.mem) signLocal160 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees160 s

def localInputWords161 : List (Word × Word) := [(0x100900#64, 0x4aa0#64), (0x100908#64, 0x0#64), (0xfff9a0#64, 0x2e4aa007dc40062f#64), (0xfff9a8#64, 0x40060f01b0012102#64)]
def localInput161 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9a7#64)).set .x6 (.c 0x100902#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x4a#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords161, []⟩

shrincs_block signLocal161 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput161

def sgGlobalWords161 : List (Word × Word) :=
  literalWords signLocal161.res.st.mem ++ sgGlobalWords160
def sgGlobal161 : SymState :=
  { signLocal161.res.st with mem := literalMem sgGlobalWords161 }

theorem local_agrees161 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords161 sgGlobalWords160 = true := by decide +kernel

theorem sparse_step161 (s : MachineState) :
    Steps signDecoderImage (sgGlobal160.toState s 0x1038#64)
      128 128 (sgGlobal161.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput161 sgGlobal160 signLocal161.res localInputWords161 sgGlobalWords160
    (literalWords signLocal161.res.st.mem) signLocal161 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees161 s

def localInputWords162 : List (Word × Word) := [(0x100910#64, 0x0#64), (0x100918#64, 0x0#64), (0xfff9a8#64, 0x40060f01b0012102#64)]
def localInput162 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ab#64)).set .x6 (.c 0x100910#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords162, []⟩

shrincs_block signLocal162 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput162

def sgGlobalWords162 : List (Word × Word) :=
  literalWords signLocal162.res.st.mem ++ sgGlobalWords161
def sgGlobal162 : SymState :=
  { signLocal162.res.st with mem := literalMem sgGlobalWords162 }

theorem local_agrees162 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords162 sgGlobalWords161 = true := by decide +kernel

theorem sparse_step162 (s : MachineState) :
    Steps signDecoderImage (sgGlobal161.toState s 0x1020#64)
      128 128 (sgGlobal162.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput162 sgGlobal161 signLocal162.res localInputWords162 sgGlobalWords161
    (literalWords signLocal162.res.st.mem) signLocal162 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees162 s

def localInputWords163 : List (Word × Word) := [(0x100918#64, 0xf#64), (0x100920#64, 0x0#64), (0x100928#64, 0x0#64), (0xfff9a8#64, 0x40060f01b0012102#64), (0xfff9b0#64, 0x61fc0320e0701dc#64)]
def localInput163 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ae#64)).set .x6 (.c 0x10091f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords163, []⟩

shrincs_block signLocal163 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput163

def sgGlobalWords163 : List (Word × Word) :=
  literalWords signLocal163.res.st.mem ++ sgGlobalWords162
def sgGlobal163 : SymState :=
  { signLocal163.res.st with mem := literalMem sgGlobalWords163 }

theorem local_agrees163 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords163 sgGlobalWords162 = true := by decide +kernel

theorem sparse_step163 (s : MachineState) :
    Steps signDecoderImage (sgGlobal162.toState s 0x1020#64)
      128 128 (sgGlobal163.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput163 sgGlobal162 signLocal163.res localInputWords163 sgGlobalWords162
    (literalWords signLocal163.res.st.mem) signLocal163 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees163 s

def localInputWords164 : List (Word × Word) := [(0x100928#64, 0x7#64), (0x100930#64, 0x0#64), (0x100938#64, 0x0#64), (0xfff9b0#64, 0x61fc0320e0701dc#64), (0xfff9b8#64, 0xb0032ef2a007dc60#64)]
def localInput164 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9b3#64)).set .x6 (.c 0x10092d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords164, []⟩

shrincs_block signLocal164 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput164

def sgGlobalWords164 : List (Word × Word) :=
  literalWords signLocal164.res.st.mem ++ sgGlobalWords163
def sgGlobal164 : SymState :=
  { signLocal164.res.st with mem := literalMem sgGlobalWords164 }

theorem local_agrees164 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords164 sgGlobalWords163 = true := by decide +kernel

theorem sparse_step164 (s : MachineState) :
    Steps signDecoderImage (sgGlobal163.toState s 0x1030#64)
      128 128 (sgGlobal164.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput164 sgGlobal163 signLocal164.res localInputWords164 sgGlobalWords163
    (literalWords signLocal164.res.st.mem) signLocal164 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees164 s

def localInputWords165 : List (Word × Word) := [(0x100938#64, 0xdc6000#64), (0x100940#64, 0x0#64), (0x100948#64, 0x0#64), (0xfff9b8#64, 0xb0032ef2a007dc60#64)]
def localInput165 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ba#64)).set .x6 (.c 0x10093b#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xdc#64)).set .x30 (.c 0x5#64), literalMem localInputWords165, []⟩

shrincs_block signLocal165 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput165

def sgGlobalWords165 : List (Word × Word) :=
  literalWords signLocal165.res.st.mem ++ sgGlobalWords164
def sgGlobal165 : SymState :=
  { signLocal165.res.st with mem := literalMem sgGlobalWords165 }

theorem local_agrees165 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords165 sgGlobalWords164 = true := by decide +kernel

theorem sparse_step165 (s : MachineState) :
    Steps signDecoderImage (sgGlobal164.toState s 0x1020#64)
      128 128 (sgGlobal165.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput165 sgGlobal164 signLocal165.res localInputWords165 sgGlobalWords164
    (literalWords signLocal165.res.st.mem) signLocal165 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees165 s

def localInputWords166 : List (Word × Word) := [(0x100948#64, 0xb0#64), (0x100950#64, 0x0#64), (0xfff9c0#64, 0xdc60060f01a9011f#64)]
def localInput166 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9c0#64)).set .x6 (.c 0x100949#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xb0#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords166, []⟩

shrincs_block signLocal166 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput166

def sgGlobalWords166 : List (Word × Word) :=
  literalWords signLocal166.res.st.mem ++ sgGlobalWords165
def sgGlobal166 : SymState :=
  { signLocal166.res.st with mem := literalMem sgGlobalWords166 }

theorem local_agrees166 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords166 sgGlobalWords165 = true := by decide +kernel

theorem sparse_step166 (s : MachineState) :
    Steps signDecoderImage (sgGlobal165.toState s 0x1020#64)
      128 128 (sgGlobal166.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1010#64 128
    localInput166 sgGlobal165 signLocal166.res localInputWords166 sgGlobalWords165
    (literalWords signLocal166.res.st.mem) signLocal166 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees166 s

def localInputWords167 : List (Word × Word) := [(0x100958#64, 0x0#64), (0x100960#64, 0x0#64), (0xfff9c0#64, 0xdc60060f01a9011f#64)]
def localInput167 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff9c3#64)).set .x6 (.c 0x100958#64)).set .x7 (.c 0x101810#64), literalMem localInputWords167, []⟩

shrincs_block signLocal167 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput167

def sgGlobalWords167 : List (Word × Word) :=
  literalWords signLocal167.res.st.mem ++ sgGlobalWords166
def sgGlobal167 : SymState :=
  { signLocal167.res.st with mem := literalMem sgGlobalWords167 }

theorem local_agrees167 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords167 sgGlobalWords166 = true := by decide +kernel

theorem sparse_step167 (s : MachineState) :
    Steps signDecoderImage (sgGlobal166.toState s 0x1010#64)
      128 128 (sgGlobal167.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1030#64 128
    localInput167 sgGlobal166 signLocal167.res localInputWords167 sgGlobalWords166
    (literalWords signLocal167.res.st.mem) signLocal167 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees167 s

def localInputWords168 : List (Word × Word) := [(0x100960#64, 0xdc6000#64), (0x100968#64, 0x0#64), (0x100970#64, 0x0#64), (0xfff9c8#64, 0xa0060f80320e0701#64)]
def localInput168 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9c8#64)).set .x6 (.c 0x100966#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords168, []⟩

shrincs_block signLocal168 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput168

def sgGlobalWords168 : List (Word × Word) :=
  literalWords signLocal168.res.st.mem ++ sgGlobalWords167
def sgGlobal168 : SymState :=
  { signLocal168.res.st with mem := literalMem sgGlobalWords168 }

theorem local_agrees168 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords168 sgGlobalWords167 = true := by decide +kernel

theorem sparse_step168 (s : MachineState) :
    Steps signDecoderImage (sgGlobal167.toState s 0x1030#64)
      128 128 (sgGlobal168.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput168 sgGlobal167 signLocal168.res localInputWords168 sgGlobalWords167
    (literalWords signLocal168.res.st.mem) signLocal168 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees168 s

def localInputWords169 : List (Word × Word) := [(0x100970#64, 0xf803200#64), (0x100978#64, 0x0#64), (0x100980#64, 0x0#64), (0xfff9c8#64, 0xa0060f80320e0701#64), (0xfff9d0#64, 0x168034d3aa007dc#64)]
def localInput169 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ce#64)).set .x6 (.c 0x100974#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords169, []⟩

shrincs_block signLocal169 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput169

def sgGlobalWords169 : List (Word × Word) :=
  literalWords signLocal169.res.st.mem ++ sgGlobalWords168
def sgGlobal169 : SymState :=
  { signLocal169.res.st with mem := literalMem sgGlobalWords169 }

theorem local_agrees169 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords169 sgGlobalWords168 = true := by decide +kernel

theorem sparse_step169 (s : MachineState) :
    Steps signDecoderImage (sgGlobal168.toState s 0x1030#64)
      128 128 (sgGlobal169.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput169 sgGlobal168 signLocal169.res localInputWords169 sgGlobalWords168
    (literalWords signLocal169.res.st.mem) signLocal169 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees169 s

def localInputWords170 : List (Word × Word) := [(0x100980#64, 0x3aa0#64), (0x100988#64, 0x0#64), (0xfff9d0#64, 0x168034d3aa007dc#64), (0xfff9d8#64, 0x301dd1806000f01#64)]
def localInput170 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9d4#64)).set .x6 (.c 0x100982#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords170, []⟩

shrincs_block signLocal170 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput170

def sgGlobalWords170 : List (Word × Word) :=
  literalWords signLocal170.res.st.mem ++ sgGlobalWords169
def sgGlobal170 : SymState :=
  { signLocal170.res.st with mem := literalMem sgGlobalWords170 }

theorem local_agrees170 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords170 sgGlobalWords169 = true := by decide +kernel

theorem sparse_step170 (s : MachineState) :
    Steps signDecoderImage (sgGlobal169.toState s 0x1028#64)
      128 128 (sgGlobal170.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1030#64 128
    localInput170 sgGlobal169 signLocal170.res localInputWords170 sgGlobalWords169
    (literalWords signLocal170.res.st.mem) signLocal170 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees170 s

def localInputWords171 : List (Word × Word) := [(0x100990#64, 0x0#64), (0x100998#64, 0x0#64), (0xfff9d8#64, 0x301dd1806000f01#64)]
def localInput171 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9da#64)).set .x6 (.c 0x100990#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xf#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords171, []⟩

shrincs_block signLocal171 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput171

def sgGlobalWords171 : List (Word × Word) :=
  literalWords signLocal171.res.st.mem ++ sgGlobalWords170
def sgGlobal171 : SymState :=
  { signLocal171.res.st with mem := literalMem sgGlobalWords171 }

theorem local_agrees171 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords171 sgGlobalWords170 = true := by decide +kernel

theorem sparse_step171 (s : MachineState) :
    Steps signDecoderImage (sgGlobal170.toState s 0x1030#64)
      128 128 (sgGlobal171.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput171 sgGlobal170 signLocal171.res localInputWords171 sgGlobalWords170
    (literalWords signLocal171.res.st.mem) signLocal171 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees171 s

def localInputWords172 : List (Word × Word) := [(0x1009a0#64, 0x0#64), (0x1009a8#64, 0x0#64), (0xfff9d8#64, 0x301dd1806000f01#64)]
def localInput172 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff9db#64)).set .x6 (.c 0x1009a0#64)).set .x7 (.c 0x101810#64), literalMem localInputWords172, []⟩

shrincs_block signLocal172 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput172

def sgGlobalWords172 : List (Word × Word) :=
  literalWords signLocal172.res.st.mem ++ sgGlobalWords171
def sgGlobal172 : SymState :=
  { signLocal172.res.st with mem := literalMem sgGlobalWords172 }

theorem local_agrees172 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords172 sgGlobalWords171 = true := by decide +kernel

theorem sparse_step172 (s : MachineState) :
    Steps signDecoderImage (sgGlobal171.toState s 0x1040#64)
      128 128 (sgGlobal172.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput172 sgGlobal171 signLocal172.res localInputWords172 sgGlobalWords171
    (literalWords signLocal172.res.st.mem) signLocal172 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees172 s

def localInputWords173 : List (Word × Word) := [(0x1009a8#64, 0x3#64), (0x1009b0#64, 0x0#64), (0x1009b8#64, 0x0#64), (0xfff9e0#64, 0x6ffffffffff32fa#64), (0xfff9e8#64, 0xdd20#64)]
def localInput173 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9e0#64)).set .x6 (.c 0x1009ae#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords173, []⟩

shrincs_block signLocal173 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput173

def sgGlobalWords173 : List (Word × Word) :=
  literalWords signLocal173.res.st.mem ++ sgGlobalWords172
def sgGlobal173 : SymState :=
  { signLocal173.res.st with mem := literalMem sgGlobalWords173 }

theorem local_agrees173 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords173 sgGlobalWords172 = true := by decide +kernel

theorem sparse_step173 (s : MachineState) :
    Steps signDecoderImage (sgGlobal172.toState s 0x1020#64)
      128 128 (sgGlobal173.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput173 sgGlobal172 signLocal173.res localInputWords173 sgGlobalWords172
    (literalWords signLocal173.res.st.mem) signLocal173 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees173 s

def localInputWords174 : List (Word × Word) := [(0x1009b8#64, 0xdd2000#64), (0x1009c0#64, 0x0#64), (0x1009c8#64, 0x0#64), (0xfff9e8#64, 0xdd20#64)]
def localInput174 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ea#64)).set .x6 (.c 0x1009bb#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xdd#64)).set .x30 (.c 0x5#64), literalMem localInputWords174, []⟩

shrincs_block signLocal174 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput174

def sgGlobalWords174 : List (Word × Word) :=
  literalWords signLocal174.res.st.mem ++ sgGlobalWords173
def sgGlobal174 : SymState :=
  { signLocal174.res.st with mem := literalMem sgGlobalWords174 }

theorem local_agrees174 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords174 sgGlobalWords173 = true := by decide +kernel

theorem sparse_step174 (s : MachineState) :
    Steps signDecoderImage (sgGlobal173.toState s 0x1020#64)
      128 128 (sgGlobal174.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput174 sgGlobal173 signLocal174.res localInputWords174 sgGlobalWords173
    (literalWords signLocal174.res.st.mem) signLocal174 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees174 s

def localInputWords175 : List (Word × Word) := [(0x1009c8#64, 0x0#64), (0x1009d0#64, 0x0#64), (0x1009d8#64, 0x0#64), (0xfff9e8#64, 0xdd20#64)]
def localInput175 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ec#64)).set .x6 (.c 0x1009ca#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords175, []⟩

shrincs_block signLocal175 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput175

def sgGlobalWords175 : List (Word × Word) :=
  literalWords signLocal175.res.st.mem ++ sgGlobalWords174
def sgGlobal175 : SymState :=
  { signLocal175.res.st with mem := literalMem sgGlobalWords175 }

theorem local_agrees175 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords175 sgGlobalWords174 = true := by decide +kernel

theorem sparse_step175 (s : MachineState) :
    Steps signDecoderImage (sgGlobal174.toState s 0x1020#64)
      128 128 (sgGlobal175.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput175 sgGlobal174 signLocal175.res localInputWords175 sgGlobalWords174
    (literalWords signLocal175.res.st.mem) signLocal175 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees175 s

def localInputWords176 : List (Word × Word) := [(0x1009d8#64, 0x0#64), (0x1009e0#64, 0x0#64), (0xfff9e8#64, 0xdd20#64)]
def localInput176 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9ee#64)).set .x6 (.c 0x1009d9#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords176, []⟩

shrincs_block signLocal176 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput176

def sgGlobalWords176 : List (Word × Word) :=
  literalWords signLocal176.res.st.mem ++ sgGlobalWords175
def sgGlobal176 : SymState :=
  { signLocal176.res.st with mem := literalMem sgGlobalWords176 }

theorem local_agrees176 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords176 sgGlobalWords175 = true := by decide +kernel

theorem sparse_step176 (s : MachineState) :
    Steps signDecoderImage (sgGlobal175.toState s 0x1020#64)
      128 128 (sgGlobal176.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput176 sgGlobal175 signLocal176.res localInputWords176 sgGlobalWords175
    (literalWords signLocal176.res.st.mem) signLocal176 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees176 s

def localInputWords177 : List (Word × Word) := [(0x1009e8#64, 0x0#64), (0x1009f0#64, 0x0#64), (0xfff9f0#64, 0x101220110010000#64)]
def localInput177 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9f0#64)).set .x6 (.c 0x1009e8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords177, []⟩

shrincs_block signLocal177 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput177

def sgGlobalWords177 : List (Word × Word) :=
  literalWords signLocal177.res.st.mem ++ sgGlobalWords176
def sgGlobal177 : SymState :=
  { signLocal177.res.st with mem := literalMem sgGlobalWords177 }

theorem local_agrees177 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords177 sgGlobalWords176 = true := by decide +kernel

theorem sparse_step177 (s : MachineState) :
    Steps signDecoderImage (sgGlobal176.toState s 0x1020#64)
      128 128 (sgGlobal177.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput177 sgGlobal176 signLocal177.res localInputWords177 sgGlobalWords176
    (literalWords signLocal177.res.st.mem) signLocal177 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees177 s

def localInputWords178 : List (Word × Word) := [(0x1009f8#64, 0x0#64), (0x100a00#64, 0x0#64), (0xfff9f0#64, 0x101220110010000#64)]
def localInput178 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9f1#64)).set .x6 (.c 0x1009f8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords178, []⟩

shrincs_block signLocal178 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput178

def sgGlobalWords178 : List (Word × Word) :=
  literalWords signLocal178.res.st.mem ++ sgGlobalWords177
def sgGlobal178 : SymState :=
  { signLocal178.res.st with mem := literalMem sgGlobalWords178 }

theorem local_agrees178 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords178 sgGlobalWords177 = true := by decide +kernel

theorem sparse_step178 (s : MachineState) :
    Steps signDecoderImage (sgGlobal177.toState s 0x1038#64)
      128 128 (sgGlobal178.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput178 sgGlobal177 signLocal178.res localInputWords178 sgGlobalWords177
    (literalWords signLocal178.res.st.mem) signLocal178 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees178 s

def localInputWords179 : List (Word × Word) := [(0x100a00#64, 0x10#64), (0x100a08#64, 0x0#64), (0x100a10#64, 0x0#64), (0xfff9f0#64, 0x101220110010000#64)]
def localInput179 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9f4#64)).set .x6 (.c 0x100a06#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords179, []⟩

shrincs_block signLocal179 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput179

def sgGlobalWords179 : List (Word × Word) :=
  literalWords signLocal179.res.st.mem ++ sgGlobalWords178
def sgGlobal179 : SymState :=
  { signLocal179.res.st with mem := literalMem sgGlobalWords179 }

theorem local_agrees179 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords179 sgGlobalWords178 = true := by decide +kernel

theorem sparse_step179 (s : MachineState) :
    Steps signDecoderImage (sgGlobal178.toState s 0x1030#64)
      128 128 (sgGlobal179.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput179 sgGlobal178 signLocal179.res localInputWords179 sgGlobalWords178
    (literalWords signLocal179.res.st.mem) signLocal179 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees179 s

def localInputWords180 : List (Word × Word) := [(0x100a10#64, 0x1#64), (0x100a18#64, 0x0#64), (0x100a20#64, 0x0#64), (0xfff9f8#64, 0xa007000000000101#64)]
def localInput180 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9f8#64)).set .x6 (.c 0x100a15#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords180, []⟩

shrincs_block signLocal180 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput180

def sgGlobalWords180 : List (Word × Word) :=
  literalWords signLocal180.res.st.mem ++ sgGlobalWords179
def sgGlobal180 : SymState :=
  { signLocal180.res.st with mem := literalMem sgGlobalWords180 }

theorem local_agrees180 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords180 sgGlobalWords179 = true := by decide +kernel

theorem sparse_step180 (s : MachineState) :
    Steps signDecoderImage (sgGlobal179.toState s 0x1040#64)
      128 128 (sgGlobal180.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput180 sgGlobal179 signLocal180.res localInputWords180 sgGlobalWords179
    (literalWords signLocal180.res.st.mem) signLocal180 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees180 s

def localInputWords181 : List (Word × Word) := [(0x100a20#64, 0x0#64), (0x100a28#64, 0x0#64), (0x100a30#64, 0x0#64), (0xfff9f8#64, 0xa007000000000101#64)]
def localInput181 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9fb#64)).set .x6 (.c 0x100a24#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords181, []⟩

shrincs_block signLocal181 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput181

def sgGlobalWords181 : List (Word × Word) :=
  literalWords signLocal181.res.st.mem ++ sgGlobalWords180
def sgGlobal181 : SymState :=
  { signLocal181.res.st with mem := literalMem sgGlobalWords181 }

theorem local_agrees181 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords181 sgGlobalWords180 = true := by decide +kernel

theorem sparse_step181 (s : MachineState) :
    Steps signDecoderImage (sgGlobal180.toState s 0x1038#64)
      128 128 (sgGlobal181.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput181 sgGlobal180 signLocal181.res localInputWords181 sgGlobalWords180
    (literalWords signLocal181.res.st.mem) signLocal181 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees181 s

def localInputWords182 : List (Word × Word) := [(0x100a30#64, 0x0#64), (0x100a38#64, 0x0#64), (0x100a40#64, 0x0#64), (0xfff9f8#64, 0xa007000000000101#64)]
def localInput182 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff9fd#64)).set .x6 (.c 0x100a33#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords182, []⟩

shrincs_block signLocal182 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput182

def sgGlobalWords182 : List (Word × Word) :=
  literalWords signLocal182.res.st.mem ++ sgGlobalWords181
def sgGlobal182 : SymState :=
  { signLocal182.res.st with mem := literalMem sgGlobalWords182 }

theorem local_agrees182 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords182 sgGlobalWords181 = true := by decide +kernel

theorem sparse_step182 (s : MachineState) :
    Steps signDecoderImage (sgGlobal181.toState s 0x1038#64)
      128 128 (sgGlobal182.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput182 sgGlobal181 signLocal182.res localInputWords182 sgGlobalWords181
    (literalWords signLocal182.res.st.mem) signLocal182 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees182 s

def localInputWords183 : List (Word × Word) := [(0x100a40#64, 0xa0#64), (0x100a48#64, 0x0#64), (0xfffa00#64, 0x690304f3b0070f18#64)]
def localInput183 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa00#64)).set .x6 (.c 0x100a41#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords183, []⟩

shrincs_block signLocal183 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput183

def sgGlobalWords183 : List (Word × Word) :=
  literalWords signLocal183.res.st.mem ++ sgGlobalWords182
def sgGlobal183 : SymState :=
  { signLocal183.res.st with mem := literalMem sgGlobalWords183 }

theorem local_agrees183 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords183 sgGlobalWords182 = true := by decide +kernel

theorem sparse_step183 (s : MachineState) :
    Steps signDecoderImage (sgGlobal182.toState s 0x1028#64)
      128 128 (sgGlobal183.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput183 sgGlobal182 signLocal183.res localInputWords183 sgGlobalWords182
    (literalWords signLocal183.res.st.mem) signLocal183 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees183 s

def localInputWords184 : List (Word × Word) := [(0x100a50#64, 0x0#64), (0x100a58#64, 0x0#64), (0xfffa00#64, 0x690304f3b0070f18#64), (0xfffa08#64, 0x9015b7c063f011a#64)]
def localInput184 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa06#64)).set .x6 (.c 0x100a50#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords184, []⟩

shrincs_block signLocal184 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput184

def sgGlobalWords184 : List (Word × Word) :=
  literalWords signLocal184.res.st.mem ++ sgGlobalWords183
def sgGlobal184 : SymState :=
  { signLocal184.res.st with mem := literalMem sgGlobalWords184 }

theorem local_agrees184 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords184 sgGlobalWords183 = true := by decide +kernel

theorem sparse_step184 (s : MachineState) :
    Steps signDecoderImage (sgGlobal183.toState s 0x1038#64)
      128 128 (sgGlobal184.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput184 sgGlobal183 signLocal184.res localInputWords184 sgGlobalWords183
    (literalWords signLocal184.res.st.mem) signLocal184 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees184 s

def localInputWords185 : List (Word × Word) := [(0x100a58#64, 0x3f#64), (0x100a60#64, 0x0#64), (0x100a68#64, 0x0#64), (0xfffa08#64, 0x9015b7c063f011a#64)]
def localInput185 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa0b#64)).set .x6 (.c 0x100a5e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords185, []⟩

shrincs_block signLocal185 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput185

def sgGlobalWords185 : List (Word × Word) :=
  literalWords signLocal185.res.st.mem ++ sgGlobalWords184
def sgGlobal185 : SymState :=
  { signLocal185.res.st with mem := literalMem sgGlobalWords185 }

theorem local_agrees185 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords185 sgGlobalWords184 = true := by decide +kernel

theorem sparse_step185 (s : MachineState) :
    Steps signDecoderImage (sgGlobal184.toState s 0x1040#64)
      128 128 (sgGlobal185.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput185 sgGlobal184 signLocal185.res localInputWords185 sgGlobalWords184
    (literalWords signLocal185.res.st.mem) signLocal185 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees185 s

def localInputWords186 : List (Word × Word) := [(0x100a68#64, 0x9#64), (0x100a70#64, 0x0#64), (0x100a78#64, 0x0#64), (0xfffa10#64, 0x75b7c061ffe060e#64)]
def localInput186 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa10#64)).set .x6 (.c 0x100a6c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords186, []⟩

shrincs_block signLocal186 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput186

def sgGlobalWords186 : List (Word × Word) :=
  literalWords signLocal186.res.st.mem ++ sgGlobalWords185
def sgGlobal186 : SymState :=
  { signLocal186.res.st with mem := literalMem sgGlobalWords186 }

theorem local_agrees186 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords186 sgGlobalWords185 = true := by decide +kernel

theorem sparse_step186 (s : MachineState) :
    Steps signDecoderImage (sgGlobal185.toState s 0x1020#64)
      128 128 (sgGlobal186.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput186 sgGlobal185 signLocal186.res localInputWords186 sgGlobalWords185
    (literalWords signLocal186.res.st.mem) signLocal186 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees186 s

def localInputWords187 : List (Word × Word) := [(0x100a78#64, 0x7c00#64), (0x100a80#64, 0x0#64), (0xfffa10#64, 0x75b7c061ffe060e#64), (0xfffa18#64, 0x3011a30071e7ea0#64)]
def localInput187 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa16#64)).set .x6 (.c 0x100a7a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x7c#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords187, []⟩

shrincs_block signLocal187 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput187

def sgGlobalWords187 : List (Word × Word) :=
  literalWords signLocal187.res.st.mem ++ sgGlobalWords186
def sgGlobal187 : SymState :=
  { signLocal187.res.st with mem := literalMem sgGlobalWords187 }

theorem local_agrees187 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords187 sgGlobalWords186 = true := by decide +kernel

theorem sparse_step187 (s : MachineState) :
    Steps signDecoderImage (sgGlobal186.toState s 0x1020#64)
      128 128 (sgGlobal187.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput187 sgGlobal186 signLocal187.res localInputWords187 sgGlobalWords186
    (literalWords signLocal187.res.st.mem) signLocal187 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees187 s

def localInputWords188 : List (Word × Word) := [(0x100a88#64, 0x0#64), (0x100a90#64, 0x0#64), (0xfffa18#64, 0x3011a30071e7ea0#64), (0xfffa20#64, 0x15b6406ff0105e1#64)]
def localInput188 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa1c#64)).set .x6 (.c 0x100a88#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords188, []⟩

shrincs_block signLocal188 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput188

def sgGlobalWords188 : List (Word × Word) :=
  literalWords signLocal188.res.st.mem ++ sgGlobalWords187
def sgGlobal188 : SymState :=
  { signLocal188.res.st with mem := literalMem sgGlobalWords188 }

theorem local_agrees188 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords188 sgGlobalWords187 = true := by decide +kernel

theorem sparse_step188 (s : MachineState) :
    Steps signDecoderImage (sgGlobal187.toState s 0x1020#64)
      128 128 (sgGlobal188.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput188 sgGlobal187 signLocal188.res localInputWords188 sgGlobalWords187
    (literalWords signLocal188.res.st.mem) signLocal188 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees188 s

def localInputWords189 : List (Word × Word) := [(0x100a90#64, 0x5e1#64), (0x100a98#64, 0x0#64), (0x100aa0#64, 0x0#64), (0xfffa20#64, 0x15b6406ff0105e1#64)]
def localInput189 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa22#64)).set .x6 (.c 0x100a96#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords189, []⟩

shrincs_block signLocal189 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput189

def sgGlobalWords189 : List (Word × Word) :=
  literalWords signLocal189.res.st.mem ++ sgGlobalWords188
def sgGlobal189 : SymState :=
  { signLocal189.res.st with mem := literalMem sgGlobalWords189 }

theorem local_agrees189 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords189 sgGlobalWords188 = true := by decide +kernel

theorem sparse_step189 (s : MachineState) :
    Steps signDecoderImage (sgGlobal188.toState s 0x1030#64)
      128 128 (sgGlobal189.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput189 sgGlobal188 signLocal189.res localInputWords189 sgGlobalWords188
    (literalWords signLocal189.res.st.mem) signLocal189 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees189 s

def localInputWords190 : List (Word × Word) := [(0x100aa0#64, 0x5b6400#64), (0x100aa8#64, 0x0#64), (0x100ab0#64, 0x0#64), (0xfffa20#64, 0x15b6406ff0105e1#64), (0xfffa28#64, 0x5b84060ffc060e0b#64)]
def localInput190 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa27#64)).set .x6 (.c 0x100aa5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords190, []⟩

shrincs_block signLocal190 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput190

def sgGlobalWords190 : List (Word × Word) :=
  literalWords signLocal190.res.st.mem ++ sgGlobalWords189
def sgGlobal190 : SymState :=
  { signLocal190.res.st with mem := literalMem sgGlobalWords190 }

theorem local_agrees190 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords190 sgGlobalWords189 = true := by decide +kernel

theorem sparse_step190 (s : MachineState) :
    Steps signDecoderImage (sgGlobal189.toState s 0x1038#64)
      128 128 (sgGlobal190.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput190 sgGlobal189 signLocal190.res localInputWords190 sgGlobalWords189
    (literalWords signLocal190.res.st.mem) signLocal190 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees190 s

def localInputWords191 : List (Word × Word) := [(0x100ab0#64, 0xfc0600#64), (0x100ab8#64, 0x0#64), (0x100ac0#64, 0x0#64), (0xfffa28#64, 0x5b84060ffc060e0b#64), (0xfffa30#64, 0x3c48003212c2007#64)]
def localInput191 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa2c#64)).set .x6 (.c 0x100ab3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xfc#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords191, []⟩

shrincs_block signLocal191 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput191

def sgGlobalWords191 : List (Word × Word) :=
  literalWords signLocal191.res.st.mem ++ sgGlobalWords190
def sgGlobal191 : SymState :=
  { signLocal191.res.st with mem := literalMem sgGlobalWords191 }

theorem local_agrees191 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords191 sgGlobalWords190 = true := by decide +kernel

theorem sparse_step191 (s : MachineState) :
    Steps signDecoderImage (sgGlobal190.toState s 0x1040#64)
      128 128 (sgGlobal191.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput191 sgGlobal190 signLocal191.res localInputWords191 sgGlobalWords190
    (literalWords signLocal191.res.st.mem) signLocal191 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees191 s

theorem sign_sparse_steps_191 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      24576 24576 (sgGlobal191.toState s 0x1040#64) := by
  have previous := sign_sparse_steps_159 s
  have h160 := sparse_step160 s
  have h161 := sparse_step161 s
  have h162 := sparse_step162 s
  have h163 := sparse_step163 s
  have h164 := sparse_step164 s
  have h165 := sparse_step165 s
  have h166 := sparse_step166 s
  have h167 := sparse_step167 s
  have h168 := sparse_step168 s
  have h169 := sparse_step169 s
  have h170 := sparse_step170 s
  have h171 := sparse_step171 s
  have h172 := sparse_step172 s
  have h173 := sparse_step173 s
  have h174 := sparse_step174 s
  have h175 := sparse_step175 s
  have h176 := sparse_step176 s
  have h177 := sparse_step177 s
  have h178 := sparse_step178 s
  have h179 := sparse_step179 s
  have h180 := sparse_step180 s
  have h181 := sparse_step181 s
  have h182 := sparse_step182 s
  have h183 := sparse_step183 s
  have h184 := sparse_step184 s
  have h185 := sparse_step185 s
  have h186 := sparse_step186 s
  have h187 := sparse_step187 s
  have h188 := sparse_step188 s
  have h189 := sparse_step189 s
  have h190 := sparse_step190 s
  have h191 := sparse_step191 s
  exact (previous.trans (h160.trans (h161.trans (h162.trans (h163.trans (h164.trans (h165.trans (h166.trans (h167.trans (h168.trans (h169.trans (h170.trans (h171.trans (h172.trans (h173.trans (h174.trans (h175.trans (h176.trans (h177.trans (h178.trans (h179.trans (h180.trans (h181.trans (h182.trans (h183.trans (h184.trans (h185.trans (h186.trans (h187.trans (h188.trans (h189.trans (h190.trans h191))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
