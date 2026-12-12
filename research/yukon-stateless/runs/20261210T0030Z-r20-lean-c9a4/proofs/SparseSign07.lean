import SparseSign06

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords192 : List (Word × Word) := [(0x100ac0#64, 0x20#64), (0x100ac8#64, 0x0#64), (0xfffa30#64, 0x3c48003212c2007#64)]
def localInput192 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa32#64)).set .x6 (.c 0x100ac1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x20#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords192, []⟩

shrincs_block signLocal192 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput192

def sgGlobalWords192 : List (Word × Word) :=
  literalWords signLocal192.res.st.mem ++ sgGlobalWords191
def sgGlobal192 : SymState :=
  { signLocal192.res.st with mem := literalMem sgGlobalWords192 }

theorem local_agrees192 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords192 sgGlobalWords191 = true := by decide +kernel

theorem sparse_step192 (s : MachineState) :
    Steps signDecoderImage (sgGlobal191.toState s 0x1040#64)
      128 128 (sgGlobal192.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput192 sgGlobal191 signLocal192.res localInputWords192 sgGlobalWords191
    (literalWords signLocal192.res.st.mem) signLocal192 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees192 s

def localInputWords193 : List (Word × Word) := [(0x100ac8#64, 0xc480#64), (0x100ad0#64, 0x0#64), (0x100ad8#64, 0x0#64), (0xfffa30#64, 0x3c48003212c2007#64), (0xfffa38#64, 0x5b440601ff030418#64)]
def localInput193 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa37#64)).set .x6 (.c 0x100acf#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords193, []⟩

shrincs_block signLocal193 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput193

def sgGlobalWords193 : List (Word × Word) :=
  literalWords signLocal193.res.st.mem ++ sgGlobalWords192
def sgGlobal193 : SymState :=
  { signLocal193.res.st with mem := literalMem sgGlobalWords193 }

theorem local_agrees193 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords193 sgGlobalWords192 = true := by decide +kernel

theorem sparse_step193 (s : MachineState) :
    Steps signDecoderImage (sgGlobal192.toState s 0x1030#64)
      128 128 (sgGlobal193.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput193 sgGlobal192 signLocal193.res localInputWords193 sgGlobalWords192
    (literalWords signLocal193.res.st.mem) signLocal193 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees193 s

def localInputWords194 : List (Word × Word) := [(0x100ad8#64, 0x1ff#64), (0x100ae0#64, 0x0#64), (0x100ae8#64, 0x0#64), (0xfffa38#64, 0x5b440601ff030418#64), (0xfffa40#64, 0xfffffff806fe0c01#64)]
def localInput194 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa3d#64)).set .x6 (.c 0x100add#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords194, []⟩

shrincs_block signLocal194 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput194

def sgGlobalWords194 : List (Word × Word) :=
  literalWords signLocal194.res.st.mem ++ sgGlobalWords193
def sgGlobal194 : SymState :=
  { signLocal194.res.st with mem := literalMem sgGlobalWords194 }

theorem local_agrees194 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords194 sgGlobalWords193 = true := by decide +kernel

theorem sparse_step194 (s : MachineState) :
    Steps signDecoderImage (sgGlobal193.toState s 0x1030#64)
      128 128 (sgGlobal194.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput194 sgGlobal193 signLocal194.res localInputWords194 sgGlobalWords193
    (literalWords signLocal194.res.st.mem) signLocal194 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees194 s

def localInputWords195 : List (Word × Word) := [(0x100ae8#64, 0xc#64), (0x100af0#64, 0x0#64), (0x100af8#64, 0x0#64), (0xfffa40#64, 0xfffffff806fe0c01#64), (0xfffa48#64, 0x4120075bc406ffff#64)]
def localInput195 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa42#64)).set .x6 (.c 0x100aec#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords195, []⟩

shrincs_block signLocal195 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput195

def sgGlobalWords195 : List (Word × Word) :=
  literalWords signLocal195.res.st.mem ++ sgGlobalWords194
def sgGlobal195 : SymState :=
  { signLocal195.res.st with mem := literalMem sgGlobalWords195 }

theorem local_agrees195 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords195 sgGlobalWords194 = true := by decide +kernel

theorem sparse_step195 (s : MachineState) :
    Steps signDecoderImage (sgGlobal194.toState s 0x1038#64)
      128 128 (sgGlobal195.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput195 sgGlobal194 signLocal195.res localInputWords195 sgGlobalWords194
    (literalWords signLocal195.res.st.mem) signLocal195 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees195 s

def localInputWords196 : List (Word × Word) := [(0x100af8#64, 0x0#64), (0x100b00#64, 0x0#64), (0xfffa48#64, 0x4120075bc406ffff#64), (0xfffa50#64, 0x70022010330032d#64)]
def localInput196 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa4b#64)).set .x6 (.c 0x100af9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64), literalMem localInputWords196, []⟩

shrincs_block signLocal196 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput196

def sgGlobalWords196 : List (Word × Word) :=
  literalWords signLocal196.res.st.mem ++ sgGlobalWords195
def sgGlobal196 : SymState :=
  { signLocal196.res.st with mem := literalMem sgGlobalWords196 }

theorem local_agrees196 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords196 sgGlobalWords195 = true := by decide +kernel

theorem sparse_step196 (s : MachineState) :
    Steps signDecoderImage (sgGlobal195.toState s 0x1040#64)
      128 128 (sgGlobal196.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput196 sgGlobal195 signLocal196.res localInputWords196 sgGlobalWords195
    (literalWords signLocal196.res.st.mem) signLocal196 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees196 s

def localInputWords197 : List (Word × Word) := [(0x100b00#64, 0x2d4120#64), (0x100b08#64, 0x0#64), (0x100b10#64, 0x0#64), (0xfffa50#64, 0x70022010330032d#64)]
def localInput197 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa51#64)).set .x6 (.c 0x100b07#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords197, []⟩

shrincs_block signLocal197 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput197

def sgGlobalWords197 : List (Word × Word) :=
  literalWords signLocal197.res.st.mem ++ sgGlobalWords196
def sgGlobal197 : SymState :=
  { signLocal197.res.st with mem := literalMem sgGlobalWords197 }

theorem local_agrees197 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords197 sgGlobalWords196 = true := by decide +kernel

theorem sparse_step197 (s : MachineState) :
    Steps signDecoderImage (sgGlobal196.toState s 0x1020#64)
      128 128 (sgGlobal197.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput197 sgGlobal196 signLocal197.res localInputWords197 sgGlobalWords196
    (literalWords signLocal197.res.st.mem) signLocal197 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees197 s

def localInputWords198 : List (Word × Word) := [(0x100b10#64, 0x22#64), (0x100b18#64, 0x0#64), (0x100b20#64, 0x0#64), (0xfffa50#64, 0x70022010330032d#64), (0xfffa58#64, 0x6050203015cc380#64)]
def localInput198 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa56#64)).set .x6 (.c 0x100b15#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords198, []⟩

shrincs_block signLocal198 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput198

def sgGlobalWords198 : List (Word × Word) :=
  literalWords signLocal198.res.st.mem ++ sgGlobalWords197
def sgGlobal198 : SymState :=
  { signLocal198.res.st with mem := literalMem sgGlobalWords198 }

theorem local_agrees198 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords198 sgGlobalWords197 = true := by decide +kernel

theorem sparse_step198 (s : MachineState) :
    Steps signDecoderImage (sgGlobal197.toState s 0x1030#64)
      128 128 (sgGlobal198.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput198 sgGlobal197 signLocal198.res localInputWords198 sgGlobalWords197
    (literalWords signLocal198.res.st.mem) signLocal198 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees198 s

def localInputWords199 : List (Word × Word) := [(0x100b20#64, 0x5cc380#64), (0x100b28#64, 0x0#64), (0x100b30#64, 0x0#64), (0xfffa58#64, 0x6050203015cc380#64)]
def localInput199 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa5b#64)).set .x6 (.c 0x100b24#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords199, []⟩

shrincs_block signLocal199 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput199

def sgGlobalWords199 : List (Word × Word) :=
  literalWords signLocal199.res.st.mem ++ sgGlobalWords198
def sgGlobal199 : SymState :=
  { signLocal199.res.st with mem := literalMem sgGlobalWords199 }

theorem local_agrees199 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords199 sgGlobalWords198 = true := by decide +kernel

theorem sparse_step199 (s : MachineState) :
    Steps signDecoderImage (sgGlobal198.toState s 0x1038#64)
      128 128 (sgGlobal199.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput199 sgGlobal198 signLocal199.res localInputWords199 sgGlobalWords198
    (literalWords signLocal199.res.st.mem) signLocal199 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees199 s

def localInputWords200 : List (Word × Word) := [(0x100b30#64, 0x500#64), (0x100b38#64, 0x0#64), (0x100b40#64, 0x0#64), (0xfffa58#64, 0x6050203015cc380#64), (0xfffa60#64, 0x5cc4#64)]
def localInput200 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa5f#64)).set .x6 (.c 0x100b32#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5#64)).set .x30 (.c 0x6#64), literalMem localInputWords200, []⟩

shrincs_block signLocal200 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput200

def sgGlobalWords200 : List (Word × Word) :=
  literalWords signLocal200.res.st.mem ++ sgGlobalWords199
def sgGlobal200 : SymState :=
  { signLocal200.res.st with mem := literalMem sgGlobalWords200 }

theorem local_agrees200 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords200 sgGlobalWords199 = true := by decide +kernel

theorem sparse_step200 (s : MachineState) :
    Steps signDecoderImage (sgGlobal199.toState s 0x1020#64)
      128 128 (sgGlobal200.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput200 sgGlobal199 signLocal200.res localInputWords200 sgGlobalWords199
    (literalWords signLocal200.res.st.mem) signLocal200 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees200 s

def localInputWords201 : List (Word × Word) := [(0x100b40#64, 0x0#64), (0x100b48#64, 0x0#64), (0xfffa60#64, 0x5cc4#64)]
def localInput201 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa63#64)).set .x6 (.c 0x100b41#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords201, []⟩

shrincs_block signLocal201 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput201

def sgGlobalWords201 : List (Word × Word) :=
  literalWords signLocal201.res.st.mem ++ sgGlobalWords200
def sgGlobal201 : SymState :=
  { signLocal201.res.st with mem := literalMem sgGlobalWords201 }

theorem local_agrees201 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords201 sgGlobalWords200 = true := by decide +kernel

theorem sparse_step201 (s : MachineState) :
    Steps signDecoderImage (sgGlobal200.toState s 0x1038#64)
      128 128 (sgGlobal201.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1010#64 128
    localInput201 sgGlobal200 signLocal201.res localInputWords201 sgGlobalWords200
    (literalWords signLocal201.res.st.mem) signLocal201 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees201 s

def localInputWords202 : List (Word × Word) := [(0x100b50#64, 0x0#64), (0x100b58#64, 0x0#64), (0xfffa60#64, 0x5cc4#64)]
def localInput202 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffa64#64)).set .x6 (.c 0x100b50#64)).set .x7 (.c 0x101810#64), literalMem localInputWords202, []⟩

shrincs_block signLocal202 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput202

def sgGlobalWords202 : List (Word × Word) :=
  literalWords signLocal202.res.st.mem ++ sgGlobalWords201
def sgGlobal202 : SymState :=
  { signLocal202.res.st with mem := literalMem sgGlobalWords202 }

theorem local_agrees202 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords202 sgGlobalWords201 = true := by decide +kernel

theorem sparse_step202 (s : MachineState) :
    Steps signDecoderImage (sgGlobal201.toState s 0x1010#64)
      128 128 (sgGlobal202.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1020#64 128
    localInput202 sgGlobal201 signLocal202.res localInputWords202 sgGlobalWords201
    (literalWords signLocal202.res.st.mem) signLocal202 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees202 s

def localInputWords203 : List (Word × Word) := [(0x100b58#64, 0x0#64), (0x100b60#64, 0x0#64), (0x100b68#64, 0x0#64), (0xfffa60#64, 0x5cc4#64)]
def localInput203 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa66#64)).set .x6 (.c 0x100b5f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords203, []⟩

shrincs_block signLocal203 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput203

def sgGlobalWords203 : List (Word × Word) :=
  literalWords signLocal203.res.st.mem ++ sgGlobalWords202
def sgGlobal203 : SymState :=
  { signLocal203.res.st with mem := literalMem sgGlobalWords203 }

theorem local_agrees203 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords203 sgGlobalWords202 = true := by decide +kernel

theorem sparse_step203 (s : MachineState) :
    Steps signDecoderImage (sgGlobal202.toState s 0x1020#64)
      128 128 (sgGlobal203.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput203 sgGlobal202 signLocal203.res localInputWords203 sgGlobalWords202
    (literalWords signLocal203.res.st.mem) signLocal203 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees203 s

def localInputWords204 : List (Word × Word) := [(0x100b68#64, 0x0#64), (0x100b70#64, 0x0#64), (0x100b78#64, 0x0#64), (0xfffa68#64, 0x0#64)]
def localInput204 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa68#64)).set .x6 (.c 0x100b6e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords204, []⟩

shrincs_block signLocal204 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput204

def sgGlobalWords204 : List (Word × Word) :=
  literalWords signLocal204.res.st.mem ++ sgGlobalWords203
def sgGlobal204 : SymState :=
  { signLocal204.res.st with mem := literalMem sgGlobalWords204 }

theorem local_agrees204 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords204 sgGlobalWords203 = true := by decide +kernel

theorem sparse_step204 (s : MachineState) :
    Steps signDecoderImage (sgGlobal203.toState s 0x1020#64)
      128 128 (sgGlobal204.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput204 sgGlobal203 signLocal204.res localInputWords204 sgGlobalWords203
    (literalWords signLocal204.res.st.mem) signLocal204 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees204 s

def localInputWords205 : List (Word × Word) := [(0x100b78#64, 0x0#64), (0x100b80#64, 0x0#64), (0x100b88#64, 0x0#64), (0xfffa68#64, 0x0#64)]
def localInput205 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa6a#64)).set .x6 (.c 0x100b7d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords205, []⟩

shrincs_block signLocal205 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput205

def sgGlobalWords205 : List (Word × Word) :=
  literalWords signLocal205.res.st.mem ++ sgGlobalWords204
def sgGlobal205 : SymState :=
  { signLocal205.res.st with mem := literalMem sgGlobalWords205 }

theorem local_agrees205 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords205 sgGlobalWords204 = true := by decide +kernel

theorem sparse_step205 (s : MachineState) :
    Steps signDecoderImage (sgGlobal204.toState s 0x1020#64)
      128 128 (sgGlobal205.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput205 sgGlobal204 signLocal205.res localInputWords205 sgGlobalWords204
    (literalWords signLocal205.res.st.mem) signLocal205 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees205 s

def localInputWords206 : List (Word × Word) := [(0x100b88#64, 0x0#64), (0x100b90#64, 0x0#64), (0x100b98#64, 0x0#64), (0xfffa68#64, 0x0#64)]
def localInput206 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa6c#64)).set .x6 (.c 0x100b8c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords206, []⟩

shrincs_block signLocal206 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput206

def sgGlobalWords206 : List (Word × Word) :=
  literalWords signLocal206.res.st.mem ++ sgGlobalWords205
def sgGlobal206 : SymState :=
  { signLocal206.res.st with mem := literalMem sgGlobalWords206 }

theorem local_agrees206 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords206 sgGlobalWords205 = true := by decide +kernel

theorem sparse_step206 (s : MachineState) :
    Steps signDecoderImage (sgGlobal205.toState s 0x1020#64)
      128 128 (sgGlobal206.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput206 sgGlobal205 signLocal206.res localInputWords206 sgGlobalWords205
    (literalWords signLocal206.res.st.mem) signLocal206 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees206 s

def localInputWords207 : List (Word × Word) := [(0x100b98#64, 0x0#64), (0x100ba0#64, 0x0#64), (0x100ba8#64, 0x0#64), (0xfffa68#64, 0x0#64)]
def localInput207 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa6e#64)).set .x6 (.c 0x100b9b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords207, []⟩

shrincs_block signLocal207 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput207

def sgGlobalWords207 : List (Word × Word) :=
  literalWords signLocal207.res.st.mem ++ sgGlobalWords206
def sgGlobal207 : SymState :=
  { signLocal207.res.st with mem := literalMem sgGlobalWords207 }

theorem local_agrees207 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords207 sgGlobalWords206 = true := by decide +kernel

theorem sparse_step207 (s : MachineState) :
    Steps signDecoderImage (sgGlobal206.toState s 0x1020#64)
      128 128 (sgGlobal207.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput207 sgGlobal206 signLocal207.res localInputWords207 sgGlobalWords206
    (literalWords signLocal207.res.st.mem) signLocal207 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees207 s

def localInputWords208 : List (Word × Word) := [(0x100ba8#64, 0x0#64), (0x100bb0#64, 0x0#64), (0x100bb8#64, 0x0#64), (0xfffa70#64, 0x0#64)]
def localInput208 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa70#64)).set .x6 (.c 0x100baa#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords208, []⟩

shrincs_block signLocal208 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput208

def sgGlobalWords208 : List (Word × Word) :=
  literalWords signLocal208.res.st.mem ++ sgGlobalWords207
def sgGlobal208 : SymState :=
  { signLocal208.res.st with mem := literalMem sgGlobalWords208 }

theorem local_agrees208 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords208 sgGlobalWords207 = true := by decide +kernel

theorem sparse_step208 (s : MachineState) :
    Steps signDecoderImage (sgGlobal207.toState s 0x1020#64)
      128 128 (sgGlobal208.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput208 sgGlobal207 signLocal208.res localInputWords208 sgGlobalWords207
    (literalWords signLocal208.res.st.mem) signLocal208 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees208 s

def localInputWords209 : List (Word × Word) := [(0x100bb8#64, 0x0#64), (0x100bc0#64, 0x0#64), (0xfffa70#64, 0x0#64)]
def localInput209 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa72#64)).set .x6 (.c 0x100bb9#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords209, []⟩

shrincs_block signLocal209 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput209

def sgGlobalWords209 : List (Word × Word) :=
  literalWords signLocal209.res.st.mem ++ sgGlobalWords208
def sgGlobal209 : SymState :=
  { signLocal209.res.st with mem := literalMem sgGlobalWords209 }

theorem local_agrees209 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords209 sgGlobalWords208 = true := by decide +kernel

theorem sparse_step209 (s : MachineState) :
    Steps signDecoderImage (sgGlobal208.toState s 0x1020#64)
      128 128 (sgGlobal209.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput209 sgGlobal208 signLocal209.res localInputWords209 sgGlobalWords208
    (literalWords signLocal209.res.st.mem) signLocal209 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees209 s

def localInputWords210 : List (Word × Word) := [(0x100bc8#64, 0x0#64), (0x100bd0#64, 0x0#64), (0xfffa70#64, 0x0#64)]
def localInput210 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa74#64)).set .x6 (.c 0x100bc8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords210, []⟩

shrincs_block signLocal210 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput210

def sgGlobalWords210 : List (Word × Word) :=
  literalWords signLocal210.res.st.mem ++ sgGlobalWords209
def sgGlobal210 : SymState :=
  { signLocal210.res.st with mem := literalMem sgGlobalWords210 }

theorem local_agrees210 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords210 sgGlobalWords209 = true := by decide +kernel

theorem sparse_step210 (s : MachineState) :
    Steps signDecoderImage (sgGlobal209.toState s 0x1020#64)
      128 128 (sgGlobal210.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput210 sgGlobal209 signLocal210.res localInputWords210 sgGlobalWords209
    (literalWords signLocal210.res.st.mem) signLocal210 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees210 s

def localInputWords211 : List (Word × Word) := [(0x100bd8#64, 0x0#64), (0x100be0#64, 0x0#64), (0xfffa70#64, 0x0#64)]
def localInput211 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa75#64)).set .x6 (.c 0x100bd8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords211, []⟩

shrincs_block signLocal211 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput211

def sgGlobalWords211 : List (Word × Word) :=
  literalWords signLocal211.res.st.mem ++ sgGlobalWords210
def sgGlobal211 : SymState :=
  { signLocal211.res.st with mem := literalMem sgGlobalWords211 }

theorem local_agrees211 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords211 sgGlobalWords210 = true := by decide +kernel

theorem sparse_step211 (s : MachineState) :
    Steps signDecoderImage (sgGlobal210.toState s 0x1038#64)
      128 128 (sgGlobal211.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput211 sgGlobal210 signLocal211.res localInputWords211 sgGlobalWords210
    (literalWords signLocal211.res.st.mem) signLocal211 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees211 s

def localInputWords212 : List (Word × Word) := [(0x100be0#64, 0x0#64), (0x100be8#64, 0x0#64), (0x100bf0#64, 0x0#64), (0xfffa70#64, 0x0#64), (0xfffa78#64, 0x0#64)]
def localInput212 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa77#64)).set .x6 (.c 0x100be7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords212, []⟩

shrincs_block signLocal212 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput212

def sgGlobalWords212 : List (Word × Word) :=
  literalWords signLocal212.res.st.mem ++ sgGlobalWords211
def sgGlobal212 : SymState :=
  { signLocal212.res.st with mem := literalMem sgGlobalWords212 }

theorem local_agrees212 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords212 sgGlobalWords211 = true := by decide +kernel

theorem sparse_step212 (s : MachineState) :
    Steps signDecoderImage (sgGlobal211.toState s 0x1038#64)
      128 128 (sgGlobal212.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput212 sgGlobal211 signLocal212.res localInputWords212 sgGlobalWords211
    (literalWords signLocal212.res.st.mem) signLocal212 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees212 s

def localInputWords213 : List (Word × Word) := [(0x100bf0#64, 0x0#64), (0x100bf8#64, 0x0#64), (0x100c00#64, 0x0#64), (0xfffa78#64, 0x0#64)]
def localInput213 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa79#64)).set .x6 (.c 0x100bf6#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords213, []⟩

shrincs_block signLocal213 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput213

def sgGlobalWords213 : List (Word × Word) :=
  literalWords signLocal213.res.st.mem ++ sgGlobalWords212
def sgGlobal213 : SymState :=
  { signLocal213.res.st with mem := literalMem sgGlobalWords213 }

theorem local_agrees213 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords213 sgGlobalWords212 = true := by decide +kernel

theorem sparse_step213 (s : MachineState) :
    Steps signDecoderImage (sgGlobal212.toState s 0x1038#64)
      128 128 (sgGlobal213.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput213 sgGlobal212 signLocal213.res localInputWords213 sgGlobalWords212
    (literalWords signLocal213.res.st.mem) signLocal213 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees213 s

def localInputWords214 : List (Word × Word) := [(0x100c00#64, 0x0#64), (0x100c08#64, 0x0#64), (0x100c10#64, 0x0#64), (0xfffa78#64, 0x0#64)]
def localInput214 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa7b#64)).set .x6 (.c 0x100c05#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords214, []⟩

shrincs_block signLocal214 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput214

def sgGlobalWords214 : List (Word × Word) :=
  literalWords signLocal214.res.st.mem ++ sgGlobalWords213
def sgGlobal214 : SymState :=
  { signLocal214.res.st with mem := literalMem sgGlobalWords214 }

theorem local_agrees214 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords214 sgGlobalWords213 = true := by decide +kernel

theorem sparse_step214 (s : MachineState) :
    Steps signDecoderImage (sgGlobal213.toState s 0x1038#64)
      128 128 (sgGlobal214.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput214 sgGlobal213 signLocal214.res localInputWords214 sgGlobalWords213
    (literalWords signLocal214.res.st.mem) signLocal214 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees214 s

def localInputWords215 : List (Word × Word) := [(0x100c10#64, 0x0#64), (0x100c18#64, 0x0#64), (0x100c20#64, 0x0#64), (0xfffa78#64, 0x0#64)]
def localInput215 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa7d#64)).set .x6 (.c 0x100c14#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords215, []⟩

shrincs_block signLocal215 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput215

def sgGlobalWords215 : List (Word × Word) :=
  literalWords signLocal215.res.st.mem ++ sgGlobalWords214
def sgGlobal215 : SymState :=
  { signLocal215.res.st with mem := literalMem sgGlobalWords215 }

theorem local_agrees215 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords215 sgGlobalWords214 = true := by decide +kernel

theorem sparse_step215 (s : MachineState) :
    Steps signDecoderImage (sgGlobal214.toState s 0x1038#64)
      128 128 (sgGlobal215.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput215 sgGlobal214 signLocal215.res localInputWords215 sgGlobalWords214
    (literalWords signLocal215.res.st.mem) signLocal215 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees215 s

def localInputWords216 : List (Word × Word) := [(0x100c20#64, 0x0#64), (0x100c28#64, 0x0#64), (0x100c30#64, 0x0#64), (0xfffa78#64, 0x0#64), (0xfffa80#64, 0x0#64)]
def localInput216 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa7f#64)).set .x6 (.c 0x100c23#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords216, []⟩

shrincs_block signLocal216 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput216

def sgGlobalWords216 : List (Word × Word) :=
  literalWords signLocal216.res.st.mem ++ sgGlobalWords215
def sgGlobal216 : SymState :=
  { signLocal216.res.st with mem := literalMem sgGlobalWords216 }

theorem local_agrees216 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords216 sgGlobalWords215 = true := by decide +kernel

theorem sparse_step216 (s : MachineState) :
    Steps signDecoderImage (sgGlobal215.toState s 0x1038#64)
      128 128 (sgGlobal216.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput216 sgGlobal215 signLocal216.res localInputWords216 sgGlobalWords215
    (literalWords signLocal216.res.st.mem) signLocal216 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees216 s

def localInputWords217 : List (Word × Word) := [(0x100c30#64, 0x0#64), (0x100c38#64, 0x0#64), (0x100c40#64, 0x0#64), (0xfffa80#64, 0x0#64)]
def localInput217 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa81#64)).set .x6 (.c 0x100c32#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords217, []⟩

shrincs_block signLocal217 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput217

def sgGlobalWords217 : List (Word × Word) :=
  literalWords signLocal217.res.st.mem ++ sgGlobalWords216
def sgGlobal217 : SymState :=
  { signLocal217.res.st with mem := literalMem sgGlobalWords217 }

theorem local_agrees217 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords217 sgGlobalWords216 = true := by decide +kernel

theorem sparse_step217 (s : MachineState) :
    Steps signDecoderImage (sgGlobal216.toState s 0x1038#64)
      128 128 (sgGlobal217.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput217 sgGlobal216 signLocal217.res localInputWords217 sgGlobalWords216
    (literalWords signLocal217.res.st.mem) signLocal217 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees217 s

def localInputWords218 : List (Word × Word) := [(0x100c40#64, 0x0#64), (0x100c48#64, 0x0#64), (0xfffa80#64, 0x0#64)]
def localInput218 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa83#64)).set .x6 (.c 0x100c41#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords218, []⟩

shrincs_block signLocal218 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput218

def sgGlobalWords218 : List (Word × Word) :=
  literalWords signLocal218.res.st.mem ++ sgGlobalWords217
def sgGlobal218 : SymState :=
  { signLocal218.res.st with mem := literalMem sgGlobalWords218 }

theorem local_agrees218 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords218 sgGlobalWords217 = true := by decide +kernel

theorem sparse_step218 (s : MachineState) :
    Steps signDecoderImage (sgGlobal217.toState s 0x1038#64)
      128 128 (sgGlobal218.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1010#64 128
    localInput218 sgGlobal217 signLocal218.res localInputWords218 sgGlobalWords217
    (literalWords signLocal218.res.st.mem) signLocal218 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees218 s

def localInputWords219 : List (Word × Word) := [(0x100c50#64, 0x0#64), (0x100c58#64, 0x0#64), (0xfffa80#64, 0x0#64)]
def localInput219 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffa84#64)).set .x6 (.c 0x100c50#64)).set .x7 (.c 0x101810#64), literalMem localInputWords219, []⟩

shrincs_block signLocal219 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput219

def sgGlobalWords219 : List (Word × Word) :=
  literalWords signLocal219.res.st.mem ++ sgGlobalWords218
def sgGlobal219 : SymState :=
  { signLocal219.res.st with mem := literalMem sgGlobalWords219 }

theorem local_agrees219 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords219 sgGlobalWords218 = true := by decide +kernel

theorem sparse_step219 (s : MachineState) :
    Steps signDecoderImage (sgGlobal218.toState s 0x1010#64)
      128 128 (sgGlobal219.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1020#64 128
    localInput219 sgGlobal218 signLocal219.res localInputWords219 sgGlobalWords218
    (literalWords signLocal219.res.st.mem) signLocal219 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees219 s

def localInputWords220 : List (Word × Word) := [(0x100c58#64, 0x0#64), (0x100c60#64, 0x0#64), (0x100c68#64, 0x0#64), (0xfffa80#64, 0x0#64)]
def localInput220 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa86#64)).set .x6 (.c 0x100c5f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords220, []⟩

shrincs_block signLocal220 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput220

def sgGlobalWords220 : List (Word × Word) :=
  literalWords signLocal220.res.st.mem ++ sgGlobalWords219
def sgGlobal220 : SymState :=
  { signLocal220.res.st with mem := literalMem sgGlobalWords220 }

theorem local_agrees220 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords220 sgGlobalWords219 = true := by decide +kernel

theorem sparse_step220 (s : MachineState) :
    Steps signDecoderImage (sgGlobal219.toState s 0x1020#64)
      128 128 (sgGlobal220.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput220 sgGlobal219 signLocal220.res localInputWords220 sgGlobalWords219
    (literalWords signLocal220.res.st.mem) signLocal220 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees220 s

def localInputWords221 : List (Word × Word) := [(0x100c68#64, 0x0#64), (0x100c70#64, 0x0#64), (0x100c78#64, 0x0#64), (0xfffa88#64, 0x101220120010000#64)]
def localInput221 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa88#64)).set .x6 (.c 0x100c6e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords221, []⟩

shrincs_block signLocal221 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput221

def sgGlobalWords221 : List (Word × Word) :=
  literalWords signLocal221.res.st.mem ++ sgGlobalWords220
def sgGlobal221 : SymState :=
  { signLocal221.res.st with mem := literalMem sgGlobalWords221 }

theorem local_agrees221 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords221 sgGlobalWords220 = true := by decide +kernel

theorem sparse_step221 (s : MachineState) :
    Steps signDecoderImage (sgGlobal220.toState s 0x1020#64)
      128 128 (sgGlobal221.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput221 sgGlobal220 signLocal221.res localInputWords221 sgGlobalWords220
    (literalWords signLocal221.res.st.mem) signLocal221 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees221 s

def localInputWords222 : List (Word × Word) := [(0x100c78#64, 0x0#64), (0x100c80#64, 0x0#64), (0x100c88#64, 0x0#64), (0xfffa88#64, 0x101220120010000#64)]
def localInput222 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa8a#64)).set .x6 (.c 0x100c7d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords222, []⟩

shrincs_block signLocal222 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput222

def sgGlobalWords222 : List (Word × Word) :=
  literalWords signLocal222.res.st.mem ++ sgGlobalWords221
def sgGlobal222 : SymState :=
  { signLocal222.res.st with mem := literalMem sgGlobalWords222 }

theorem local_agrees222 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords222 sgGlobalWords221 = true := by decide +kernel

theorem sparse_step222 (s : MachineState) :
    Steps signDecoderImage (sgGlobal221.toState s 0x1020#64)
      128 128 (sgGlobal222.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput222 sgGlobal221 signLocal222.res localInputWords222 sgGlobalWords221
    (literalWords signLocal222.res.st.mem) signLocal222 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees222 s

def localInputWords223 : List (Word × Word) := [(0x100c88#64, 0x22#64), (0x100c90#64, 0x0#64), (0x100c98#64, 0x0#64), (0xfffa88#64, 0x101220120010000#64), (0xfffa90#64, 0xa007000000000101#64)]
def localInput223 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa8e#64)).set .x6 (.c 0x100c8c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords223, []⟩

shrincs_block signLocal223 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput223

def sgGlobalWords223 : List (Word × Word) :=
  literalWords signLocal223.res.st.mem ++ sgGlobalWords222
def sgGlobal223 : SymState :=
  { signLocal223.res.st with mem := literalMem sgGlobalWords223 }

theorem local_agrees223 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords223 sgGlobalWords222 = true := by decide +kernel

theorem sparse_step223 (s : MachineState) :
    Steps signDecoderImage (sgGlobal222.toState s 0x1038#64)
      128 128 (sgGlobal223.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput223 sgGlobal222 signLocal223.res localInputWords223 sgGlobalWords222
    (literalWords signLocal223.res.st.mem) signLocal223 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees223 s

theorem sign_sparse_steps_223 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      28672 28672 (sgGlobal223.toState s 0x1020#64) := by
  have previous := sign_sparse_steps_191 s
  have h192 := sparse_step192 s
  have h193 := sparse_step193 s
  have h194 := sparse_step194 s
  have h195 := sparse_step195 s
  have h196 := sparse_step196 s
  have h197 := sparse_step197 s
  have h198 := sparse_step198 s
  have h199 := sparse_step199 s
  have h200 := sparse_step200 s
  have h201 := sparse_step201 s
  have h202 := sparse_step202 s
  have h203 := sparse_step203 s
  have h204 := sparse_step204 s
  have h205 := sparse_step205 s
  have h206 := sparse_step206 s
  have h207 := sparse_step207 s
  have h208 := sparse_step208 s
  have h209 := sparse_step209 s
  have h210 := sparse_step210 s
  have h211 := sparse_step211 s
  have h212 := sparse_step212 s
  have h213 := sparse_step213 s
  have h214 := sparse_step214 s
  have h215 := sparse_step215 s
  have h216 := sparse_step216 s
  have h217 := sparse_step217 s
  have h218 := sparse_step218 s
  have h219 := sparse_step219 s
  have h220 := sparse_step220 s
  have h221 := sparse_step221 s
  have h222 := sparse_step222 s
  have h223 := sparse_step223 s
  exact (previous.trans (h192.trans (h193.trans (h194.trans (h195.trans (h196.trans (h197.trans (h198.trans (h199.trans (h200.trans (h201.trans (h202.trans (h203.trans (h204.trans (h205.trans (h206.trans (h207.trans (h208.trans (h209.trans (h210.trans (h211.trans (h212.trans (h213.trans (h214.trans (h215.trans (h216.trans (h217.trans (h218.trans (h219.trans (h220.trans (h221.trans (h222.trans h223))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
