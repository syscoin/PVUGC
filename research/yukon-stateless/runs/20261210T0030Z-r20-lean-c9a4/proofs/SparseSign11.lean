import SparseSign10

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords320 : List (Word × Word) := [(0x1011f8#64, 0x1514#64), (0x101200#64, 0x0#64), (0xfffc68#64, 0x16ff161615151515#64), (0xfffc70#64, 0xff18181717171716#64)]
def localInput320 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc68#64)).set .x6 (.c 0x1011fa#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x29 (.c 0x15#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords320, []⟩

shrincs_block signLocal320 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput320

def sgGlobalWords320 : List (Word × Word) :=
  literalWords signLocal320.res.st.mem ++ sgGlobalWords319
def sgGlobal320 : SymState :=
  { signLocal320.res.st with mem := literalMem sgGlobalWords320 }

theorem local_agrees320 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords320 sgGlobalWords319 = true := by decide +kernel

theorem sparse_step320 (s : MachineState) :
    Steps signDecoderImage (sgGlobal319.toState s 0x1038#64)
      128 128 (sgGlobal320.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput320 sgGlobal319 signLocal320.res localInputWords320 sgGlobalWords319
    (literalWords signLocal320.res.st.mem) signLocal320 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees320 s

def localInputWords321 : List (Word × Word) := [(0x101200#64, 0x171717171616#64), (0x101208#64, 0x0#64), (0x101210#64, 0x0#64), (0xfffc70#64, 0xff18181717171716#64), (0xfffc78#64, 0x1a1a191919191818#64), (0xfffc80#64, 0x1b1b1b1a1a1a1aff#64)]
def localInput321 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc75#64)).set .x6 (.c 0x101206#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x17#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords321, []⟩

shrincs_block signLocal321 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput321

def sgGlobalWords321 : List (Word × Word) :=
  literalWords signLocal321.res.st.mem ++ sgGlobalWords320
def sgGlobal321 : SymState :=
  { signLocal321.res.st with mem := literalMem sgGlobalWords321 }

theorem local_agrees321 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords321 sgGlobalWords320 = true := by decide +kernel

theorem sparse_step321 (s : MachineState) :
    Steps signDecoderImage (sgGlobal320.toState s 0x1020#64)
      128 128 (sgGlobal321.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput321 sgGlobal320 signLocal321.res localInputWords321 sgGlobalWords320
    (literalWords signLocal321.res.st.mem) signLocal321 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees321 s

def localInputWords322 : List (Word × Word) := [(0x101210#64, 0x1a1a#64), (0x101218#64, 0x0#64), (0xfffc80#64, 0x1b1b1b1a1a1a1aff#64), (0xfffc88#64, 0x1c1c1c1c1b1bff1b#64), (0xfffc90#64, 0x1e1e1d1d1dff1d1c#64)]
def localInput322 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc83#64)).set .x6 (.c 0x101212#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3f#64)).set .x29 (.c 0x1a#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords322, []⟩

shrincs_block signLocal322 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput322

def sgGlobalWords322 : List (Word × Word) :=
  literalWords signLocal322.res.st.mem ++ sgGlobalWords321
def sgGlobal322 : SymState :=
  { signLocal322.res.st with mem := literalMem sgGlobalWords322 }

theorem local_agrees322 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords322 sgGlobalWords321 = true := by decide +kernel

theorem sparse_step322 (s : MachineState) :
    Steps signDecoderImage (sgGlobal321.toState s 0x1020#64)
      128 128 (sgGlobal322.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput322 sgGlobal321 signLocal322.res localInputWords322 sgGlobalWords321
    (literalWords signLocal322.res.st.mem) signLocal322 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees322 s

def localInputWords323 : List (Word × Word) := [(0x101218#64, 0x1c1c1c1c1b1b#64), (0x101220#64, 0x0#64), (0x101228#64, 0x0#64), (0xfffc90#64, 0x1e1e1d1d1dff1d1c#64), (0xfffc98#64, 0x201f1f1fff1f1e1e#64)]
def localInput323 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc91#64)).set .x6 (.c 0x10121e#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x1c#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords323, []⟩

shrincs_block signLocal323 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput323

def sgGlobalWords323 : List (Word × Word) :=
  literalWords signLocal323.res.st.mem ++ sgGlobalWords322
def sgGlobal323 : SymState :=
  { signLocal323.res.st with mem := literalMem sgGlobalWords323 }

theorem local_agrees323 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords323 sgGlobalWords322 = true := by decide +kernel

theorem sparse_step323 (s : MachineState) :
    Steps signDecoderImage (sgGlobal322.toState s 0x1030#64)
      128 128 (sgGlobal323.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput323 sgGlobal322 signLocal323.res localInputWords323 sgGlobalWords322
    (literalWords signLocal323.res.st.mem) signLocal323 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees323 s

def localInputWords324 : List (Word × Word) := [(0x101228#64, 0x1f1f#64), (0x101230#64, 0x0#64), (0xfffc98#64, 0x201f1f1fff1f1e1e#64), (0xfffca0#64, 0x212121ff20202020#64), (0xfffca8#64, 0x2222ff2222222121#64)]
def localInput324 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc9f#64)).set .x6 (.c 0x10122a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3f#64)).set .x29 (.c 0x1f#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords324, []⟩

shrincs_block signLocal324 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput324

def sgGlobalWords324 : List (Word × Word) :=
  literalWords signLocal324.res.st.mem ++ sgGlobalWords323
def sgGlobal324 : SymState :=
  { signLocal324.res.st with mem := literalMem sgGlobalWords324 }

theorem local_agrees324 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords324 sgGlobalWords323 = true := by decide +kernel

theorem sparse_step324 (s : MachineState) :
    Steps signDecoderImage (sgGlobal323.toState s 0x1030#64)
      128 128 (sgGlobal324.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput324 sgGlobal323 signLocal324.res localInputWords324 sgGlobalWords323
    (literalWords signLocal324.res.st.mem) signLocal324 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees324 s

def localInputWords325 : List (Word × Word) := [(0x101230#64, 0x22222121212121#64), (0x101238#64, 0x0#64), (0x101240#64, 0x0#64), (0xfffca8#64, 0x2222ff2222222121#64), (0xfffcb0#64, 0x24ff242423232323#64), (0xfffcb8#64, 0xff26252525252524#64)]
def localInput325 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcac#64)).set .x6 (.c 0x101237#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x22#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords325, []⟩

shrincs_block signLocal325 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput325

def sgGlobalWords325 : List (Word × Word) :=
  literalWords signLocal325.res.st.mem ++ sgGlobalWords324
def sgGlobal325 : SymState :=
  { signLocal325.res.st with mem := literalMem sgGlobalWords325 }

theorem local_agrees325 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords325 sgGlobalWords324 = true := by decide +kernel

theorem sparse_step325 (s : MachineState) :
    Steps signDecoderImage (sgGlobal324.toState s 0x1040#64)
      128 128 (sgGlobal325.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput325 sgGlobal324 signLocal325.res localInputWords325 sgGlobalWords324
    (literalWords signLocal325.res.st.mem) signLocal325 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees325 s

def localInputWords326 : List (Word × Word) := [(0x101240#64, 0x252424#64), (0x101248#64, 0x0#64), (0xfffcb8#64, 0xff26252525252524#64), (0xfffcc0#64, 0x2727272726262626#64)]
def localInput326 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcba#64)).set .x6 (.c 0x101243#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x29 (.c 0x25#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords326, []⟩

shrincs_block signLocal326 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput326

def sgGlobalWords326 : List (Word × Word) :=
  literalWords signLocal326.res.st.mem ++ sgGlobalWords325
def sgGlobal326 : SymState :=
  { signLocal326.res.st with mem := literalMem sgGlobalWords326 }

theorem local_agrees326 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords326 sgGlobalWords325 = true := by decide +kernel

theorem sparse_step326 (s : MachineState) :
    Steps signDecoderImage (sgGlobal325.toState s 0x1040#64)
      128 128 (sgGlobal326.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1028#64 128
    localInput326 sgGlobal325 signLocal326.res localInputWords326 sgGlobalWords325
    (literalWords signLocal326.res.st.mem) signLocal326 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees326 s

def localInputWords327 : List (Word × Word) := [(0x101248#64, 0x27272726262626#64), (0x101250#64, 0x0#64), (0x101258#64, 0x0#64), (0xfffcc0#64, 0x2727272726262626#64), (0xfffcc8#64, 0x29282828282827ff#64), (0xfffcd0#64, 0x2a2a29292929ff29#64)]
def localInput327 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcc7#64)).set .x6 (.c 0x10124f#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords327, []⟩

shrincs_block signLocal327 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput327

def sgGlobalWords327 : List (Word × Word) :=
  literalWords signLocal327.res.st.mem ++ sgGlobalWords326
def sgGlobal327 : SymState :=
  { signLocal327.res.st with mem := literalMem sgGlobalWords327 }

theorem local_agrees327 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords327 sgGlobalWords326 = true := by decide +kernel

theorem sparse_step327 (s : MachineState) :
    Steps signDecoderImage (sgGlobal326.toState s 0x1028#64)
      128 128 (sgGlobal327.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1028#64 128
    localInput327 sgGlobal326 signLocal327.res localInputWords327 sgGlobalWords326
    (literalWords signLocal327.res.st.mem) signLocal327 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees327 s

def localInputWords328 : List (Word × Word) := [(0x101258#64, 0x292929#64), (0x101260#64, 0x0#64), (0xfffcd0#64, 0x2a2a29292929ff29#64), (0xfffcd8#64, 0x2b2b2b2a2aff2a2a#64), (0xfffce0#64, 0x2c2c2c2cff2b2b2b#64)]
def localInput328 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcd5#64)).set .x6 (.c 0x10125b#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords328, []⟩

shrincs_block signLocal328 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput328

def sgGlobalWords328 : List (Word × Word) :=
  literalWords signLocal328.res.st.mem ++ sgGlobalWords327
def sgGlobal328 : SymState :=
  { signLocal328.res.st with mem := literalMem sgGlobalWords328 }

theorem local_agrees328 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords328 sgGlobalWords327 = true := by decide +kernel

theorem sparse_step328 (s : MachineState) :
    Steps signDecoderImage (sgGlobal327.toState s 0x1028#64)
      128 128 (sgGlobal328.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput328 sgGlobal327 signLocal328.res localInputWords328 sgGlobalWords327
    (literalWords signLocal328.res.st.mem) signLocal328 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees328 s

def localInputWords329 : List (Word × Word) := [(0x101268#64, 0x0#64), (0x101270#64, 0x0#64), (0xfffce0#64, 0x2c2c2c2cff2b2b2b#64), (0xfffce8#64, 0x2d2d2dff2d2c2c2c#64), (0xfffcf0#64, 0x2e2e7f2e2d2d2d2d#64)]
def localInput329 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffce3#64)).set .x6 (.c 0x101268#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x2b#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords329, []⟩

shrincs_block signLocal329 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput329

def sgGlobalWords329 : List (Word × Word) :=
  literalWords signLocal329.res.st.mem ++ sgGlobalWords328
def sgGlobal329 : SymState :=
  { signLocal329.res.st with mem := literalMem sgGlobalWords329 }

theorem local_agrees329 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords329 sgGlobalWords328 = true := by decide +kernel

theorem sparse_step329 (s : MachineState) :
    Steps signDecoderImage (sgGlobal328.toState s 0x1038#64)
      128 128 (sgGlobal329.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput329 sgGlobal328 signLocal329.res localInputWords329 sgGlobalWords328
    (literalWords signLocal329.res.st.mem) signLocal329 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees329 s

def localInputWords330 : List (Word × Word) := [(0x101270#64, 0x2d2d2d2d#64), (0x101278#64, 0x0#64), (0xfffcf0#64, 0x2e2e7f2e2d2d2d2d#64), (0xfffcf8#64, 0x209012e2e2e2e2e#64)]
def localInput330 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcf1#64)).set .x6 (.c 0x101274#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x29 (.c 0x2d#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords330, []⟩

shrincs_block signLocal330 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput330

def sgGlobalWords330 : List (Word × Word) :=
  literalWords signLocal330.res.st.mem ++ sgGlobalWords329
def sgGlobal330 : SymState :=
  { signLocal330.res.st with mem := literalMem sgGlobalWords330 }

theorem local_agrees330 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords330 sgGlobalWords329 = true := by decide +kernel

theorem sparse_step330 (s : MachineState) :
    Steps signDecoderImage (sgGlobal329.toState s 0x1038#64)
      128 128 (sgGlobal330.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1018#64 128
    localInput330 sgGlobal329 signLocal330.res localInputWords330 sgGlobalWords329
    (literalWords signLocal330.res.st.mem) signLocal330 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees330 s

def localInputWords331 : List (Word × Word) := [(0x101280#64, 0x0#64), (0x101288#64, 0x0#64), (0xfffcf8#64, 0x209012e2e2e2e2e#64), (0xfffd00#64, 0xbb03360115010002#64)]
def localInput331 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffcfe#64)).set .x6 (.c 0x101280#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64), literalMem localInputWords331, []⟩

shrincs_block signLocal331 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput331

def sgGlobalWords331 : List (Word × Word) :=
  literalWords signLocal331.res.st.mem ++ sgGlobalWords330
def sgGlobal331 : SymState :=
  { signLocal331.res.st with mem := literalMem sgGlobalWords331 }

theorem local_agrees331 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords331 sgGlobalWords330 = true := by decide +kernel

theorem sparse_step331 (s : MachineState) :
    Steps signDecoderImage (sgGlobal330.toState s 0x1018#64)
      128 128 (sgGlobal331.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1040#64 128
    localInput331 sgGlobal330 signLocal331.res localInputWords331 sgGlobalWords330
    (literalWords signLocal331.res.st.mem) signLocal331 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees331 s

def localInputWords332 : List (Word × Word) := [(0x101288#64, 0x200#64), (0x101290#64, 0x0#64), (0x101298#64, 0x0#64), (0xfffd00#64, 0xbb03360115010002#64)]
def localInput332 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd01#64)).set .x6 (.c 0x10128f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords332, []⟩

shrincs_block signLocal332 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput332

def sgGlobalWords332 : List (Word × Word) :=
  literalWords signLocal332.res.st.mem ++ sgGlobalWords331
def sgGlobal332 : SymState :=
  { signLocal332.res.st with mem := literalMem sgGlobalWords332 }

theorem local_agrees332 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords332 sgGlobalWords331 = true := by decide +kernel

theorem sparse_step332 (s : MachineState) :
    Steps signDecoderImage (sgGlobal331.toState s 0x1040#64)
      128 128 (sgGlobal332.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput332 sgGlobal331 signLocal332.res localInputWords332 sgGlobalWords331
    (literalWords signLocal332.res.st.mem) signLocal332 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees332 s

def localInputWords333 : List (Word × Word) := [(0x101298#64, 0x15#64), (0x1012a0#64, 0x0#64), (0x1012a8#64, 0x0#64), (0xfffd00#64, 0xbb03360115010002#64), (0xfffd08#64, 0x996b307ba490301#64)]
def localInput333 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd04#64)).set .x6 (.c 0x10129e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords333, []⟩

shrincs_block signLocal333 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput333

def sgGlobalWords333 : List (Word × Word) :=
  literalWords signLocal333.res.st.mem ++ sgGlobalWords332
def sgGlobal333 : SymState :=
  { signLocal333.res.st with mem := literalMem sgGlobalWords333 }

theorem local_agrees333 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords333 sgGlobalWords332 = true := by decide +kernel

theorem sparse_step333 (s : MachineState) :
    Steps signDecoderImage (sgGlobal332.toState s 0x1038#64)
      128 128 (sgGlobal333.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput333 sgGlobal332 signLocal333.res localInputWords333 sgGlobalWords332
    (literalWords signLocal333.res.st.mem) signLocal333 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees333 s

def localInputWords334 : List (Word × Word) := [(0x1012a8#64, 0x1bb#64), (0x1012b0#64, 0x0#64), (0x1012b8#64, 0x0#64), (0xfffd08#64, 0x996b307ba490301#64)]
def localInput334 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd09#64)).set .x6 (.c 0x1012ac#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords334, []⟩

shrincs_block signLocal334 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput334

def sgGlobalWords334 : List (Word × Word) :=
  literalWords signLocal334.res.st.mem ++ sgGlobalWords333
def sgGlobal334 : SymState :=
  { signLocal334.res.st with mem := literalMem sgGlobalWords334 }

theorem local_agrees334 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords334 sgGlobalWords333 = true := by decide +kernel

theorem sparse_step334 (s : MachineState) :
    Steps signDecoderImage (sgGlobal333.toState s 0x1040#64)
      128 128 (sgGlobal334.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput334 sgGlobal333 signLocal334.res localInputWords334 sgGlobalWords333
    (literalWords signLocal334.res.st.mem) signLocal334 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees334 s

def localInputWords335 : List (Word × Word) := [(0x1012b8#64, 0x96b3#64), (0x1012c0#64, 0x0#64), (0xfffd08#64, 0x996b307ba490301#64), (0xfffd10#64, 0x65ff01599287961f#64)]
def localInput335 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd0f#64)).set .x6 (.c 0x1012ba#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x96#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords335, []⟩

shrincs_block signLocal335 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput335

def sgGlobalWords335 : List (Word × Word) :=
  literalWords signLocal335.res.st.mem ++ sgGlobalWords334
def sgGlobal335 : SymState :=
  { signLocal335.res.st with mem := literalMem sgGlobalWords335 }

theorem local_agrees335 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords335 sgGlobalWords334 = true := by decide +kernel

theorem sparse_step335 (s : MachineState) :
    Steps signDecoderImage (sgGlobal334.toState s 0x1040#64)
      128 128 (sgGlobal335.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput335 sgGlobal334 signLocal335.res localInputWords335 sgGlobalWords334
    (literalWords signLocal335.res.st.mem) signLocal335 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees335 s

def localInputWords336 : List (Word × Word) := [(0x1012c8#64, 0x0#64), (0x1012d0#64, 0x0#64), (0xfffd10#64, 0x65ff01599287961f#64), (0xfffd18#64, 0x3f432c189765343b#64), (0xfffd20#64, 0x2bffbda4cde88a5d#64)]
def localInput336 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffd16#64)).set .x6 (.c 0x1012c8#64)).set .x7 (.c 0x101810#64), literalMem localInputWords336, []⟩

shrincs_block signLocal336 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput336

def sgGlobalWords336 : List (Word × Word) :=
  literalWords signLocal336.res.st.mem ++ sgGlobalWords335
def sgGlobal336 : SymState :=
  { signLocal336.res.st with mem := literalMem sgGlobalWords336 }

theorem local_agrees336 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords336 sgGlobalWords335 = true := by decide +kernel

theorem sparse_step336 (s : MachineState) :
    Steps signDecoderImage (sgGlobal335.toState s 0x1040#64)
      128 128 (sgGlobal336.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput336 sgGlobal335 signLocal336.res localInputWords336 sgGlobalWords335
    (literalWords signLocal336.res.st.mem) signLocal336 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees336 s

def localInputWords337 : List (Word × Word) := [(0x1012d0#64, 0xcde88a5d#64), (0x1012d8#64, 0x0#64), (0xfffd20#64, 0x2bffbda4cde88a5d#64), (0xfffd28#64, 0x6acc98096c4fff2#64)]
def localInput337 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd24#64)).set .x6 (.c 0x1012d4#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xcd#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords337, []⟩

shrincs_block signLocal337 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput337

def sgGlobalWords337 : List (Word × Word) :=
  literalWords signLocal337.res.st.mem ++ sgGlobalWords336
def sgGlobal337 : SymState :=
  { signLocal337.res.st with mem := literalMem sgGlobalWords337 }

theorem local_agrees337 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords337 sgGlobalWords336 = true := by decide +kernel

theorem sparse_step337 (s : MachineState) :
    Steps signDecoderImage (sgGlobal336.toState s 0x1040#64)
      128 128 (sgGlobal337.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput337 sgGlobal336 signLocal337.res localInputWords337 sgGlobalWords336
    (literalWords signLocal337.res.st.mem) signLocal337 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees337 s

def localInputWords338 : List (Word × Word) := [(0x1012e0#64, 0x0#64), (0x1012e8#64, 0x0#64), (0xfffd30#64, 0x25e00302020280#64)]
def localInput338 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd30#64)).set .x6 (.c 0x1012e0#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x6#64)).set .x30 (.c 0x8#64), literalMem localInputWords338, []⟩

shrincs_block signLocal338 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput338

def sgGlobalWords338 : List (Word × Word) :=
  literalWords signLocal338.res.st.mem ++ sgGlobalWords337
def sgGlobal338 : SymState :=
  { signLocal338.res.st with mem := literalMem sgGlobalWords338 }

theorem local_agrees338 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords338 sgGlobalWords337 = true := by decide +kernel

theorem sparse_step338 (s : MachineState) :
    Steps signDecoderImage (sgGlobal337.toState s 0x1030#64)
      128 128 (sgGlobal338.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput338 sgGlobal337 signLocal338.res localInputWords338 sgGlobalWords337
    (literalWords signLocal338.res.st.mem) signLocal338 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees338 s

def localInputWords339 : List (Word × Word) := [(0x1012e8#64, 0x200#64), (0x1012f0#64, 0x0#64), (0x1012f8#64, 0x0#64), (0xfffd30#64, 0x25e00302020280#64)]
def localInput339 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd34#64)).set .x6 (.c 0x1012ef#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords339, []⟩

shrincs_block signLocal339 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput339

def sgGlobalWords339 : List (Word × Word) :=
  literalWords signLocal339.res.st.mem ++ sgGlobalWords338
def sgGlobal339 : SymState :=
  { signLocal339.res.st with mem := literalMem sgGlobalWords339 }

theorem local_agrees339 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords339 sgGlobalWords338 = true := by decide +kernel

theorem sparse_step339 (s : MachineState) :
    Steps signDecoderImage (sgGlobal338.toState s 0x1020#64)
      128 128 (sgGlobal339.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput339 sgGlobal338 signLocal339.res localInputWords339 sgGlobalWords338
    (literalWords signLocal339.res.st.mem) signLocal339 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees339 s

def localInputWords340 : List (Word × Word) := [(0x1012f8#64, 0x0#64), (0x101300#64, 0x0#64), (0x101308#64, 0x0#64), (0xfffd38#64, 0x1090103e0030a01#64)]
def localInput340 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd38#64)).set .x6 (.c 0x1012fe#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords340, []⟩

shrincs_block signLocal340 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput340

def sgGlobalWords340 : List (Word × Word) :=
  literalWords signLocal340.res.st.mem ++ sgGlobalWords339
def sgGlobal340 : SymState :=
  { signLocal340.res.st with mem := literalMem sgGlobalWords340 }

theorem local_agrees340 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords340 sgGlobalWords339 = true := by decide +kernel

theorem sparse_step340 (s : MachineState) :
    Steps signDecoderImage (sgGlobal339.toState s 0x1038#64)
      128 128 (sgGlobal340.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput340 sgGlobal339 signLocal340.res localInputWords340 sgGlobalWords339
    (literalWords signLocal340.res.st.mem) signLocal340 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees340 s

def localInputWords341 : List (Word × Word) := [(0x101308#64, 0x3e0#64), (0x101310#64, 0x0#64), (0x101318#64, 0x0#64), (0xfffd38#64, 0x1090103e0030a01#64), (0xfffd40#64, 0x2703018f032b0116#64)]
def localInput341 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd3d#64)).set .x6 (.c 0x10130c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords341, []⟩

shrincs_block signLocal341 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput341

def sgGlobalWords341 : List (Word × Word) :=
  literalWords signLocal341.res.st.mem ++ sgGlobalWords340
def sgGlobal341 : SymState :=
  { signLocal341.res.st with mem := literalMem sgGlobalWords341 }

theorem local_agrees341 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords341 sgGlobalWords340 = true := by decide +kernel

theorem sparse_step341 (s : MachineState) :
    Steps signDecoderImage (sgGlobal340.toState s 0x1040#64)
      128 128 (sgGlobal341.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput341 sgGlobal340 signLocal341.res localInputWords341 sgGlobalWords340
    (literalWords signLocal341.res.st.mem) signLocal341 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees341 s

def localInputWords342 : List (Word × Word) := [(0x101318#64, 0x16#64), (0x101320#64, 0x0#64), (0x101328#64, 0x0#64), (0xfffd40#64, 0x2703018f032b0116#64)]
def localInput342 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd41#64)).set .x6 (.c 0x10131a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords342, []⟩

shrincs_block signLocal342 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput342

def sgGlobalWords342 : List (Word × Word) :=
  literalWords signLocal342.res.st.mem ++ sgGlobalWords341
def sgGlobal342 : SymState :=
  { signLocal342.res.st with mem := literalMem sgGlobalWords342 }

theorem local_agrees342 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords342 sgGlobalWords341 = true := by decide +kernel

theorem sparse_step342 (s : MachineState) :
    Steps signDecoderImage (sgGlobal341.toState s 0x1030#64)
      128 128 (sgGlobal342.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput342 sgGlobal341 signLocal342.res localInputWords342 sgGlobalWords341
    (literalWords signLocal342.res.st.mem) signLocal342 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees342 s

def localInputWords343 : List (Word × Word) := [(0x101328#64, 0x8f#64), (0x101330#64, 0x0#64), (0xfffd40#64, 0x2703018f032b0116#64), (0xfffd48#64, 0x690a1f0d7e1d07d8#64)]
def localInput343 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd45#64)).set .x6 (.c 0x101329#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x8f#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords343, []⟩

shrincs_block signLocal343 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput343

def sgGlobalWords343 : List (Word × Word) :=
  literalWords signLocal343.res.st.mem ++ sgGlobalWords342
def sgGlobal343 : SymState :=
  { signLocal343.res.st with mem := literalMem sgGlobalWords343 }

theorem local_agrees343 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords343 sgGlobalWords342 = true := by decide +kernel

theorem sparse_step343 (s : MachineState) :
    Steps signDecoderImage (sgGlobal342.toState s 0x1040#64)
      128 128 (sgGlobal343.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput343 sgGlobal342 signLocal343.res localInputWords343 sgGlobalWords342
    (literalWords signLocal343.res.st.mem) signLocal343 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees343 s

def localInputWords344 : List (Word × Word) := [(0x101338#64, 0x0#64), (0x101340#64, 0x0#64), (0xfffd48#64, 0x690a1f0d7e1d07d8#64), (0xfffd50#64, 0x2dfc2524ff0190fa#64)]
def localInput344 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd49#64)).set .x6 (.c 0x101338#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords344, []⟩

shrincs_block signLocal344 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput344

def sgGlobalWords344 : List (Word × Word) :=
  literalWords signLocal344.res.st.mem ++ sgGlobalWords343
def sgGlobal344 : SymState :=
  { signLocal344.res.st with mem := literalMem sgGlobalWords344 }

theorem local_agrees344 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords344 sgGlobalWords343 = true := by decide +kernel

theorem sparse_step344 (s : MachineState) :
    Steps signDecoderImage (sgGlobal343.toState s 0x1038#64)
      128 128 (sgGlobal344.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput344 sgGlobal343 signLocal344.res localInputWords344 sgGlobalWords343
    (literalWords signLocal344.res.st.mem) signLocal344 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees344 s

def localInputWords345 : List (Word × Word) := [(0x101340#64, 0x190fa690a#64), (0x101348#64, 0x0#64), (0x101350#64, 0x0#64), (0xfffd50#64, 0x2dfc2524ff0190fa#64), (0xfffd58#64, 0x2c8d9b3f6c7a35c0#64)]
def localInput345 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd53#64)).set .x6 (.c 0x101345#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords345, []⟩

shrincs_block signLocal345 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput345

def sgGlobalWords345 : List (Word × Word) :=
  literalWords signLocal345.res.st.mem ++ sgGlobalWords344
def sgGlobal345 : SymState :=
  { signLocal345.res.st with mem := literalMem sgGlobalWords345 }

theorem local_agrees345 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords345 sgGlobalWords344 = true := by decide +kernel

theorem sparse_step345 (s : MachineState) :
    Steps signDecoderImage (sgGlobal344.toState s 0x1038#64)
      128 128 (sgGlobal345.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput345 sgGlobal344 signLocal345.res localInputWords345 sgGlobalWords344
    (literalWords signLocal345.res.st.mem) signLocal345 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees345 s

def localInputWords346 : List (Word × Word) := [(0x101350#64, 0x9b#64), (0x101358#64, 0x0#64), (0xfffd58#64, 0x2c8d9b3f6c7a35c0#64), (0xfffd60#64, 0x2f0b3a95ffa37064#64), (0xfffd68#64, 0xc0030104c87d9c6a#64)]
def localInput346 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd5e#64)).set .x6 (.c 0x101351#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords346, []⟩

shrincs_block signLocal346 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput346

def sgGlobalWords346 : List (Word × Word) :=
  literalWords signLocal346.res.st.mem ++ sgGlobalWords345
def sgGlobal346 : SymState :=
  { signLocal346.res.st with mem := literalMem sgGlobalWords346 }

theorem local_agrees346 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords346 sgGlobalWords345 = true := by decide +kernel

theorem sparse_step346 (s : MachineState) :
    Steps signDecoderImage (sgGlobal345.toState s 0x1028#64)
      128 128 (sgGlobal346.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1020#64 128
    localInput346 sgGlobal345 signLocal346.res localInputWords346 sgGlobalWords345
    (literalWords signLocal346.res.st.mem) signLocal346 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees346 s

def localInputWords347 : List (Word × Word) := [(0x101358#64, 0x9c6a2f0b3a95#64), (0x101360#64, 0x0#64), (0x101368#64, 0x0#64), (0xfffd68#64, 0xc0030104c87d9c6a#64), (0xfffd70#64, 0x209010028800303#64)]
def localInput347 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd6a#64)).set .x6 (.c 0x10135e#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x9c#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords347, []⟩

shrincs_block signLocal347 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput347

def sgGlobalWords347 : List (Word × Word) :=
  literalWords signLocal347.res.st.mem ++ sgGlobalWords346
def sgGlobal347 : SymState :=
  { signLocal347.res.st with mem := literalMem sgGlobalWords347 }

theorem local_agrees347 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords347 sgGlobalWords346 = true := by decide +kernel

theorem sparse_step347 (s : MachineState) :
    Steps signDecoderImage (sgGlobal346.toState s 0x1020#64)
      128 128 (sgGlobal347.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput347 sgGlobal346 signLocal347.res localInputWords347 sgGlobalWords346
    (literalWords signLocal347.res.st.mem) signLocal347 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees347 s

def localInputWords348 : List (Word × Word) := [(0x101368#64, 0x3c0#64), (0x101370#64, 0x0#64), (0x101378#64, 0x0#64), (0xfffd70#64, 0x209010028800303#64)]
def localInput348 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd71#64)).set .x6 (.c 0x10136c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords348, []⟩

shrincs_block signLocal348 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput348

def sgGlobalWords348 : List (Word × Word) :=
  literalWords signLocal348.res.st.mem ++ sgGlobalWords347
def sgGlobal348 : SymState :=
  { signLocal348.res.st with mem := literalMem sgGlobalWords348 }

theorem local_agrees348 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords348 sgGlobalWords347 = true := by decide +kernel

theorem sparse_step348 (s : MachineState) :
    Steps signDecoderImage (sgGlobal347.toState s 0x1040#64)
      128 128 (sgGlobal348.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput348 sgGlobal347 signLocal348.res localInputWords348 sgGlobalWords347
    (literalWords signLocal348.res.st.mem) signLocal348 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees348 s

def localInputWords349 : List (Word × Word) := [(0x101378#64, 0x0#64), (0x101380#64, 0x0#64), (0x101388#64, 0x0#64), (0xfffd70#64, 0x209010028800303#64)]
def localInput349 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd75#64)).set .x6 (.c 0x10137a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords349, []⟩

shrincs_block signLocal349 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput349

def sgGlobalWords349 : List (Word × Word) :=
  literalWords signLocal349.res.st.mem ++ sgGlobalWords348
def sgGlobal349 : SymState :=
  { signLocal349.res.st with mem := literalMem sgGlobalWords349 }

theorem local_agrees349 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords349 sgGlobalWords348 = true := by decide +kernel

theorem sparse_step349 (s : MachineState) :
    Steps signDecoderImage (sgGlobal348.toState s 0x1030#64)
      128 128 (sgGlobal349.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput349 sgGlobal348 signLocal349.res localInputWords349 sgGlobalWords348
    (literalWords signLocal349.res.st.mem) signLocal349 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees349 s

def localInputWords350 : List (Word × Word) := [(0x101388#64, 0x0#64), (0x101390#64, 0x0#64), (0xfffd78#64, 0x336011501130102#64)]
def localInput350 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd78#64)).set .x6 (.c 0x101389#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords350, []⟩

shrincs_block signLocal350 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput350

def sgGlobalWords350 : List (Word × Word) :=
  literalWords signLocal350.res.st.mem ++ sgGlobalWords349
def sgGlobal350 : SymState :=
  { signLocal350.res.st with mem := literalMem sgGlobalWords350 }

theorem local_agrees350 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords350 sgGlobalWords349 = true := by decide +kernel

theorem sparse_step350 (s : MachineState) :
    Steps signDecoderImage (sgGlobal349.toState s 0x1020#64)
      128 128 (sgGlobal350.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1010#64 128
    localInput350 sgGlobal349 signLocal350.res localInputWords350 sgGlobalWords349
    (literalWords signLocal350.res.st.mem) signLocal350 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees350 s

def localInputWords351 : List (Word × Word) := [(0x101398#64, 0x0#64), (0x1013a0#64, 0x0#64), (0xfffd78#64, 0x336011501130102#64)]
def localInput351 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffd7b#64)).set .x6 (.c 0x101398#64)).set .x7 (.c 0x101810#64), literalMem localInputWords351, []⟩

shrincs_block signLocal351 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput351

def sgGlobalWords351 : List (Word × Word) :=
  literalWords signLocal351.res.st.mem ++ sgGlobalWords350
def sgGlobal351 : SymState :=
  { signLocal351.res.st with mem := literalMem sgGlobalWords351 }

theorem local_agrees351 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords351 sgGlobalWords350 = true := by decide +kernel

theorem sparse_step351 (s : MachineState) :
    Steps signDecoderImage (sgGlobal350.toState s 0x1010#64)
      128 128 (sgGlobal351.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1038#64 128
    localInput351 sgGlobal350 signLocal351.res localInputWords351 sgGlobalWords350
    (literalWords signLocal351.res.st.mem) signLocal351 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees351 s

theorem sign_sparse_steps_351 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      45056 45056 (sgGlobal351.toState s 0x1038#64) := by
  have previous := sign_sparse_steps_319 s
  have h320 := sparse_step320 s
  have h321 := sparse_step321 s
  have h322 := sparse_step322 s
  have h323 := sparse_step323 s
  have h324 := sparse_step324 s
  have h325 := sparse_step325 s
  have h326 := sparse_step326 s
  have h327 := sparse_step327 s
  have h328 := sparse_step328 s
  have h329 := sparse_step329 s
  have h330 := sparse_step330 s
  have h331 := sparse_step331 s
  have h332 := sparse_step332 s
  have h333 := sparse_step333 s
  have h334 := sparse_step334 s
  have h335 := sparse_step335 s
  have h336 := sparse_step336 s
  have h337 := sparse_step337 s
  have h338 := sparse_step338 s
  have h339 := sparse_step339 s
  have h340 := sparse_step340 s
  have h341 := sparse_step341 s
  have h342 := sparse_step342 s
  have h343 := sparse_step343 s
  have h344 := sparse_step344 s
  have h345 := sparse_step345 s
  have h346 := sparse_step346 s
  have h347 := sparse_step347 s
  have h348 := sparse_step348 s
  have h349 := sparse_step349 s
  have h350 := sparse_step350 s
  have h351 := sparse_step351 s
  exact (previous.trans (h320.trans (h321.trans (h322.trans (h323.trans (h324.trans (h325.trans (h326.trans (h327.trans (h328.trans (h329.trans (h330.trans (h331.trans (h332.trans (h333.trans (h334.trans (h335.trans (h336.trans (h337.trans (h338.trans (h339.trans (h340.trans (h341.trans (h342.trans (h343.trans (h344.trans (h345.trans (h346.trans (h347.trans (h348.trans (h349.trans (h350.trans h351))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
