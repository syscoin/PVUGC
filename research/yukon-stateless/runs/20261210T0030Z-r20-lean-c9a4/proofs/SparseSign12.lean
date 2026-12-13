import SparseSign11

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords352 : List (Word × Word) := [(0x1013a0#64, 0x36#64), (0x1013a8#64, 0x0#64), (0x1013b0#64, 0x0#64), (0xfffd78#64, 0x336011501130102#64), (0xfffd80#64, 0x214407ba490301bb#64)]
def localInput352 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd7f#64)).set .x6 (.c 0x1013a7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords352, []⟩

shrincs_block signLocal352 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput352

def sgGlobalWords352 : List (Word × Word) :=
  literalWords signLocal352.res.st.mem ++ sgGlobalWords351
def sgGlobal352 : SymState :=
  { signLocal352.res.st with mem := literalMem sgGlobalWords352 }

theorem local_agrees352 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords352 sgGlobalWords351 = true := by decide +kernel

theorem sparse_step352 (s : MachineState) :
    Steps signDecoderImage (sgGlobal351.toState s 0x1038#64)
      128 128 (sgGlobal352.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput352 sgGlobal351 signLocal352.res localInputWords352 sgGlobalWords351
    (literalWords signLocal352.res.st.mem) signLocal352 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees352 s

def localInputWords353 : List (Word × Word) := [(0x1013b0#64, 0xba49#64), (0x1013b8#64, 0x0#64), (0x1013c0#64, 0x0#64), (0xfffd80#64, 0x214407ba490301bb#64), (0xfffd88#64, 0xff01599287961f0e#64)]
def localInput353 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd85#64)).set .x6 (.c 0x1013b5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords353, []⟩

shrincs_block signLocal353 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput353

def sgGlobalWords353 : List (Word × Word) :=
  literalWords signLocal353.res.st.mem ++ sgGlobalWords352
def sgGlobal353 : SymState :=
  { signLocal353.res.st with mem := literalMem sgGlobalWords353 }

theorem local_agrees353 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords353 sgGlobalWords352 = true := by decide +kernel

theorem sparse_step353 (s : MachineState) :
    Steps signDecoderImage (sgGlobal352.toState s 0x1038#64)
      128 128 (sgGlobal353.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput353 sgGlobal352 signLocal353.res localInputWords353 sgGlobalWords352
    (literalWords signLocal353.res.st.mem) signLocal353 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees353 s

def localInputWords354 : List (Word × Word) := [(0x1013c0#64, 0x8796#64), (0x1013c8#64, 0x0#64), (0xfffd88#64, 0xff01599287961f0e#64), (0xfffd90#64, 0x432c189765343b65#64)]
def localInput354 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd8c#64)).set .x6 (.c 0x1013c2#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords354, []⟩

shrincs_block signLocal354 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput354

def sgGlobalWords354 : List (Word × Word) :=
  literalWords signLocal354.res.st.mem ++ sgGlobalWords353
def sgGlobal354 : SymState :=
  { signLocal354.res.st with mem := literalMem sgGlobalWords354 }

theorem local_agrees354 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords354 sgGlobalWords353 = true := by decide +kernel

theorem sparse_step354 (s : MachineState) :
    Steps signDecoderImage (sgGlobal353.toState s 0x1028#64)
      128 128 (sgGlobal354.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1028#64 128
    localInput354 sgGlobal353 signLocal354.res localInputWords354 sgGlobalWords353
    (literalWords signLocal354.res.st.mem) signLocal354 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees354 s

def localInputWords355 : List (Word × Word) := [(0x1013c8#64, 0x2c189765343b65#64), (0x1013d0#64, 0x0#64), (0x1013d8#64, 0x0#64), (0xfffd90#64, 0x432c189765343b65#64), (0xfffd98#64, 0xffbda4cde88a5d3f#64), (0xfffda0#64, 0xacc98096c4fff22b#64)]
def localInput355 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffd97#64)).set .x6 (.c 0x1013cf#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords355, []⟩

shrincs_block signLocal355 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput355

def sgGlobalWords355 : List (Word × Word) :=
  literalWords signLocal355.res.st.mem ++ sgGlobalWords354
def sgGlobal355 : SymState :=
  { signLocal355.res.st with mem := literalMem sgGlobalWords355 }

theorem local_agrees355 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords355 sgGlobalWords354 = true := by decide +kernel

theorem sparse_step355 (s : MachineState) :
    Steps signDecoderImage (sgGlobal354.toState s 0x1028#64)
      128 128 (sgGlobal355.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput355 sgGlobal354 signLocal355.res localInputWords355 sgGlobalWords354
    (literalWords signLocal355.res.st.mem) signLocal355 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees355 s

def localInputWords356 : List (Word × Word) := [(0x1013d8#64, 0xc4fff22b#64), (0x1013e0#64, 0x0#64), (0x1013e8#64, 0x0#64), (0xfffda0#64, 0xacc98096c4fff22b#64), (0xfffda8#64, 0x2b40030202028006#64)]
def localInput356 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffda4#64)).set .x6 (.c 0x1013dc#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x29 (.c 0xc4#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords356, []⟩

shrincs_block signLocal356 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput356

def sgGlobalWords356 : List (Word × Word) :=
  literalWords signLocal356.res.st.mem ++ sgGlobalWords355
def sgGlobal356 : SymState :=
  { signLocal356.res.st with mem := literalMem sgGlobalWords356 }

theorem local_agrees356 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords356 sgGlobalWords355 = true := by decide +kernel

theorem sparse_step356 (s : MachineState) :
    Steps signDecoderImage (sgGlobal355.toState s 0x1038#64)
      128 128 (sgGlobal356.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput356 sgGlobal355 signLocal356.res localInputWords356 sgGlobalWords355
    (literalWords signLocal356.res.st.mem) signLocal356 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees356 s

def localInputWords357 : List (Word × Word) := [(0x1013e8#64, 0x0#64), (0x1013f0#64, 0x0#64), (0xfffda8#64, 0x2b40030202028006#64)]
def localInput357 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdac#64)).set .x6 (.c 0x1013e9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords357, []⟩

shrincs_block signLocal357 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput357

def sgGlobalWords357 : List (Word × Word) :=
  literalWords signLocal357.res.st.mem ++ sgGlobalWords356
def sgGlobal357 : SymState :=
  { signLocal357.res.st with mem := literalMem sgGlobalWords357 }

theorem local_agrees357 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords357 sgGlobalWords356 = true := by decide +kernel

theorem sparse_step357 (s : MachineState) :
    Steps signDecoderImage (sgGlobal356.toState s 0x1020#64)
      128 128 (sgGlobal357.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput357 sgGlobal356 signLocal357.res localInputWords357 sgGlobalWords356
    (literalWords signLocal357.res.st.mem) signLocal357 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees357 s

def localInputWords358 : List (Word × Word) := [(0x1013f8#64, 0x0#64), (0x101400#64, 0x0#64), (0xfffdb0#64, 0x1c01019c03090100#64)]
def localInput358 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffdb0#64)).set .x6 (.c 0x1013f8#64)).set .x7 (.c 0x101810#64), literalMem localInputWords358, []⟩

shrincs_block signLocal358 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput358

def sgGlobalWords358 : List (Word × Word) :=
  literalWords signLocal358.res.st.mem ++ sgGlobalWords357
def sgGlobal358 : SymState :=
  { signLocal358.res.st with mem := literalMem sgGlobalWords358 }

theorem local_agrees358 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords358 sgGlobalWords357 = true := by decide +kernel

theorem sparse_step358 (s : MachineState) :
    Steps signDecoderImage (sgGlobal357.toState s 0x1040#64)
      128 128 (sgGlobal358.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput358 sgGlobal357 signLocal358.res localInputWords358 sgGlobalWords357
    (literalWords signLocal358.res.st.mem) signLocal358 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees358 s

def localInputWords359 : List (Word × Word) := [(0x101400#64, 0x9#64), (0x101408#64, 0x0#64), (0x101410#64, 0x0#64), (0xfffdb0#64, 0x1c01019c03090100#64)]
def localInput359 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdb3#64)).set .x6 (.c 0x101407#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords359, []⟩

shrincs_block signLocal359 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput359

def sgGlobalWords359 : List (Word × Word) :=
  literalWords signLocal359.res.st.mem ++ sgGlobalWords358
def sgGlobal359 : SymState :=
  { signLocal359.res.st with mem := literalMem sgGlobalWords359 }

theorem local_agrees359 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords359 sgGlobalWords358 = true := by decide +kernel

theorem sparse_step359 (s : MachineState) :
    Steps signDecoderImage (sgGlobal358.toState s 0x1038#64)
      128 128 (sgGlobal359.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput359 sgGlobal358 signLocal359.res localInputWords359 sgGlobalWords358
    (literalWords signLocal359.res.st.mem) signLocal359 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees359 s

def localInputWords360 : List (Word × Word) := [(0x101410#64, 0x1c#64), (0x101418#64, 0x0#64), (0x101420#64, 0x0#64), (0xfffdb8#64, 0x3018f032b011601#64)]
def localInput360 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdb8#64)).set .x6 (.c 0x101415#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords360, []⟩

shrincs_block signLocal360 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput360

def sgGlobalWords360 : List (Word × Word) :=
  literalWords signLocal360.res.st.mem ++ sgGlobalWords359
def sgGlobal360 : SymState :=
  { signLocal360.res.st with mem := literalMem sgGlobalWords360 }

theorem local_agrees360 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords360 sgGlobalWords359 = true := by decide +kernel

theorem sparse_step360 (s : MachineState) :
    Steps signDecoderImage (sgGlobal359.toState s 0x1040#64)
      128 128 (sgGlobal360.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput360 sgGlobal359 signLocal360.res localInputWords360 sgGlobalWords359
    (literalWords signLocal360.res.st.mem) signLocal360 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees360 s

def localInputWords361 : List (Word × Word) := [(0x101420#64, 0x2b#64), (0x101428#64, 0x0#64), (0x101430#64, 0x0#64), (0xfffdb8#64, 0x3018f032b011601#64), (0xfffdc0#64, 0xa1f13f1e507d827#64)]
def localInput361 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdbc#64)).set .x6 (.c 0x101423#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords361, []⟩

shrincs_block signLocal361 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput361

def sgGlobalWords361 : List (Word × Word) :=
  literalWords signLocal361.res.st.mem ++ sgGlobalWords360
def sgGlobal361 : SymState :=
  { signLocal361.res.st with mem := literalMem sgGlobalWords361 }

theorem local_agrees361 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords361 sgGlobalWords360 = true := by decide +kernel

theorem sparse_step361 (s : MachineState) :
    Steps signDecoderImage (sgGlobal360.toState s 0x1030#64)
      128 128 (sgGlobal361.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput361 sgGlobal360 signLocal361.res localInputWords361 sgGlobalWords360
    (literalWords signLocal361.res.st.mem) signLocal361 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees361 s

def localInputWords362 : List (Word × Word) := [(0x101430#64, 0x27#64), (0x101438#64, 0x0#64), (0xfffdc0#64, 0xa1f13f1e507d827#64)]
def localInput362 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdc2#64)).set .x6 (.c 0x101431#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xd8#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords362, []⟩

shrincs_block signLocal362 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput362

def sgGlobalWords362 : List (Word × Word) :=
  literalWords signLocal362.res.st.mem ++ sgGlobalWords361
def sgGlobal362 : SymState :=
  { signLocal362.res.st with mem := literalMem sgGlobalWords362 }

theorem local_agrees362 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords362 sgGlobalWords361 = true := by decide +kernel

theorem sparse_step362 (s : MachineState) :
    Steps signDecoderImage (sgGlobal361.toState s 0x1030#64)
      128 128 (sgGlobal362.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1010#64 128
    localInput362 sgGlobal361 signLocal362.res localInputWords362 sgGlobalWords361
    (literalWords signLocal362.res.st.mem) signLocal362 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees362 s

def localInputWords363 : List (Word × Word) := [(0x101440#64, 0x0#64), (0x101448#64, 0x0#64), (0xfffdc0#64, 0xa1f13f1e507d827#64), (0xfffdc8#64, 0xfc2524ff0190fa69#64), (0xfffdd0#64, 0x8d9b3f6c7a35c02d#64)]
def localInput363 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffdc6#64)).set .x6 (.c 0x101440#64)).set .x7 (.c 0x101810#64), literalMem localInputWords363, []⟩

shrincs_block signLocal363 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput363

def sgGlobalWords363 : List (Word × Word) :=
  literalWords signLocal363.res.st.mem ++ sgGlobalWords362
def sgGlobal363 : SymState :=
  { signLocal363.res.st with mem := literalMem sgGlobalWords363 }

theorem local_agrees363 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords363 sgGlobalWords362 = true := by decide +kernel

theorem sparse_step363 (s : MachineState) :
    Steps signDecoderImage (sgGlobal362.toState s 0x1010#64)
      128 128 (sgGlobal363.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1038#64 128
    localInput363 sgGlobal362 signLocal363.res localInputWords363 sgGlobalWords362
    (literalWords signLocal363.res.st.mem) signLocal363 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees363 s

def localInputWords364 : List (Word × Word) := [(0x101448#64, 0xc02dfc2524#64), (0x101450#64, 0x0#64), (0x101458#64, 0x0#64), (0xfffdd0#64, 0x8d9b3f6c7a35c02d#64), (0xfffdd8#64, 0xb3a95ffa370642c#64)]
def localInput364 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdd2#64)).set .x6 (.c 0x10144d#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0xc0#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords364, []⟩

shrincs_block signLocal364 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput364

def sgGlobalWords364 : List (Word × Word) :=
  literalWords signLocal364.res.st.mem ++ sgGlobalWords363
def sgGlobal364 : SymState :=
  { signLocal364.res.st with mem := literalMem sgGlobalWords364 }

theorem local_agrees364 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords364 sgGlobalWords363 = true := by decide +kernel

theorem sparse_step364 (s : MachineState) :
    Steps signDecoderImage (sgGlobal363.toState s 0x1038#64)
      128 128 (sgGlobal364.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput364 sgGlobal363 signLocal364.res localInputWords364 sgGlobalWords363
    (literalWords signLocal364.res.st.mem) signLocal364 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees364 s

def localInputWords365 : List (Word × Word) := [(0x101458#64, 0x95#64), (0x101460#64, 0x0#64), (0xfffdd8#64, 0xb3a95ffa370642c#64), (0xfffde0#64, 0x30104c87d9c6a2f#64)]
def localInput365 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdde#64)).set .x6 (.c 0x101459#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x29 (.c 0x95#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords365, []⟩

shrincs_block signLocal365 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput365

def sgGlobalWords365 : List (Word × Word) :=
  literalWords signLocal365.res.st.mem ++ sgGlobalWords364
def sgGlobal365 : SymState :=
  { signLocal365.res.st with mem := literalMem sgGlobalWords365 }

theorem local_agrees365 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords365 sgGlobalWords364 = true := by decide +kernel

theorem sparse_step365 (s : MachineState) :
    Steps signDecoderImage (sgGlobal364.toState s 0x1020#64)
      128 128 (sgGlobal365.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput365 sgGlobal364 signLocal365.res localInputWords365 sgGlobalWords364
    (literalWords signLocal365.res.st.mem) signLocal365 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees365 s

def localInputWords366 : List (Word × Word) := [(0x101460#64, 0x10000#64), (0x101468#64, 0x0#64), (0x101470#64, 0x0#64), (0xfffde0#64, 0x30104c87d9c6a2f#64), (0xfffde8#64, 0x157f002de0030138#64)]
def localInput366 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffde7#64)).set .x6 (.c 0x101467#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords366, []⟩

shrincs_block signLocal366 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput366

def sgGlobalWords366 : List (Word × Word) :=
  literalWords signLocal366.res.st.mem ++ sgGlobalWords365
def sgGlobal366 : SymState :=
  { signLocal366.res.st with mem := literalMem sgGlobalWords366 }

theorem local_agrees366 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords366 sgGlobalWords365 = true := by decide +kernel

theorem sparse_step366 (s : MachineState) :
    Steps signDecoderImage (sgGlobal365.toState s 0x1038#64)
      128 128 (sgGlobal366.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput366 sgGlobal365 signLocal366.res localInputWords366 sgGlobalWords365
    (literalWords signLocal366.res.st.mem) signLocal366 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees366 s

def localInputWords367 : List (Word × Word) := [(0x101470#64, 0x2de0#64), (0x101478#64, 0x0#64), (0x101480#64, 0x0#64), (0xfffde8#64, 0x157f002de0030138#64), (0xfffdf0#64, 0x85ff03ffffeab457#64)]
def localInput367 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffded#64)).set .x6 (.c 0x101475#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords367, []⟩

shrincs_block signLocal367 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput367

def sgGlobalWords367 : List (Word × Word) :=
  literalWords signLocal367.res.st.mem ++ sgGlobalWords366
def sgGlobal367 : SymState :=
  { signLocal367.res.st with mem := literalMem sgGlobalWords367 }

theorem local_agrees367 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords367 sgGlobalWords366 = true := by decide +kernel

theorem sparse_step367 (s : MachineState) :
    Steps signDecoderImage (sgGlobal366.toState s 0x1038#64)
      128 128 (sgGlobal367.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput367 sgGlobal366 signLocal367.res localInputWords367 sgGlobalWords366
    (literalWords signLocal367.res.st.mem) signLocal367 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees367 s

def localInputWords368 : List (Word × Word) := [(0x101480#64, 0xb45715#64), (0x101488#64, 0x0#64), (0xfffdf0#64, 0x85ff03ffffeab457#64), (0xfffdf8#64, 0x1f3fffb3b0714223#64)]
def localInput368 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdf2#64)).set .x6 (.c 0x101483#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0xb4#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords368, []⟩

shrincs_block signLocal368 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput368

def sgGlobalWords368 : List (Word × Word) :=
  literalWords signLocal368.res.st.mem ++ sgGlobalWords367
def sgGlobal368 : SymState :=
  { signLocal368.res.st with mem := literalMem sgGlobalWords368 }

theorem local_agrees368 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords368 sgGlobalWords367 = true := by decide +kernel

theorem sparse_step368 (s : MachineState) :
    Steps signDecoderImage (sgGlobal367.toState s 0x1040#64)
      128 128 (sgGlobal368.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput368 sgGlobal367 signLocal368.res localInputWords368 sgGlobalWords367
    (literalWords signLocal368.res.st.mem) signLocal368 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees368 s

def localInputWords369 : List (Word × Word) := [(0x101488#64, 0xffb3b071422385#64), (0x101490#64, 0x0#64), (0x101498#64, 0x0#64), (0xfffdf8#64, 0x1f3fffb3b0714223#64), (0xfffe00#64, 0xfa013f0510837e25#64), (0xfffe08#64, 0xf830a03fa0eec0e#64)]
def localInput369 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffdff#64)).set .x6 (.c 0x10148f#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x3f#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords369, []⟩

shrincs_block signLocal369 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput369

def sgGlobalWords369 : List (Word × Word) :=
  literalWords signLocal369.res.st.mem ++ sgGlobalWords368
def sgGlobal369 : SymState :=
  { signLocal369.res.st with mem := literalMem sgGlobalWords369 }

theorem local_agrees369 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords369 sgGlobalWords368 = true := by decide +kernel

theorem sparse_step369 (s : MachineState) :
    Steps signDecoderImage (sgGlobal368.toState s 0x1030#64)
      128 128 (sgGlobal369.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput369 sgGlobal368 signLocal369.res localInputWords369 sgGlobalWords368
    (literalWords signLocal369.res.st.mem) signLocal369 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees369 s

def localInputWords370 : List (Word × Word) := [(0x101498#64, 0xec0efa01#64), (0x1014a0#64, 0x0#64), (0x1014a8#64, 0x0#64), (0xfffe08#64, 0xf830a03fa0eec0e#64), (0xfffe10#64, 0x1c67e07677db2ea#64)]
def localInput370 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe0a#64)).set .x6 (.c 0x10149c#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xec#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords370, []⟩

shrincs_block signLocal370 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput370

def sgGlobalWords370 : List (Word × Word) :=
  literalWords signLocal370.res.st.mem ++ sgGlobalWords369
def sgGlobal370 : SymState :=
  { signLocal370.res.st with mem := literalMem sgGlobalWords370 }

theorem local_agrees370 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords370 sgGlobalWords369 = true := by decide +kernel

theorem sparse_step370 (s : MachineState) :
    Steps signDecoderImage (sgGlobal369.toState s 0x1020#64)
      128 128 (sgGlobal370.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput370 sgGlobal369 signLocal370.res localInputWords370 sgGlobalWords369
    (literalWords signLocal370.res.st.mem) signLocal370 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees370 s

def localInputWords371 : List (Word × Word) := [(0x1014a8#64, 0xb2ea#64), (0x1014b0#64, 0x0#64), (0xfffe10#64, 0x1c67e07677db2ea#64)]
def localInput371 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe12#64)).set .x6 (.c 0x1014aa#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0xb2#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords371, []⟩

shrincs_block signLocal371 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput371

def sgGlobalWords371 : List (Word × Word) :=
  literalWords signLocal371.res.st.mem ++ sgGlobalWords370
def sgGlobal371 : SymState :=
  { signLocal371.res.st with mem := literalMem sgGlobalWords371 }

theorem local_agrees371 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords371 sgGlobalWords370 = true := by decide +kernel

theorem sparse_step371 (s : MachineState) :
    Steps signDecoderImage (sgGlobal370.toState s 0x1038#64)
      128 128 (sgGlobal371.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput371 sgGlobal370 signLocal371.res localInputWords371 sgGlobalWords370
    (literalWords signLocal371.res.st.mem) signLocal371 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees371 s

def localInputWords372 : List (Word × Word) := [(0x1014b8#64, 0x0#64), (0x1014c0#64, 0x0#64), (0xfffe18#64, 0xff6760e284470aff#64), (0xfffe20#64, 0x10101010101017f#64)]
def localInput372 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffe18#64)).set .x6 (.c 0x1014b8#64)).set .x7 (.c 0x101810#64), literalMem localInputWords372, []⟩

shrincs_block signLocal372 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput372

def sgGlobalWords372 : List (Word × Word) :=
  literalWords signLocal372.res.st.mem ++ sgGlobalWords371
def sgGlobal372 : SymState :=
  { signLocal372.res.st with mem := literalMem sgGlobalWords372 }

theorem local_agrees372 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords372 sgGlobalWords371 = true := by decide +kernel

theorem sparse_step372 (s : MachineState) :
    Steps signDecoderImage (sgGlobal371.toState s 0x1040#64)
      128 128 (sgGlobal372.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput372 sgGlobal371 signLocal372.res localInputWords372 sgGlobalWords371
    (literalWords signLocal372.res.st.mem) signLocal372 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees372 s

def localInputWords373 : List (Word × Word) := [(0x1014c0#64, 0x1#64), (0x1014c8#64, 0x0#64), (0x1014d0#64, 0x0#64), (0xfffe20#64, 0x10101010101017f#64)]
def localInput373 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe23#64)).set .x6 (.c 0x1014c5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords373, []⟩

shrincs_block signLocal373 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput373

def sgGlobalWords373 : List (Word × Word) :=
  literalWords signLocal373.res.st.mem ++ sgGlobalWords372
def sgGlobal373 : SymState :=
  { signLocal373.res.st with mem := literalMem sgGlobalWords373 }

theorem local_agrees373 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords373 sgGlobalWords372 = true := by decide +kernel

theorem sparse_step373 (s : MachineState) :
    Steps signDecoderImage (sgGlobal372.toState s 0x1038#64)
      128 128 (sgGlobal373.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput373 sgGlobal372 signLocal373.res localInputWords373 sgGlobalWords372
    (literalWords signLocal373.res.st.mem) signLocal373 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees373 s

def localInputWords374 : List (Word × Word) := [(0x1014d0#64, 0x1#64), (0x1014d8#64, 0x0#64), (0x1014e0#64, 0x0#64), (0xfffe20#64, 0x10101010101017f#64), (0xfffe28#64, 0x10b010b010b0101#64)]
def localInput374 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe27#64)).set .x6 (.c 0x1014d3#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords374, []⟩

shrincs_block signLocal374 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput374

def sgGlobalWords374 : List (Word × Word) :=
  literalWords signLocal374.res.st.mem ++ sgGlobalWords373
def sgGlobal374 : SymState :=
  { signLocal374.res.st with mem := literalMem sgGlobalWords374 }

theorem local_agrees374 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords374 sgGlobalWords373 = true := by decide +kernel

theorem sparse_step374 (s : MachineState) :
    Steps signDecoderImage (sgGlobal373.toState s 0x1020#64)
      128 128 (sgGlobal374.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput374 sgGlobal373 signLocal374.res localInputWords374 sgGlobalWords373
    (literalWords signLocal374.res.st.mem) signLocal374 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees374 s

def localInputWords375 : List (Word × Word) := [(0x1014e0#64, 0xb#64), (0x1014e8#64, 0x0#64), (0xfffe28#64, 0x10b010b010b0101#64)]
def localInput375 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe2b#64)).set .x6 (.c 0x1014e2#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords375, []⟩

shrincs_block signLocal375 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput375

def sgGlobalWords375 : List (Word × Word) :=
  literalWords signLocal375.res.st.mem ++ sgGlobalWords374
def sgGlobal375 : SymState :=
  { signLocal375.res.st with mem := literalMem sgGlobalWords375 }

theorem local_agrees375 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords375 sgGlobalWords374 = true := by decide +kernel

theorem sparse_step375 (s : MachineState) :
    Steps signDecoderImage (sgGlobal374.toState s 0x1038#64)
      128 128 (sgGlobal375.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput375 sgGlobal374 signLocal375.res localInputWords375 sgGlobalWords374
    (literalWords signLocal375.res.st.mem) signLocal375 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees375 s

def localInputWords376 : List (Word × Word) := [(0x1014f0#64, 0x0#64), (0x1014f8#64, 0x0#64), (0xfffe28#64, 0x10b010b010b0101#64), (0xfffe30#64, 0xbe0109c00322010f#64)]
def localInput376 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe2e#64)).set .x6 (.c 0x1014f0#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords376, []⟩

shrincs_block signLocal376 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput376

def sgGlobalWords376 : List (Word × Word) :=
  literalWords signLocal376.res.st.mem ++ sgGlobalWords375
def sgGlobal376 : SymState :=
  { signLocal376.res.st with mem := literalMem sgGlobalWords376 }

theorem local_agrees376 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords376 sgGlobalWords375 = true := by decide +kernel

theorem sparse_step376 (s : MachineState) :
    Steps signDecoderImage (sgGlobal375.toState s 0x1028#64)
      128 128 (sgGlobal376.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1030#64 128
    localInput376 sgGlobal375 signLocal376.res localInputWords376 sgGlobalWords375
    (literalWords signLocal376.res.st.mem) signLocal376 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees376 s

def localInputWords377 : List (Word × Word) := [(0x1014f8#64, 0xf#64), (0x101500#64, 0x0#64), (0x101508#64, 0x0#64), (0xfffe30#64, 0xbe0109c00322010f#64)]
def localInput377 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe31#64)).set .x6 (.c 0x1014ff#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords377, []⟩

shrincs_block signLocal377 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput377

def sgGlobalWords377 : List (Word × Word) :=
  literalWords signLocal377.res.st.mem ++ sgGlobalWords376
def sgGlobal377 : SymState :=
  { signLocal377.res.st with mem := literalMem sgGlobalWords377 }

theorem local_agrees377 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords377 sgGlobalWords376 = true := by decide +kernel

theorem sparse_step377 (s : MachineState) :
    Steps signDecoderImage (sgGlobal376.toState s 0x1030#64)
      128 128 (sgGlobal377.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput377 sgGlobal376 signLocal377.res localInputWords377 sgGlobalWords376
    (literalWords signLocal377.res.st.mem) signLocal377 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees377 s

def localInputWords378 : List (Word × Word) := [(0x101508#64, 0x9c0#64), (0x101510#64, 0x0#64), (0x101518#64, 0x0#64), (0xfffe30#64, 0xbe0109c00322010f#64), (0xfffe38#64, 0x201a401be01a401#64)]
def localInput378 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe36#64)).set .x6 (.c 0x10150e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords378, []⟩

shrincs_block signLocal378 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput378

def sgGlobalWords378 : List (Word × Word) :=
  literalWords signLocal378.res.st.mem ++ sgGlobalWords377
def sgGlobal378 : SymState :=
  { signLocal378.res.st with mem := literalMem sgGlobalWords378 }

theorem local_agrees378 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords378 sgGlobalWords377 = true := by decide +kernel

theorem sparse_step378 (s : MachineState) :
    Steps signDecoderImage (sgGlobal377.toState s 0x1038#64)
      128 128 (sgGlobal378.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput378 sgGlobal377 signLocal378.res localInputWords378 sgGlobalWords377
    (literalWords signLocal378.res.st.mem) signLocal378 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees378 s

def localInputWords379 : List (Word × Word) := [(0x101518#64, 0xa4#64), (0x101520#64, 0x0#64), (0x101528#64, 0x0#64), (0xfffe38#64, 0x201a401be01a401#64)]
def localInput379 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe3a#64)).set .x6 (.c 0x10151c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords379, []⟩

shrincs_block signLocal379 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput379

def sgGlobalWords379 : List (Word × Word) :=
  literalWords signLocal379.res.st.mem ++ sgGlobalWords378
def sgGlobal379 : SymState :=
  { signLocal379.res.st with mem := literalMem sgGlobalWords379 }

theorem local_agrees379 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords379 sgGlobalWords378 = true := by decide +kernel

theorem sparse_step379 (s : MachineState) :
    Steps signDecoderImage (sgGlobal378.toState s 0x1020#64)
      128 128 (sgGlobal379.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput379 sgGlobal378 signLocal379.res localInputWords379 sgGlobalWords378
    (literalWords signLocal379.res.st.mem) signLocal379 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees379 s

def localInputWords380 : List (Word × Word) := [(0x101528#64, 0xa4#64), (0x101530#64, 0x0#64), (0x101538#64, 0x0#64), (0xfffe38#64, 0x201a401be01a401#64), (0xfffe40#64, 0x80604bf96010202#64)]
def localInput380 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe3e#64)).set .x6 (.c 0x10152b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords380, []⟩

shrincs_block signLocal380 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput380

def sgGlobalWords380 : List (Word × Word) :=
  literalWords signLocal380.res.st.mem ++ sgGlobalWords379
def sgGlobal380 : SymState :=
  { signLocal380.res.st with mem := literalMem sgGlobalWords380 }

theorem local_agrees380 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords380 sgGlobalWords379 = true := by decide +kernel

theorem sparse_step380 (s : MachineState) :
    Steps signDecoderImage (sgGlobal379.toState s 0x1038#64)
      128 128 (sgGlobal380.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput380 sgGlobal379 signLocal380.res localInputWords380 sgGlobalWords379
    (literalWords signLocal380.res.st.mem) signLocal380 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees380 s

def localInputWords381 : List (Word × Word) := [(0x101538#64, 0x0#64), (0x101540#64, 0x0#64), (0xfffe40#64, 0x80604bf96010202#64)]
def localInput381 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe41#64)).set .x6 (.c 0x101539#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords381, []⟩

shrincs_block signLocal381 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput381

def sgGlobalWords381 : List (Word × Word) :=
  literalWords signLocal381.res.st.mem ++ sgGlobalWords380
def sgGlobal381 : SymState :=
  { signLocal381.res.st with mem := literalMem sgGlobalWords381 }

theorem local_agrees381 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords381 sgGlobalWords380 = true := by decide +kernel

theorem sparse_step381 (s : MachineState) :
    Steps signDecoderImage (sgGlobal380.toState s 0x1028#64)
      128 128 (sgGlobal381.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1018#64 128
    localInput381 sgGlobal380 signLocal381.res localInputWords381 sgGlobalWords380
    (literalWords signLocal381.res.st.mem) signLocal381 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees381 s

def localInputWords382 : List (Word × Word) := [(0x101548#64, 0x0#64), (0x101550#64, 0x0#64), (0xfffe40#64, 0x80604bf96010202#64), (0xfffe48#64, 0x70706ff01090408#64), (0xfffe50#64, 0x808f70504090404#64)]
def localInput382 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe45#64)).set .x6 (.c 0x101548#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xbf#64), literalMem localInputWords382, []⟩

shrincs_block signLocal382 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput382

def sgGlobalWords382 : List (Word × Word) :=
  literalWords signLocal382.res.st.mem ++ sgGlobalWords381
def sgGlobal382 : SymState :=
  { signLocal382.res.st with mem := literalMem sgGlobalWords382 }

theorem local_agrees382 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords382 sgGlobalWords381 = true := by decide +kernel

theorem sparse_step382 (s : MachineState) :
    Steps signDecoderImage (sgGlobal381.toState s 0x1018#64)
      128 128 (sgGlobal382.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput382 sgGlobal381 signLocal382.res localInputWords382 sgGlobalWords381
    (literalWords signLocal382.res.st.mem) signLocal382 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees382 s

def localInputWords383 : List (Word × Word) := [(0x101550#64, 0x4070706#64), (0x101558#64, 0x0#64), (0x101560#64, 0x0#64), (0xfffe50#64, 0x808f70504090404#64), (0xfffe58#64, 0x808f70908090306#64)]
def localInput383 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe52#64)).set .x6 (.c 0x101554#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0x4#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords383, []⟩

shrincs_block signLocal383 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput383

def sgGlobalWords383 : List (Word × Word) :=
  literalWords signLocal383.res.st.mem ++ sgGlobalWords382
def sgGlobal383 : SymState :=
  { signLocal383.res.st with mem := literalMem sgGlobalWords383 }

theorem local_agrees383 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords383 sgGlobalWords382 = true := by decide +kernel

theorem sparse_step383 (s : MachineState) :
    Steps signDecoderImage (sgGlobal382.toState s 0x1030#64)
      128 128 (sgGlobal383.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput383 sgGlobal382 signLocal383.res localInputWords383 sgGlobalWords382
    (literalWords signLocal383.res.st.mem) signLocal383 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees383 s

theorem sign_sparse_steps_383 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      49152 49152 (sgGlobal383.toState s 0x1038#64) := by
  have previous := sign_sparse_steps_351 s
  have h352 := sparse_step352 s
  have h353 := sparse_step353 s
  have h354 := sparse_step354 s
  have h355 := sparse_step355 s
  have h356 := sparse_step356 s
  have h357 := sparse_step357 s
  have h358 := sparse_step358 s
  have h359 := sparse_step359 s
  have h360 := sparse_step360 s
  have h361 := sparse_step361 s
  have h362 := sparse_step362 s
  have h363 := sparse_step363 s
  have h364 := sparse_step364 s
  have h365 := sparse_step365 s
  have h366 := sparse_step366 s
  have h367 := sparse_step367 s
  have h368 := sparse_step368 s
  have h369 := sparse_step369 s
  have h370 := sparse_step370 s
  have h371 := sparse_step371 s
  have h372 := sparse_step372 s
  have h373 := sparse_step373 s
  have h374 := sparse_step374 s
  have h375 := sparse_step375 s
  have h376 := sparse_step376 s
  have h377 := sparse_step377 s
  have h378 := sparse_step378 s
  have h379 := sparse_step379 s
  have h380 := sparse_step380 s
  have h381 := sparse_step381 s
  have h382 := sparse_step382 s
  have h383 := sparse_step383 s
  exact (previous.trans (h352.trans (h353.trans (h354.trans (h355.trans (h356.trans (h357.trans (h358.trans (h359.trans (h360.trans (h361.trans (h362.trans (h363.trans (h364.trans (h365.trans (h366.trans (h367.trans (h368.trans (h369.trans (h370.trans (h371.trans (h372.trans (h373.trans (h374.trans (h375.trans (h376.trans (h377.trans (h378.trans (h379.trans (h380.trans (h381.trans (h382.trans h383))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
