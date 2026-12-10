import SparseSign08

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords256 : List (Word × Word) := [(0x100e68#64, 0x0#64), (0x100e70#64, 0x0#64), (0xfffb18#64, 0x0#64)]
def localInput256 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb1e#64)).set .x6 (.c 0x100e69#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords256, []⟩

shrincs_block signLocal256 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput256

def sgGlobalWords256 : List (Word × Word) :=
  literalWords signLocal256.res.st.mem ++ sgGlobalWords255
def sgGlobal256 : SymState :=
  { signLocal256.res.st with mem := literalMem sgGlobalWords256 }

theorem local_agrees256 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords256 sgGlobalWords255 = true := by decide +kernel

theorem sparse_step256 (s : MachineState) :
    Steps signDecoderImage (sgGlobal255.toState s 0x1038#64)
      128 128 (sgGlobal256.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1010#64 128
    localInput256 sgGlobal255 signLocal256.res localInputWords256 sgGlobalWords255
    (literalWords signLocal256.res.st.mem) signLocal256 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees256 s

def localInputWords257 : List (Word × Word) := [(0x100e78#64, 0x0#64), (0x100e80#64, 0x0#64), (0xfffb18#64, 0x0#64), (0xfffb20#64, 0x0#64)]
def localInput257 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffb1f#64)).set .x6 (.c 0x100e78#64)).set .x7 (.c 0x101810#64), literalMem localInputWords257, []⟩

shrincs_block signLocal257 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput257

def sgGlobalWords257 : List (Word × Word) :=
  literalWords signLocal257.res.st.mem ++ sgGlobalWords256
def sgGlobal257 : SymState :=
  { signLocal257.res.st with mem := literalMem sgGlobalWords257 }

theorem local_agrees257 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords257 sgGlobalWords256 = true := by decide +kernel

theorem sparse_step257 (s : MachineState) :
    Steps signDecoderImage (sgGlobal256.toState s 0x1010#64)
      128 128 (sgGlobal257.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1020#64 128
    localInput257 sgGlobal256 signLocal257.res localInputWords257 sgGlobalWords256
    (literalWords signLocal257.res.st.mem) signLocal257 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees257 s

def localInputWords258 : List (Word × Word) := [(0x100e80#64, 0x0#64), (0x100e88#64, 0x0#64), (0x100e90#64, 0x0#64), (0xfffb20#64, 0x0#64)]
def localInput258 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb21#64)).set .x6 (.c 0x100e87#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords258, []⟩

shrincs_block signLocal258 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput258

def sgGlobalWords258 : List (Word × Word) :=
  literalWords signLocal258.res.st.mem ++ sgGlobalWords257
def sgGlobal258 : SymState :=
  { signLocal258.res.st with mem := literalMem sgGlobalWords258 }

theorem local_agrees258 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords258 sgGlobalWords257 = true := by decide +kernel

theorem sparse_step258 (s : MachineState) :
    Steps signDecoderImage (sgGlobal257.toState s 0x1020#64)
      128 128 (sgGlobal258.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput258 sgGlobal257 signLocal258.res localInputWords258 sgGlobalWords257
    (literalWords signLocal258.res.st.mem) signLocal258 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees258 s

def localInputWords259 : List (Word × Word) := [(0x100e90#64, 0x0#64), (0x100e98#64, 0x0#64), (0x100ea0#64, 0x0#64), (0xfffb20#64, 0x0#64)]
def localInput259 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb23#64)).set .x6 (.c 0x100e96#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords259, []⟩

shrincs_block signLocal259 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput259

def sgGlobalWords259 : List (Word × Word) :=
  literalWords signLocal259.res.st.mem ++ sgGlobalWords258
def sgGlobal259 : SymState :=
  { signLocal259.res.st with mem := literalMem sgGlobalWords259 }

theorem local_agrees259 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords259 sgGlobalWords258 = true := by decide +kernel

theorem sparse_step259 (s : MachineState) :
    Steps signDecoderImage (sgGlobal258.toState s 0x1020#64)
      128 128 (sgGlobal259.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput259 sgGlobal258 signLocal259.res localInputWords259 sgGlobalWords258
    (literalWords signLocal259.res.st.mem) signLocal259 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees259 s

def localInputWords260 : List (Word × Word) := [(0x100ea0#64, 0x0#64), (0x100ea8#64, 0x0#64), (0x100eb0#64, 0x0#64), (0xfffb20#64, 0x0#64)]
def localInput260 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb25#64)).set .x6 (.c 0x100ea5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords260, []⟩

shrincs_block signLocal260 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput260

def sgGlobalWords260 : List (Word × Word) :=
  literalWords signLocal260.res.st.mem ++ sgGlobalWords259
def sgGlobal260 : SymState :=
  { signLocal260.res.st with mem := literalMem sgGlobalWords260 }

theorem local_agrees260 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords260 sgGlobalWords259 = true := by decide +kernel

theorem sparse_step260 (s : MachineState) :
    Steps signDecoderImage (sgGlobal259.toState s 0x1020#64)
      128 128 (sgGlobal260.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput260 sgGlobal259 signLocal260.res localInputWords260 sgGlobalWords259
    (literalWords signLocal260.res.st.mem) signLocal260 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees260 s

def localInputWords261 : List (Word × Word) := [(0x100eb0#64, 0x0#64), (0x100eb8#64, 0x0#64), (0x100ec0#64, 0x0#64), (0xfffb20#64, 0x0#64), (0xfffb28#64, 0x0#64)]
def localInput261 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb27#64)).set .x6 (.c 0x100eb4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords261, []⟩

shrincs_block signLocal261 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput261

def sgGlobalWords261 : List (Word × Word) :=
  literalWords signLocal261.res.st.mem ++ sgGlobalWords260
def sgGlobal261 : SymState :=
  { signLocal261.res.st with mem := literalMem sgGlobalWords261 }

theorem local_agrees261 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords261 sgGlobalWords260 = true := by decide +kernel

theorem sparse_step261 (s : MachineState) :
    Steps signDecoderImage (sgGlobal260.toState s 0x1020#64)
      128 128 (sgGlobal261.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput261 sgGlobal260 signLocal261.res localInputWords261 sgGlobalWords260
    (literalWords signLocal261.res.st.mem) signLocal261 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees261 s

def localInputWords262 : List (Word × Word) := [(0x100ec0#64, 0x0#64), (0x100ec8#64, 0x0#64), (0x100ed0#64, 0x0#64), (0xfffb28#64, 0x0#64)]
def localInput262 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb29#64)).set .x6 (.c 0x100ec3#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords262, []⟩

shrincs_block signLocal262 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput262

def sgGlobalWords262 : List (Word × Word) :=
  literalWords signLocal262.res.st.mem ++ sgGlobalWords261
def sgGlobal262 : SymState :=
  { signLocal262.res.st with mem := literalMem sgGlobalWords262 }

theorem local_agrees262 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords262 sgGlobalWords261 = true := by decide +kernel

theorem sparse_step262 (s : MachineState) :
    Steps signDecoderImage (sgGlobal261.toState s 0x1020#64)
      128 128 (sgGlobal262.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput262 sgGlobal261 signLocal262.res localInputWords262 sgGlobalWords261
    (literalWords signLocal262.res.st.mem) signLocal262 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees262 s

def localInputWords263 : List (Word × Word) := [(0x100ed0#64, 0x0#64), (0x100ed8#64, 0x0#64), (0x100ee0#64, 0x0#64), (0xfffb28#64, 0x0#64)]
def localInput263 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb2b#64)).set .x6 (.c 0x100ed2#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords263, []⟩

shrincs_block signLocal263 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput263

def sgGlobalWords263 : List (Word × Word) :=
  literalWords signLocal263.res.st.mem ++ sgGlobalWords262
def sgGlobal263 : SymState :=
  { signLocal263.res.st with mem := literalMem sgGlobalWords263 }

theorem local_agrees263 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords263 sgGlobalWords262 = true := by decide +kernel

theorem sparse_step263 (s : MachineState) :
    Steps signDecoderImage (sgGlobal262.toState s 0x1020#64)
      128 128 (sgGlobal263.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput263 sgGlobal262 signLocal263.res localInputWords263 sgGlobalWords262
    (literalWords signLocal263.res.st.mem) signLocal263 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees263 s

def localInputWords264 : List (Word × Word) := [(0x100ee0#64, 0x0#64), (0x100ee8#64, 0x0#64), (0xfffb28#64, 0x0#64)]
def localInput264 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb2d#64)).set .x6 (.c 0x100ee1#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords264, []⟩

shrincs_block signLocal264 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput264

def sgGlobalWords264 : List (Word × Word) :=
  literalWords signLocal264.res.st.mem ++ sgGlobalWords263
def sgGlobal264 : SymState :=
  { signLocal264.res.st with mem := literalMem sgGlobalWords264 }

theorem local_agrees264 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords264 sgGlobalWords263 = true := by decide +kernel

theorem sparse_step264 (s : MachineState) :
    Steps signDecoderImage (sgGlobal263.toState s 0x1020#64)
      128 128 (sgGlobal264.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput264 sgGlobal263 signLocal264.res localInputWords264 sgGlobalWords263
    (literalWords signLocal264.res.st.mem) signLocal264 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees264 s

def localInputWords265 : List (Word × Word) := [(0x100ef0#64, 0x0#64), (0x100ef8#64, 0x0#64), (0xfffb28#64, 0x0#64)]
def localInput265 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb2f#64)).set .x6 (.c 0x100ef0#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords265, []⟩

shrincs_block signLocal265 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput265

def sgGlobalWords265 : List (Word × Word) :=
  literalWords signLocal265.res.st.mem ++ sgGlobalWords264
def sgGlobal265 : SymState :=
  { signLocal265.res.st with mem := literalMem sgGlobalWords265 }

theorem local_agrees265 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords265 sgGlobalWords264 = true := by decide +kernel

theorem sparse_step265 (s : MachineState) :
    Steps signDecoderImage (sgGlobal264.toState s 0x1020#64)
      128 128 (sgGlobal265.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput265 sgGlobal264 signLocal265.res localInputWords265 sgGlobalWords264
    (literalWords signLocal265.res.st.mem) signLocal265 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees265 s

def localInputWords266 : List (Word × Word) := [(0x100f00#64, 0x0#64), (0x100f08#64, 0x0#64), (0xfffb30#64, 0x101010122014001#64)]
def localInput266 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb30#64)).set .x6 (.c 0x100f00#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords266, []⟩

shrincs_block signLocal266 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput266

def sgGlobalWords266 : List (Word × Word) :=
  literalWords signLocal266.res.st.mem ++ sgGlobalWords265
def sgGlobal266 : SymState :=
  { signLocal266.res.st with mem := literalMem sgGlobalWords266 }

theorem local_agrees266 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords266 sgGlobalWords265 = true := by decide +kernel

theorem sparse_step266 (s : MachineState) :
    Steps signDecoderImage (sgGlobal265.toState s 0x1038#64)
      128 128 (sgGlobal266.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput266 sgGlobal265 signLocal266.res localInputWords266 sgGlobalWords265
    (literalWords signLocal266.res.st.mem) signLocal266 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees266 s

def localInputWords267 : List (Word × Word) := [(0x100f08#64, 0x22#64), (0x100f10#64, 0x0#64), (0x100f18#64, 0x0#64), (0xfffb30#64, 0x101010122014001#64)]
def localInput267 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb34#64)).set .x6 (.c 0x100f0e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords267, []⟩

shrincs_block signLocal267 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput267

def sgGlobalWords267 : List (Word × Word) :=
  literalWords signLocal267.res.st.mem ++ sgGlobalWords266
def sgGlobal267 : SymState :=
  { signLocal267.res.st with mem := literalMem sgGlobalWords267 }

theorem local_agrees267 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords267 sgGlobalWords266 = true := by decide +kernel

theorem sparse_step267 (s : MachineState) :
    Steps signDecoderImage (sgGlobal266.toState s 0x1020#64)
      128 128 (sgGlobal267.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput267 sgGlobal266 signLocal267.res localInputWords267 sgGlobalWords266
    (literalWords signLocal267.res.st.mem) signLocal267 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees267 s

def localInputWords268 : List (Word × Word) := [(0x100f18#64, 0x1#64), (0x100f20#64, 0x0#64), (0x100f28#64, 0x0#64), (0xfffb38#64, 0xf18a00700000000#64)]
def localInput268 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb38#64)).set .x6 (.c 0x100f1d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords268, []⟩

shrincs_block signLocal268 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput268

def sgGlobalWords268 : List (Word × Word) :=
  literalWords signLocal268.res.st.mem ++ sgGlobalWords267
def sgGlobal268 : SymState :=
  { signLocal268.res.st with mem := literalMem sgGlobalWords268 }

theorem local_agrees268 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords268 sgGlobalWords267 = true := by decide +kernel

theorem sparse_step268 (s : MachineState) :
    Steps signDecoderImage (sgGlobal267.toState s 0x1038#64)
      128 128 (sgGlobal268.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput268 sgGlobal267 signLocal268.res localInputWords268 sgGlobalWords267
    (literalWords signLocal268.res.st.mem) signLocal268 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees268 s

def localInputWords269 : List (Word × Word) := [(0x100f28#64, 0x0#64), (0x100f30#64, 0x0#64), (0x100f38#64, 0x0#64), (0xfffb38#64, 0xf18a00700000000#64)]
def localInput269 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb3a#64)).set .x6 (.c 0x100f2c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords269, []⟩

shrincs_block signLocal269 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput269

def sgGlobalWords269 : List (Word × Word) :=
  literalWords signLocal269.res.st.mem ++ sgGlobalWords268
def sgGlobal269 : SymState :=
  { signLocal269.res.st with mem := literalMem sgGlobalWords269 }

theorem local_agrees269 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords269 sgGlobalWords268 = true := by decide +kernel

theorem sparse_step269 (s : MachineState) :
    Steps signDecoderImage (sgGlobal268.toState s 0x1038#64)
      128 128 (sgGlobal269.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput269 sgGlobal268 signLocal269.res localInputWords269 sgGlobalWords268
    (literalWords signLocal269.res.st.mem) signLocal269 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees269 s

def localInputWords270 : List (Word × Word) := [(0x100f38#64, 0x0#64), (0x100f40#64, 0x0#64), (0x100f48#64, 0x0#64), (0xfffb38#64, 0xf18a00700000000#64), (0xfffb40#64, 0x11a690304f3b007#64)]
def localInput270 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb3c#64)).set .x6 (.c 0x100f3b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords270, []⟩

shrincs_block signLocal270 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput270

def sgGlobalWords270 : List (Word × Word) :=
  literalWords signLocal270.res.st.mem ++ sgGlobalWords269
def sgGlobal270 : SymState :=
  { signLocal270.res.st with mem := literalMem sgGlobalWords270 }

theorem local_agrees270 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords270 sgGlobalWords269 = true := by decide +kernel

theorem sparse_step270 (s : MachineState) :
    Steps signDecoderImage (sgGlobal269.toState s 0x1038#64)
      128 128 (sgGlobal270.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput270 sgGlobal269 signLocal270.res localInputWords270 sgGlobalWords269
    (literalWords signLocal270.res.st.mem) signLocal270 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees270 s

def localInputWords271 : List (Word × Word) := [(0x100f48#64, 0xb0#64), (0x100f50#64, 0x0#64), (0xfffb40#64, 0x11a690304f3b007#64)]
def localInput271 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb42#64)).set .x6 (.c 0x100f49#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0xb0#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords271, []⟩

shrincs_block signLocal271 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput271

def sgGlobalWords271 : List (Word × Word) :=
  literalWords signLocal271.res.st.mem ++ sgGlobalWords270
def sgGlobal271 : SymState :=
  { signLocal271.res.st with mem := literalMem sgGlobalWords271 }

theorem local_agrees271 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords271 sgGlobalWords270 = true := by decide +kernel

theorem sparse_step271 (s : MachineState) :
    Steps signDecoderImage (sgGlobal270.toState s 0x1038#64)
      128 128 (sgGlobal271.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput271 sgGlobal270 signLocal271.res localInputWords271 sgGlobalWords270
    (literalWords signLocal271.res.st.mem) signLocal271 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees271 s

def localInputWords272 : List (Word × Word) := [(0x100f50#64, 0x1a69#64), (0x100f58#64, 0x0#64), (0x100f60#64, 0x0#64), (0xfffb40#64, 0x11a690304f3b007#64), (0xfffb48#64, 0x60e09015b7c063f#64)]
def localInput272 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb47#64)).set .x6 (.c 0x100f57#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords272, []⟩

shrincs_block signLocal272 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput272

def sgGlobalWords272 : List (Word × Word) :=
  literalWords signLocal272.res.st.mem ++ sgGlobalWords271
def sgGlobal272 : SymState :=
  { signLocal272.res.st with mem := literalMem sgGlobalWords272 }

theorem local_agrees272 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords272 sgGlobalWords271 = true := by decide +kernel

theorem sparse_step272 (s : MachineState) :
    Steps signDecoderImage (sgGlobal271.toState s 0x1020#64)
      128 128 (sgGlobal272.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput272 sgGlobal271 signLocal272.res localInputWords272 sgGlobalWords271
    (literalWords signLocal272.res.st.mem) signLocal272 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees272 s

def localInputWords273 : List (Word × Word) := [(0x100f60#64, 0x5b7c00#64), (0x100f68#64, 0x0#64), (0x100f70#64, 0x0#64), (0xfffb48#64, 0x60e09015b7c063f#64), (0xfffb50#64, 0x7ea0075b7c063ffe#64)]
def localInput273 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb4c#64)).set .x6 (.c 0x100f65#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords273, []⟩

shrincs_block signLocal273 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput273

def sgGlobalWords273 : List (Word × Word) :=
  literalWords signLocal273.res.st.mem ++ sgGlobalWords272
def sgGlobal273 : SymState :=
  { signLocal273.res.st with mem := literalMem sgGlobalWords273 }

theorem local_agrees273 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords273 sgGlobalWords272 = true := by decide +kernel

theorem sparse_step273 (s : MachineState) :
    Steps signDecoderImage (sgGlobal272.toState s 0x1030#64)
      128 128 (sgGlobal273.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput273 sgGlobal272 signLocal273.res localInputWords273 sgGlobalWords272
    (literalWords signLocal273.res.st.mem) signLocal273 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees273 s

def localInputWords274 : List (Word × Word) := [(0x100f70#64, 0xfe0600#64), (0x100f78#64, 0x0#64), (0x100f80#64, 0x0#64), (0xfffb50#64, 0x7ea0075b7c063ffe#64)]
def localInput274 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb52#64)).set .x6 (.c 0x100f73#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x3f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords274, []⟩

shrincs_block signLocal274 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput274

def sgGlobalWords274 : List (Word × Word) :=
  literalWords signLocal274.res.st.mem ++ sgGlobalWords273
def sgGlobal274 : SymState :=
  { signLocal274.res.st with mem := literalMem sgGlobalWords274 }

theorem local_agrees274 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords274 sgGlobalWords273 = true := by decide +kernel

theorem sparse_step274 (s : MachineState) :
    Steps signDecoderImage (sgGlobal273.toState s 0x1030#64)
      128 128 (sgGlobal274.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput274 sgGlobal273 signLocal274.res localInputWords274 sgGlobalWords273
    (literalWords signLocal274.res.st.mem) signLocal274 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees274 s

def localInputWords275 : List (Word × Word) := [(0x100f80#64, 0xa0#64), (0x100f88#64, 0x0#64), (0xfffb58#64, 0x5e103011a30071e#64)]
def localInput275 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb58#64)).set .x6 (.c 0x100f81#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x7e#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords275, []⟩

shrincs_block signLocal275 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput275

def sgGlobalWords275 : List (Word × Word) :=
  literalWords signLocal275.res.st.mem ++ sgGlobalWords274
def sgGlobal275 : SymState :=
  { signLocal275.res.st with mem := literalMem sgGlobalWords275 }

theorem local_agrees275 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords275 sgGlobalWords274 = true := by decide +kernel

theorem sparse_step275 (s : MachineState) :
    Steps signDecoderImage (sgGlobal274.toState s 0x1030#64)
      128 128 (sgGlobal275.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput275 sgGlobal274 signLocal275.res localInputWords275 sgGlobalWords274
    (literalWords signLocal275.res.st.mem) signLocal275 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees275 s

def localInputWords276 : List (Word × Word) := [(0x100f90#64, 0x0#64), (0x100f98#64, 0x0#64), (0xfffb58#64, 0x5e103011a30071e#64), (0xfffb60#64, 0xe0b015b6406ff01#64)]
def localInput276 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffb5d#64)).set .x6 (.c 0x100f90#64)).set .x7 (.c 0x101810#64), literalMem localInputWords276, []⟩

shrincs_block signLocal276 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput276

def sgGlobalWords276 : List (Word × Word) :=
  literalWords signLocal276.res.st.mem ++ sgGlobalWords275
def sgGlobal276 : SymState :=
  { signLocal276.res.st with mem := literalMem sgGlobalWords276 }

theorem local_agrees276 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords276 sgGlobalWords275 = true := by decide +kernel

theorem sparse_step276 (s : MachineState) :
    Steps signDecoderImage (sgGlobal275.toState s 0x1040#64)
      128 128 (sgGlobal276.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput276 sgGlobal275 signLocal276.res localInputWords276 sgGlobalWords275
    (literalWords signLocal276.res.st.mem) signLocal276 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees276 s

def localInputWords277 : List (Word × Word) := [(0x100f98#64, 0xff#64), (0x100fa0#64, 0x0#64), (0x100fa8#64, 0x0#64), (0xfffb60#64, 0xe0b015b6406ff01#64)]
def localInput277 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb62#64)).set .x6 (.c 0x100f9e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords277, []⟩

shrincs_block signLocal277 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput277

def sgGlobalWords277 : List (Word × Word) :=
  literalWords signLocal277.res.st.mem ++ sgGlobalWords276
def sgGlobal277 : SymState :=
  { signLocal277.res.st with mem := literalMem sgGlobalWords277 }

theorem local_agrees277 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords277 sgGlobalWords276 = true := by decide +kernel

theorem sparse_step277 (s : MachineState) :
    Steps signDecoderImage (sgGlobal276.toState s 0x1020#64)
      128 128 (sgGlobal277.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput277 sgGlobal276 signLocal277.res localInputWords277 sgGlobalWords276
    (literalWords signLocal277.res.st.mem) signLocal277 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees277 s

def localInputWords278 : List (Word × Word) := [(0x100fa8#64, 0xb#64), (0x100fb0#64, 0x0#64), (0x100fb8#64, 0x0#64), (0xfffb60#64, 0xe0b015b6406ff01#64), (0xfffb68#64, 0x20075b84062ffc06#64)]
def localInput278 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb67#64)).set .x6 (.c 0x100fac#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords278, []⟩

shrincs_block signLocal278 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput278

def sgGlobalWords278 : List (Word × Word) :=
  literalWords signLocal278.res.st.mem ++ sgGlobalWords277
def sgGlobal278 : SymState :=
  { signLocal278.res.st with mem := literalMem sgGlobalWords278 }

theorem local_agrees278 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords278 sgGlobalWords277 = true := by decide +kernel

theorem sparse_step278 (s : MachineState) :
    Steps signDecoderImage (sgGlobal277.toState s 0x1030#64)
      128 128 (sgGlobal278.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput278 sgGlobal277 signLocal278.res localInputWords278 sgGlobalWords277
    (literalWords signLocal278.res.st.mem) signLocal278 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees278 s

def localInputWords279 : List (Word × Word) := [(0x100fb8#64, 0x8400#64), (0x100fc0#64, 0x0#64), (0xfffb68#64, 0x20075b84062ffc06#64), (0xfffb70#64, 0x41803c48003212c#64)]
def localInput279 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb6d#64)).set .x6 (.c 0x100fba#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords279, []⟩

shrincs_block signLocal279 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput279

def sgGlobalWords279 : List (Word × Word) :=
  literalWords signLocal279.res.st.mem ++ sgGlobalWords278
def sgGlobal279 : SymState :=
  { signLocal279.res.st with mem := literalMem sgGlobalWords279 }

theorem local_agrees279 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords279 sgGlobalWords278 = true := by decide +kernel

theorem sparse_step279 (s : MachineState) :
    Steps signDecoderImage (sgGlobal278.toState s 0x1028#64)
      128 128 (sgGlobal279.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1028#64 128
    localInput279 sgGlobal278 signLocal279.res localInputWords279 sgGlobalWords278
    (literalWords signLocal279.res.st.mem) signLocal279 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees279 s

def localInputWords280 : List (Word × Word) := [(0x100fc8#64, 0x0#64), (0x100fd0#64, 0x0#64), (0xfffb70#64, 0x41803c48003212c#64)]
def localInput280 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb73#64)).set .x6 (.c 0x100fc8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords280, []⟩

shrincs_block signLocal280 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput280

def sgGlobalWords280 : List (Word × Word) :=
  literalWords signLocal280.res.st.mem ++ sgGlobalWords279
def sgGlobal280 : SymState :=
  { signLocal280.res.st with mem := literalMem sgGlobalWords280 }

theorem local_agrees280 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords280 sgGlobalWords279 = true := by decide +kernel

theorem sparse_step280 (s : MachineState) :
    Steps signDecoderImage (sgGlobal279.toState s 0x1028#64)
      128 128 (sgGlobal280.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1040#64 128
    localInput280 sgGlobal279 signLocal280.res localInputWords280 sgGlobalWords279
    (literalWords signLocal280.res.st.mem) signLocal280 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees280 s

def localInputWords281 : List (Word × Word) := [(0x100fd0#64, 0x418#64), (0x100fd8#64, 0x0#64), (0x100fe0#64, 0x0#64), (0xfffb78#64, 0xc015b440601ff03#64)]
def localInput281 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb78#64)).set .x6 (.c 0x100fd7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords281, []⟩

shrincs_block signLocal281 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput281

def sgGlobalWords281 : List (Word × Word) :=
  literalWords signLocal281.res.st.mem ++ sgGlobalWords280
def sgGlobal281 : SymState :=
  { signLocal281.res.st with mem := literalMem sgGlobalWords281 }

theorem local_agrees281 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords281 sgGlobalWords280 = true := by decide +kernel

theorem sparse_step281 (s : MachineState) :
    Steps signDecoderImage (sgGlobal280.toState s 0x1040#64)
      128 128 (sgGlobal281.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput281 sgGlobal280 signLocal281.res localInputWords281 sgGlobalWords280
    (literalWords signLocal281.res.st.mem) signLocal281 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees281 s

def localInputWords282 : List (Word × Word) := [(0x100fe0#64, 0x5b4400#64), (0x100fe8#64, 0x0#64), (0x100ff0#64, 0x0#64), (0xfffb78#64, 0xc015b440601ff03#64), (0xfffb80#64, 0x75bc4061ff8060e#64)]
def localInput282 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb7e#64)).set .x6 (.c 0x100fe5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords282, []⟩

shrincs_block signLocal282 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput282

def sgGlobalWords282 : List (Word × Word) :=
  literalWords signLocal282.res.st.mem ++ sgGlobalWords281
def sgGlobal282 : SymState :=
  { signLocal282.res.st with mem := literalMem sgGlobalWords282 }

theorem local_agrees282 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords282 sgGlobalWords281 = true := by decide +kernel

theorem sparse_step282 (s : MachineState) :
    Steps signDecoderImage (sgGlobal281.toState s 0x1040#64)
      128 128 (sgGlobal282.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput282 sgGlobal281 signLocal282.res localInputWords282 sgGlobalWords281
    (literalWords signLocal282.res.st.mem) signLocal282 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees282 s

def localInputWords283 : List (Word × Word) := [(0x100ff0#64, 0xf80600#64), (0x100ff8#64, 0x0#64), (0x101000#64, 0x0#64), (0xfffb80#64, 0x75bc4061ff8060e#64), (0xfffb88#64, 0xc2012460032b2e20#64)]
def localInput283 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb83#64)).set .x6 (.c 0x100ff3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xf8#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords283, []⟩

shrincs_block signLocal283 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput283

def sgGlobalWords283 : List (Word × Word) :=
  literalWords signLocal283.res.st.mem ++ sgGlobalWords282
def sgGlobal283 : SymState :=
  { signLocal283.res.st with mem := literalMem sgGlobalWords283 }

theorem local_agrees283 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords283 sgGlobalWords282 = true := by decide +kernel

theorem sparse_step283 (s : MachineState) :
    Steps signDecoderImage (sgGlobal282.toState s 0x1020#64)
      128 128 (sgGlobal283.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput283 sgGlobal282 signLocal283.res localInputWords283 sgGlobalWords282
    (literalWords signLocal283.res.st.mem) signLocal283 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees283 s

def localInputWords284 : List (Word × Word) := [(0x101000#64, 0x20#64), (0x101008#64, 0x0#64), (0xfffb88#64, 0xc2012460032b2e20#64)]
def localInput284 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb89#64)).set .x6 (.c 0x101001#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x20#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords284, []⟩

shrincs_block signLocal284 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput284

def sgGlobalWords284 : List (Word × Word) :=
  literalWords signLocal284.res.st.mem ++ sgGlobalWords283
def sgGlobal284 : SymState :=
  { signLocal284.res.st with mem := literalMem sgGlobalWords284 }

theorem local_agrees284 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords284 sgGlobalWords283 = true := by decide +kernel

theorem sparse_step284 (s : MachineState) :
    Steps signDecoderImage (sgGlobal283.toState s 0x1020#64)
      128 128 (sgGlobal284.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput284 sgGlobal283 signLocal284.res localInputWords284 sgGlobalWords283
    (literalWords signLocal284.res.st.mem) signLocal284 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees284 s

def localInputWords285 : List (Word × Word) := [(0x101010#64, 0x0#64), (0x101018#64, 0x0#64), (0xfffb88#64, 0xc2012460032b2e20#64), (0xfffb90#64, 0xe07015cbc060f01#64)]
def localInput285 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb8e#64)).set .x6 (.c 0x101010#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords285, []⟩

shrincs_block signLocal285 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput285

def sgGlobalWords285 : List (Word × Word) :=
  literalWords signLocal285.res.st.mem ++ sgGlobalWords284
def sgGlobal285 : SymState :=
  { signLocal285.res.st with mem := literalMem sgGlobalWords285 }

theorem local_agrees285 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords285 sgGlobalWords284 = true := by decide +kernel

theorem sparse_step285 (s : MachineState) :
    Steps signDecoderImage (sgGlobal284.toState s 0x1038#64)
      128 128 (sgGlobal285.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput285 sgGlobal284 signLocal285.res localInputWords285 sgGlobalWords284
    (literalWords signLocal285.res.st.mem) signLocal285 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees285 s

def localInputWords286 : List (Word × Word) := [(0x101018#64, 0xf#64), (0x101020#64, 0x0#64), (0x101028#64, 0x0#64), (0xfffb90#64, 0xe07015cbc060f01#64)]
def localInput286 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb92#64)).set .x6 (.c 0x10101e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords286, []⟩

shrincs_block signLocal286 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput286

def sgGlobalWords286 : List (Word × Word) :=
  literalWords signLocal286.res.st.mem ++ sgGlobalWords285
def sgGlobal286 : SymState :=
  { signLocal286.res.st with mem := literalMem sgGlobalWords286 }

theorem local_agrees286 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords286 sgGlobalWords285 = true := by decide +kernel

theorem sparse_step286 (s : MachineState) :
    Steps signDecoderImage (sgGlobal285.toState s 0x1020#64)
      128 128 (sgGlobal286.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput286 sgGlobal285 signLocal286.res localInputWords286 sgGlobalWords285
    (literalWords signLocal286.res.st.mem) signLocal286 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees286 s

def localInputWords287 : List (Word × Word) := [(0x101028#64, 0x7#64), (0x101030#64, 0x0#64), (0x101038#64, 0x0#64), (0xfffb90#64, 0xe07015cbc060f01#64), (0xfffb98#64, 0x20075cc4060ff006#64)]
def localInput287 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb97#64)).set .x6 (.c 0x10102c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords287, []⟩

shrincs_block signLocal287 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput287

def sgGlobalWords287 : List (Word × Word) :=
  literalWords signLocal287.res.st.mem ++ sgGlobalWords286
def sgGlobal287 : SymState :=
  { signLocal287.res.st with mem := literalMem sgGlobalWords287 }

theorem local_agrees287 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords287 sgGlobalWords286 = true := by decide +kernel

theorem sparse_step287 (s : MachineState) :
    Steps signDecoderImage (sgGlobal286.toState s 0x1030#64)
      128 128 (sgGlobal287.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput287 sgGlobal286 signLocal287.res localInputWords287 sgGlobalWords286
    (literalWords signLocal287.res.st.mem) signLocal287 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees287 s

theorem sign_sparse_steps_287 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      36864 36864 (sgGlobal287.toState s 0x1028#64) := by
  have previous := sign_sparse_steps_255 s
  have h256 := sparse_step256 s
  have h257 := sparse_step257 s
  have h258 := sparse_step258 s
  have h259 := sparse_step259 s
  have h260 := sparse_step260 s
  have h261 := sparse_step261 s
  have h262 := sparse_step262 s
  have h263 := sparse_step263 s
  have h264 := sparse_step264 s
  have h265 := sparse_step265 s
  have h266 := sparse_step266 s
  have h267 := sparse_step267 s
  have h268 := sparse_step268 s
  have h269 := sparse_step269 s
  have h270 := sparse_step270 s
  have h271 := sparse_step271 s
  have h272 := sparse_step272 s
  have h273 := sparse_step273 s
  have h274 := sparse_step274 s
  have h275 := sparse_step275 s
  have h276 := sparse_step276 s
  have h277 := sparse_step277 s
  have h278 := sparse_step278 s
  have h279 := sparse_step279 s
  have h280 := sparse_step280 s
  have h281 := sparse_step281 s
  have h282 := sparse_step282 s
  have h283 := sparse_step283 s
  have h284 := sparse_step284 s
  have h285 := sparse_step285 s
  have h286 := sparse_step286 s
  have h287 := sparse_step287 s
  exact (previous.trans (h256.trans (h257.trans (h258.trans (h259.trans (h260.trans (h261.trans (h262.trans (h263.trans (h264.trans (h265.trans (h266.trans (h267.trans (h268.trans (h269.trans (h270.trans (h271.trans (h272.trans (h273.trans (h274.trans (h275.trans (h276.trans (h277.trans (h278.trans (h279.trans (h280.trans (h281.trans (h282.trans (h283.trans (h284.trans (h285.trans (h286.trans h287))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
