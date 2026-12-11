import SparseSign09

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords288 : List (Word × Word) := [(0x101038#64, 0xc400#64), (0x101040#64, 0x0#64), (0xfffb98#64, 0x20075cc4060ff006#64), (0xfffba0#64, 0x167011350032d50#64)]
def localInput288 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb9d#64)).set .x6 (.c 0x10103a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords288, []⟩

shrincs_block signLocal288 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput288

def sgGlobalWords288 : List (Word × Word) :=
  literalWords signLocal288.res.st.mem ++ sgGlobalWords287
def sgGlobal288 : SymState :=
  { signLocal288.res.st with mem := literalMem sgGlobalWords288 }

theorem local_agrees288 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords288 sgGlobalWords287 = true := by decide +kernel

theorem sparse_step288 (s : MachineState) :
    Steps signDecoderImage (sgGlobal287.toState s 0x1028#64)
      128 128 (sgGlobal288.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1028#64 128
    localInput288 sgGlobal287 signLocal288.res localInputWords288 sgGlobalWords287
    (literalWords signLocal288.res.st.mem) signLocal288 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees288 s

def localInputWords289 : List (Word × Word) := [(0x101048#64, 0x0#64), (0x101050#64, 0x0#64), (0xfffba0#64, 0x167011350032d50#64)]
def localInput289 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffba3#64)).set .x6 (.c 0x101048#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords289, []⟩

shrincs_block signLocal289 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput289

def sgGlobalWords289 : List (Word × Word) :=
  literalWords signLocal289.res.st.mem ++ sgGlobalWords288
def sgGlobal289 : SymState :=
  { signLocal289.res.st with mem := literalMem sgGlobalWords289 }

theorem local_agrees289 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords289 sgGlobalWords288 = true := by decide +kernel

theorem sparse_step289 (s : MachineState) :
    Steps signDecoderImage (sgGlobal288.toState s 0x1028#64)
      128 128 (sgGlobal289.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1020#64 128
    localInput289 sgGlobal288 signLocal289.res localInputWords289 sgGlobalWords288
    (literalWords signLocal289.res.st.mem) signLocal289 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees289 s

def localInputWords290 : List (Word × Word) := [(0x101050#64, 0x67#64), (0x101058#64, 0x0#64), (0x101060#64, 0x0#64), (0xfffba0#64, 0x167011350032d50#64), (0xfffba8#64, 0x6fe07015cc4060f#64)]
def localInput290 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffba7#64)).set .x6 (.c 0x101057#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords290, []⟩

shrincs_block signLocal290 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput290

def sgGlobalWords290 : List (Word × Word) :=
  literalWords signLocal290.res.st.mem ++ sgGlobalWords289
def sgGlobal290 : SymState :=
  { signLocal290.res.st with mem := literalMem sgGlobalWords290 }

theorem local_agrees290 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords290 sgGlobalWords289 = true := by decide +kernel

theorem sparse_step290 (s : MachineState) :
    Steps signDecoderImage (sgGlobal289.toState s 0x1020#64)
      128 128 (sgGlobal290.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput290 sgGlobal289 signLocal290.res localInputWords290 sgGlobalWords289
    (literalWords signLocal290.res.st.mem) signLocal290 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees290 s

def localInputWords291 : List (Word × Word) := [(0x101060#64, 0x5cc400#64), (0x101068#64, 0x0#64), (0x101070#64, 0x0#64), (0xfffba8#64, 0x6fe07015cc4060f#64), (0xfffbb0#64, 0xd406ffffffffffe0#64)]
def localInput291 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbac#64)).set .x6 (.c 0x101065#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords291, []⟩

shrincs_block signLocal291 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput291

def sgGlobalWords291 : List (Word × Word) :=
  literalWords signLocal291.res.st.mem ++ sgGlobalWords290
def sgGlobal291 : SymState :=
  { signLocal291.res.st with mem := literalMem sgGlobalWords291 }

theorem local_agrees291 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords291 sgGlobalWords290 = true := by decide +kernel

theorem sparse_step291 (s : MachineState) :
    Steps signDecoderImage (sgGlobal290.toState s 0x1030#64)
      128 128 (sgGlobal291.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput291 sgGlobal290 signLocal291.res localInputWords291 sgGlobalWords290
    (literalWords signLocal291.res.st.mem) signLocal291 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees291 s

def localInputWords292 : List (Word × Word) := [(0x101070#64, 0xe00600#64), (0x101078#64, 0x0#64), (0x101080#64, 0x0#64), (0xfffbb0#64, 0xd406ffffffffffe0#64), (0xfffbb8#64, 0x33003315820075c#64)]
def localInput292 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbb2#64)).set .x6 (.c 0x101073#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x29 (.c 0xff#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords292, []⟩

shrincs_block signLocal292 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput292

def sgGlobalWords292 : List (Word × Word) :=
  literalWords signLocal292.res.st.mem ++ sgGlobalWords291
def sgGlobal292 : SymState :=
  { signLocal292.res.st with mem := literalMem sgGlobalWords292 }

theorem local_agrees292 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords292 sgGlobalWords291 = true := by decide +kernel

theorem sparse_step292 (s : MachineState) :
    Steps signDecoderImage (sgGlobal291.toState s 0x1030#64)
      128 128 (sgGlobal292.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput292 sgGlobal291 signLocal292.res localInputWords292 sgGlobalWords291
    (literalWords signLocal292.res.st.mem) signLocal292 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees292 s

def localInputWords293 : List (Word × Word) := [(0x101080#64, 0x20#64), (0x101088#64, 0x0#64), (0xfffbb8#64, 0x33003315820075c#64)]
def localInput293 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbbb#64)).set .x6 (.c 0x101081#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x20#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords293, []⟩

shrincs_block signLocal293 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput293

def sgGlobalWords293 : List (Word × Word) :=
  literalWords signLocal293.res.st.mem ++ sgGlobalWords292
def sgGlobal293 : SymState :=
  { signLocal293.res.st with mem := literalMem sgGlobalWords293 }

theorem local_agrees293 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords293 sgGlobalWords292 = true := by decide +kernel

theorem sparse_step293 (s : MachineState) :
    Steps signDecoderImage (sgGlobal292.toState s 0x1038#64)
      128 128 (sgGlobal293.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput293 sgGlobal292 signLocal293.res localInputWords293 sgGlobalWords292
    (literalWords signLocal293.res.st.mem) signLocal293 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees293 s

def localInputWords294 : List (Word × Word) := [(0x101088#64, 0x330#64), (0x101090#64, 0x0#64), (0x101098#64, 0x0#64), (0xfffbc0#64, 0x3015cf206002201#64)]
def localInput294 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbc0#64)).set .x6 (.c 0x10108f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords294, []⟩

shrincs_block signLocal294 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput294

def sgGlobalWords294 : List (Word × Word) :=
  literalWords signLocal294.res.st.mem ++ sgGlobalWords293
def sgGlobal294 : SymState :=
  { signLocal294.res.st with mem := literalMem sgGlobalWords294 }

theorem local_agrees294 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords294 sgGlobalWords293 = true := by decide +kernel

theorem sparse_step294 (s : MachineState) :
    Steps signDecoderImage (sgGlobal293.toState s 0x1020#64)
      128 128 (sgGlobal294.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput294 sgGlobal293 signLocal294.res localInputWords294 sgGlobalWords293
    (literalWords signLocal294.res.st.mem) signLocal294 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees294 s

def localInputWords295 : List (Word × Word) := [(0x101098#64, 0x0#64), (0x1010a0#64, 0x0#64), (0x1010a8#64, 0x0#64), (0xfffbc0#64, 0x3015cf206002201#64)]
def localInput295 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbc3#64)).set .x6 (.c 0x10109e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords295, []⟩

shrincs_block signLocal295 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput295

def sgGlobalWords295 : List (Word × Word) :=
  literalWords signLocal295.res.st.mem ++ sgGlobalWords294
def sgGlobal295 : SymState :=
  { signLocal295.res.st with mem := literalMem sgGlobalWords295 }

theorem local_agrees295 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords295 sgGlobalWords294 = true := by decide +kernel

theorem sparse_step295 (s : MachineState) :
    Steps signDecoderImage (sgGlobal294.toState s 0x1040#64)
      128 128 (sgGlobal295.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput295 sgGlobal294 signLocal295.res localInputWords295 sgGlobalWords294
    (literalWords signLocal295.res.st.mem) signLocal295 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees295 s

def localInputWords296 : List (Word × Word) := [(0x1010a8#64, 0x3#64), (0x1010b0#64, 0x0#64), (0x1010b8#64, 0x0#64), (0xfffbc8#64, 0x5cf4060502#64)]
def localInput296 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbc8#64)).set .x6 (.c 0x1010ac#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords296, []⟩

shrincs_block signLocal296 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput296

def sgGlobalWords296 : List (Word × Word) :=
  literalWords signLocal296.res.st.mem ++ sgGlobalWords295
def sgGlobal296 : SymState :=
  { signLocal296.res.st with mem := literalMem sgGlobalWords296 }

theorem local_agrees296 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords296 sgGlobalWords295 = true := by decide +kernel

theorem sparse_step296 (s : MachineState) :
    Steps signDecoderImage (sgGlobal295.toState s 0x1020#64)
      128 128 (sgGlobal296.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput296 sgGlobal295 signLocal296.res localInputWords296 sgGlobalWords295
    (literalWords signLocal296.res.st.mem) signLocal296 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees296 s

def localInputWords297 : List (Word × Word) := [(0x1010b8#64, 0xf400#64), (0x1010c0#64, 0x0#64), (0x1010c8#64, 0x0#64), (0xfffbc8#64, 0x5cf4060502#64)]
def localInput297 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbcd#64)).set .x6 (.c 0x1010ba#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5c#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords297, []⟩

shrincs_block signLocal297 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput297

def sgGlobalWords297 : List (Word × Word) :=
  literalWords signLocal297.res.st.mem ++ sgGlobalWords296
def sgGlobal297 : SymState :=
  { signLocal297.res.st with mem := literalMem sgGlobalWords297 }

theorem local_agrees297 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords297 sgGlobalWords296 = true := by decide +kernel

theorem sparse_step297 (s : MachineState) :
    Steps signDecoderImage (sgGlobal296.toState s 0x1030#64)
      128 128 (sgGlobal297.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput297 sgGlobal296 signLocal297.res localInputWords297 sgGlobalWords296
    (literalWords signLocal297.res.st.mem) signLocal297 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees297 s

def localInputWords298 : List (Word × Word) := [(0x1010c8#64, 0x0#64), (0x1010d0#64, 0x0#64), (0xfffbc8#64, 0x5cf4060502#64), (0xfffbd0#64, 0x0#64)]
def localInput298 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbcf#64)).set .x6 (.c 0x1010c9#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords298, []⟩

shrincs_block signLocal298 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput298

def sgGlobalWords298 : List (Word × Word) :=
  literalWords signLocal298.res.st.mem ++ sgGlobalWords297
def sgGlobal298 : SymState :=
  { signLocal298.res.st with mem := literalMem sgGlobalWords298 }

theorem local_agrees298 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords298 sgGlobalWords297 = true := by decide +kernel

theorem sparse_step298 (s : MachineState) :
    Steps signDecoderImage (sgGlobal297.toState s 0x1030#64)
      128 128 (sgGlobal298.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput298 sgGlobal297 signLocal298.res localInputWords298 sgGlobalWords297
    (literalWords signLocal298.res.st.mem) signLocal298 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees298 s

def localInputWords299 : List (Word × Word) := [(0x1010d8#64, 0x0#64), (0x1010e0#64, 0x0#64), (0xfffbd0#64, 0x0#64)]
def localInput299 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbd1#64)).set .x6 (.c 0x1010d8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords299, []⟩

shrincs_block signLocal299 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput299

def sgGlobalWords299 : List (Word × Word) :=
  literalWords signLocal299.res.st.mem ++ sgGlobalWords298
def sgGlobal299 : SymState :=
  { signLocal299.res.st with mem := literalMem sgGlobalWords299 }

theorem local_agrees299 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords299 sgGlobalWords298 = true := by decide +kernel

theorem sparse_step299 (s : MachineState) :
    Steps signDecoderImage (sgGlobal298.toState s 0x1030#64)
      128 128 (sgGlobal299.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput299 sgGlobal298 signLocal299.res localInputWords299 sgGlobalWords298
    (literalWords signLocal299.res.st.mem) signLocal299 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees299 s

def localInputWords300 : List (Word × Word) := [(0x1010e8#64, 0x0#64), (0x1010f0#64, 0x0#64), (0xfffbd0#64, 0x0#64)]
def localInput300 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffbd2#64)).set .x6 (.c 0x1010e8#64)).set .x7 (.c 0x101810#64), literalMem localInputWords300, []⟩

shrincs_block signLocal300 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput300

def sgGlobalWords300 : List (Word × Word) :=
  literalWords signLocal300.res.st.mem ++ sgGlobalWords299
def sgGlobal300 : SymState :=
  { signLocal300.res.st with mem := literalMem sgGlobalWords300 }

theorem local_agrees300 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords300 sgGlobalWords299 = true := by decide +kernel

theorem sparse_step300 (s : MachineState) :
    Steps signDecoderImage (sgGlobal299.toState s 0x1040#64)
      128 128 (sgGlobal300.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput300 sgGlobal299 signLocal300.res localInputWords300 sgGlobalWords299
    (literalWords signLocal300.res.st.mem) signLocal300 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees300 s

def localInputWords301 : List (Word × Word) := [(0x1010f0#64, 0x0#64), (0x1010f8#64, 0x0#64), (0x101100#64, 0x0#64), (0xfffbd0#64, 0x0#64)]
def localInput301 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbd4#64)).set .x6 (.c 0x1010f7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords301, []⟩

shrincs_block signLocal301 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput301

def sgGlobalWords301 : List (Word × Word) :=
  literalWords signLocal301.res.st.mem ++ sgGlobalWords300
def sgGlobal301 : SymState :=
  { signLocal301.res.st with mem := literalMem sgGlobalWords301 }

theorem local_agrees301 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords301 sgGlobalWords300 = true := by decide +kernel

theorem sparse_step301 (s : MachineState) :
    Steps signDecoderImage (sgGlobal300.toState s 0x1040#64)
      128 128 (sgGlobal301.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput301 sgGlobal300 signLocal301.res localInputWords301 sgGlobalWords300
    (literalWords signLocal301.res.st.mem) signLocal301 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees301 s

def localInputWords302 : List (Word × Word) := [(0x101100#64, 0x0#64), (0x101108#64, 0x0#64), (0x101110#64, 0x0#64), (0xfffbd0#64, 0x0#64)]
def localInput302 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbd6#64)).set .x6 (.c 0x101106#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords302, []⟩

shrincs_block signLocal302 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput302

def sgGlobalWords302 : List (Word × Word) :=
  literalWords signLocal302.res.st.mem ++ sgGlobalWords301
def sgGlobal302 : SymState :=
  { signLocal302.res.st with mem := literalMem sgGlobalWords302 }

theorem local_agrees302 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords302 sgGlobalWords301 = true := by decide +kernel

theorem sparse_step302 (s : MachineState) :
    Steps signDecoderImage (sgGlobal301.toState s 0x1040#64)
      128 128 (sgGlobal302.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput302 sgGlobal301 signLocal302.res localInputWords302 sgGlobalWords301
    (literalWords signLocal302.res.st.mem) signLocal302 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees302 s

def localInputWords303 : List (Word × Word) := [(0x101110#64, 0x0#64), (0x101118#64, 0x0#64), (0x101120#64, 0x0#64), (0xfffbd8#64, 0x0#64)]
def localInput303 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbd8#64)).set .x6 (.c 0x101115#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords303, []⟩

shrincs_block signLocal303 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput303

def sgGlobalWords303 : List (Word × Word) :=
  literalWords signLocal303.res.st.mem ++ sgGlobalWords302
def sgGlobal303 : SymState :=
  { signLocal303.res.st with mem := literalMem sgGlobalWords303 }

theorem local_agrees303 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords303 sgGlobalWords302 = true := by decide +kernel

theorem sparse_step303 (s : MachineState) :
    Steps signDecoderImage (sgGlobal302.toState s 0x1040#64)
      128 128 (sgGlobal303.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput303 sgGlobal302 signLocal303.res localInputWords303 sgGlobalWords302
    (literalWords signLocal303.res.st.mem) signLocal303 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees303 s

def localInputWords304 : List (Word × Word) := [(0x101120#64, 0x0#64), (0x101128#64, 0x0#64), (0x101130#64, 0x0#64), (0xfffbd8#64, 0x0#64)]
def localInput304 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbda#64)).set .x6 (.c 0x101124#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords304, []⟩

shrincs_block signLocal304 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput304

def sgGlobalWords304 : List (Word × Word) :=
  literalWords signLocal304.res.st.mem ++ sgGlobalWords303
def sgGlobal304 : SymState :=
  { signLocal304.res.st with mem := literalMem sgGlobalWords304 }

theorem local_agrees304 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords304 sgGlobalWords303 = true := by decide +kernel

theorem sparse_step304 (s : MachineState) :
    Steps signDecoderImage (sgGlobal303.toState s 0x1040#64)
      128 128 (sgGlobal304.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput304 sgGlobal303 signLocal304.res localInputWords304 sgGlobalWords303
    (literalWords signLocal304.res.st.mem) signLocal304 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees304 s

def localInputWords305 : List (Word × Word) := [(0x101130#64, 0x0#64), (0x101138#64, 0x0#64), (0x101140#64, 0x0#64), (0xfffbd8#64, 0x0#64)]
def localInput305 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbdc#64)).set .x6 (.c 0x101133#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords305, []⟩

shrincs_block signLocal305 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput305

def sgGlobalWords305 : List (Word × Word) :=
  literalWords signLocal305.res.st.mem ++ sgGlobalWords304
def sgGlobal305 : SymState :=
  { signLocal305.res.st with mem := literalMem sgGlobalWords305 }

theorem local_agrees305 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords305 sgGlobalWords304 = true := by decide +kernel

theorem sparse_step305 (s : MachineState) :
    Steps signDecoderImage (sgGlobal304.toState s 0x1040#64)
      128 128 (sgGlobal305.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput305 sgGlobal304 signLocal305.res localInputWords305 sgGlobalWords304
    (literalWords signLocal305.res.st.mem) signLocal305 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees305 s

def localInputWords306 : List (Word × Word) := [(0x101140#64, 0x0#64), (0x101148#64, 0x0#64), (0x101150#64, 0x0#64), (0xfffbd8#64, 0x0#64)]
def localInput306 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbde#64)).set .x6 (.c 0x101142#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords306, []⟩

shrincs_block signLocal306 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput306

def sgGlobalWords306 : List (Word × Word) :=
  literalWords signLocal306.res.st.mem ++ sgGlobalWords305
def sgGlobal306 : SymState :=
  { signLocal306.res.st with mem := literalMem sgGlobalWords306 }

theorem local_agrees306 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords306 sgGlobalWords305 = true := by decide +kernel

theorem sparse_step306 (s : MachineState) :
    Steps signDecoderImage (sgGlobal305.toState s 0x1040#64)
      128 128 (sgGlobal306.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput306 sgGlobal305 signLocal306.res localInputWords306 sgGlobalWords305
    (literalWords signLocal306.res.st.mem) signLocal306 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees306 s

def localInputWords307 : List (Word × Word) := [(0x101150#64, 0x0#64), (0x101158#64, 0x0#64), (0xfffbe0#64, 0xff01800000000000#64)]
def localInput307 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbe0#64)).set .x6 (.c 0x101151#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords307, []⟩

shrincs_block signLocal307 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput307

def sgGlobalWords307 : List (Word × Word) :=
  literalWords signLocal307.res.st.mem ++ sgGlobalWords306
def sgGlobal307 : SymState :=
  { signLocal307.res.st with mem := literalMem sgGlobalWords307 }

theorem local_agrees307 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords307 sgGlobalWords306 = true := by decide +kernel

theorem sparse_step307 (s : MachineState) :
    Steps signDecoderImage (sgGlobal306.toState s 0x1040#64)
      128 128 (sgGlobal307.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1018#64 128
    localInput307 sgGlobal306 signLocal307.res localInputWords307 sgGlobalWords306
    (literalWords signLocal307.res.st.mem) signLocal307 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees307 s

def localInputWords308 : List (Word × Word) := [(0x101160#64, 0x0#64), (0x101168#64, 0x0#64), (0xfffbe0#64, 0xff01800000000000#64)]
def localInput308 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffbe2#64)).set .x6 (.c 0x101160#64)).set .x7 (.c 0x101810#64), literalMem localInputWords308, []⟩

shrincs_block signLocal308 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput308

def sgGlobalWords308 : List (Word × Word) :=
  literalWords signLocal308.res.st.mem ++ sgGlobalWords307
def sgGlobal308 : SymState :=
  { signLocal308.res.st with mem := literalMem sgGlobalWords308 }

theorem local_agrees308 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords308 sgGlobalWords307 = true := by decide +kernel

theorem sparse_step308 (s : MachineState) :
    Steps signDecoderImage (sgGlobal307.toState s 0x1018#64)
      128 128 (sgGlobal308.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput308 sgGlobal307 signLocal308.res localInputWords308 sgGlobalWords307
    (literalWords signLocal308.res.st.mem) signLocal308 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees308 s

def localInputWords309 : List (Word × Word) := [(0x101168#64, 0x0#64), (0x101170#64, 0x0#64), (0x101178#64, 0x0#64), (0xfffbe0#64, 0xff01800000000000#64)]
def localInput309 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbe3#64)).set .x6 (.c 0x10116f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords309, []⟩

shrincs_block signLocal309 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput309

def sgGlobalWords309 : List (Word × Word) :=
  literalWords signLocal309.res.st.mem ++ sgGlobalWords308
def sgGlobal309 : SymState :=
  { signLocal309.res.st with mem := literalMem sgGlobalWords309 }

theorem local_agrees309 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords309 sgGlobalWords308 = true := by decide +kernel

theorem sparse_step309 (s : MachineState) :
    Steps signDecoderImage (sgGlobal308.toState s 0x1030#64)
      128 128 (sgGlobal309.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput309 sgGlobal308 signLocal309.res localInputWords309 sgGlobalWords308
    (literalWords signLocal309.res.st.mem) signLocal309 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees309 s

def localInputWords310 : List (Word × Word) := [(0x101178#64, 0x0#64), (0x101180#64, 0x0#64), (0x101188#64, 0x0#64), (0xfffbe0#64, 0xff01800000000000#64), (0xfffbe8#64, 0x202020101010101#64)]
def localInput310 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbe5#64)).set .x6 (.c 0x10117e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords310, []⟩

shrincs_block signLocal310 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput310

def sgGlobalWords310 : List (Word × Word) :=
  literalWords signLocal310.res.st.mem ++ sgGlobalWords309
def sgGlobal310 : SymState :=
  { signLocal310.res.st with mem := literalMem sgGlobalWords310 }

theorem local_agrees310 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords310 sgGlobalWords309 = true := by decide +kernel

theorem sparse_step310 (s : MachineState) :
    Steps signDecoderImage (sgGlobal309.toState s 0x1030#64)
      128 128 (sgGlobal310.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput310 sgGlobal309 signLocal310.res localInputWords310 sgGlobalWords309
    (literalWords signLocal310.res.st.mem) signLocal310 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees310 s

def localInputWords311 : List (Word × Word) := [(0x101188#64, 0x1010101#64), (0x101190#64, 0x0#64), (0xfffbe8#64, 0x202020101010101#64), (0xfffbf0#64, 0x3030303030202ff#64), (0xfffbf8#64, 0x50404040404ff04#64)]
def localInput311 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbec#64)).set .x6 (.c 0x10118c#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords311, []⟩

shrincs_block signLocal311 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput311

def sgGlobalWords311 : List (Word × Word) :=
  literalWords signLocal311.res.st.mem ++ sgGlobalWords310
def sgGlobal311 : SymState :=
  { signLocal311.res.st with mem := literalMem sgGlobalWords311 }

theorem local_agrees311 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords311 sgGlobalWords310 = true := by decide +kernel

theorem sparse_step311 (s : MachineState) :
    Steps signDecoderImage (sgGlobal310.toState s 0x1020#64)
      128 128 (sgGlobal311.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput311 sgGlobal310 signLocal311.res localInputWords311 sgGlobalWords310
    (literalWords signLocal311.res.st.mem) signLocal311 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees311 s

def localInputWords312 : List (Word × Word) := [(0x101198#64, 0x0#64), (0x1011a0#64, 0x0#64), (0xfffbf8#64, 0x50404040404ff04#64), (0xfffc00#64, 0x505050505ff0505#64)]
def localInput312 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffbfa#64)).set .x6 (.c 0x101198#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xff#64)).set .x29 (.c 0x4#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords312, []⟩

shrincs_block signLocal312 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput312

def sgGlobalWords312 : List (Word × Word) :=
  literalWords signLocal312.res.st.mem ++ sgGlobalWords311
def sgGlobal312 : SymState :=
  { signLocal312.res.st with mem := literalMem sgGlobalWords312 }

theorem local_agrees312 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords312 sgGlobalWords311 = true := by decide +kernel

theorem sparse_step312 (s : MachineState) :
    Steps signDecoderImage (sgGlobal311.toState s 0x1020#64)
      128 128 (sgGlobal312.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput312 sgGlobal311 signLocal312.res localInputWords312 sgGlobalWords311
    (literalWords signLocal312.res.st.mem) signLocal312 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees312 s

def localInputWords313 : List (Word × Word) := [(0x1011a0#64, 0x5050505#64), (0x1011a8#64, 0x0#64), (0xfffc08#64, 0x6060606ff060606#64), (0xfffc10#64, 0x80807ff07070707#64)]
def localInput313 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc08#64)).set .x6 (.c 0x1011a4#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0x5#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords313, []⟩

shrincs_block signLocal313 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput313

def sgGlobalWords313 : List (Word × Word) :=
  literalWords signLocal313.res.st.mem ++ sgGlobalWords312
def sgGlobal313 : SymState :=
  { signLocal313.res.st with mem := literalMem sgGlobalWords313 }

theorem local_agrees313 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords313 sgGlobalWords312 = true := by decide +kernel

theorem sparse_step313 (s : MachineState) :
    Steps signDecoderImage (sgGlobal312.toState s 0x1030#64)
      128 128 (sgGlobal313.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput313 sgGlobal312 signLocal313.res localInputWords313 sgGlobalWords312
    (literalWords signLocal313.res.st.mem) signLocal313 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees313 s

def localInputWords314 : List (Word × Word) := [(0x1011b0#64, 0x0#64), (0x1011b8#64, 0x0#64), (0xfffc10#64, 0x80807ff07070707#64), (0xfffc18#64, 0x909ff0909080808#64), (0xfffc20#64, 0xbff0a0a0a0a0a09#64)]
def localInput314 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc16#64)).set .x6 (.c 0x1011b0#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xff#64)).set .x29 (.c 0x7#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords314, []⟩

shrincs_block signLocal314 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput314

def sgGlobalWords314 : List (Word × Word) :=
  literalWords signLocal314.res.st.mem ++ sgGlobalWords313
def sgGlobal314 : SymState :=
  { signLocal314.res.st with mem := literalMem sgGlobalWords314 }

theorem local_agrees314 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords314 sgGlobalWords313 = true := by decide +kernel

theorem sparse_step314 (s : MachineState) :
    Steps signDecoderImage (sgGlobal313.toState s 0x1030#64)
      128 128 (sgGlobal314.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput314 sgGlobal313 signLocal314.res localInputWords314 sgGlobalWords313
    (literalWords signLocal314.res.st.mem) signLocal314 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees314 s

def localInputWords315 : List (Word × Word) := [(0x1011b8#64, 0xa0a090909#64), (0x1011c0#64, 0x0#64), (0x1011c8#64, 0x0#64), (0xfffc20#64, 0xbff0a0a0a0a0a09#64), (0xfffc28#64, 0xff0c0c0b0b0b0b0b#64), (0xfffc30#64, 0xd0d0c0c0c0c0c0c#64)]
def localInput315 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc23#64)).set .x6 (.c 0x1011bd#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0xa#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords315, []⟩

shrincs_block signLocal315 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput315

def sgGlobalWords315 : List (Word × Word) :=
  literalWords signLocal315.res.st.mem ++ sgGlobalWords314
def sgGlobal315 : SymState :=
  { signLocal315.res.st with mem := literalMem sgGlobalWords315 }

theorem local_agrees315 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords315 sgGlobalWords314 = true := by decide +kernel

theorem sparse_step315 (s : MachineState) :
    Steps signDecoderImage (sgGlobal314.toState s 0x1040#64)
      128 128 (sgGlobal315.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput315 sgGlobal314 signLocal315.res localInputWords315 sgGlobalWords314
    (literalWords signLocal315.res.st.mem) signLocal315 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees315 s

def localInputWords316 : List (Word × Word) := [(0x1011c8#64, 0xc#64), (0x1011d0#64, 0x0#64), (0xfffc30#64, 0xd0d0c0c0c0c0c0c#64), (0xfffc38#64, 0xe0e0d0d0d0d0dff#64)]
def localInput316 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc31#64)).set .x6 (.c 0x1011c9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x29 (.c 0xc#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords316, []⟩

shrincs_block signLocal316 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput316

def sgGlobalWords316 : List (Word × Word) :=
  literalWords signLocal316.res.st.mem ++ sgGlobalWords315
def sgGlobal316 : SymState :=
  { signLocal316.res.st with mem := literalMem sgGlobalWords316 }

theorem local_agrees316 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords316 sgGlobalWords315 = true := by decide +kernel

theorem sparse_step316 (s : MachineState) :
    Steps signDecoderImage (sgGlobal315.toState s 0x1040#64)
      128 128 (sgGlobal316.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1028#64 128
    localInput316 sgGlobal315 signLocal316.res localInputWords316 sgGlobalWords315
    (literalWords signLocal316.res.st.mem) signLocal316 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees316 s

def localInputWords317 : List (Word × Word) := [(0x1011d0#64, 0xd0d0d0d0d#64), (0x1011d8#64, 0x0#64), (0x1011e0#64, 0x0#64), (0xfffc38#64, 0xe0e0d0d0d0d0dff#64), (0xfffc40#64, 0xf0f0f0f0e0eff0e#64), (0xfffc48#64, 0x1111111010ff1010#64)]
def localInput317 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc3e#64)).set .x6 (.c 0x1011d5#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords317, []⟩

shrincs_block signLocal317 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput317

def sgGlobalWords317 : List (Word × Word) :=
  literalWords signLocal317.res.st.mem ++ sgGlobalWords316
def sgGlobal317 : SymState :=
  { signLocal317.res.st with mem := literalMem sgGlobalWords317 }

theorem local_agrees317 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords317 sgGlobalWords316 = true := by decide +kernel

theorem sparse_step317 (s : MachineState) :
    Steps signDecoderImage (sgGlobal316.toState s 0x1028#64)
      128 128 (sgGlobal317.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1028#64 128
    localInput317 sgGlobal316 signLocal317.res localInputWords317 sgGlobalWords316
    (literalWords signLocal317.res.st.mem) signLocal317 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees317 s

def localInputWords318 : List (Word × Word) := [(0x1011e0#64, 0x10#64), (0x1011e8#64, 0x0#64), (0xfffc48#64, 0x1111111010ff1010#64), (0xfffc50#64, 0x13121212ff121211#64), (0xfffc58#64, 0x141313ff13131313#64)]
def localInput318 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc4c#64)).set .x6 (.c 0x1011e1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords318, []⟩

shrincs_block signLocal318 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput318

def sgGlobalWords318 : List (Word × Word) :=
  literalWords signLocal318.res.st.mem ++ sgGlobalWords317
def sgGlobal318 : SymState :=
  { signLocal318.res.st with mem := literalMem sgGlobalWords318 }

theorem local_agrees318 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords318 sgGlobalWords317 = true := by decide +kernel

theorem sparse_step318 (s : MachineState) :
    Steps signDecoderImage (sgGlobal317.toState s 0x1028#64)
      128 128 (sgGlobal318.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput318 sgGlobal317 signLocal318.res localInputWords318 sgGlobalWords317
    (literalWords signLocal318.res.st.mem) signLocal318 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees318 s

def localInputWords319 : List (Word × Word) := [(0x1011e8#64, 0x131313121212#64), (0x1011f0#64, 0x0#64), (0x1011f8#64, 0x0#64), (0xfffc58#64, 0x141313ff13131313#64), (0xfffc60#64, 0x1514ff1414141414#64)]
def localInput319 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffc5a#64)).set .x6 (.c 0x1011ee#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x13#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords319, []⟩

shrincs_block signLocal319 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput319

def sgGlobalWords319 : List (Word × Word) :=
  literalWords signLocal319.res.st.mem ++ sgGlobalWords318
def sgGlobal319 : SymState :=
  { signLocal319.res.st with mem := literalMem sgGlobalWords319 }

theorem local_agrees319 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords319 sgGlobalWords318 = true := by decide +kernel

theorem sparse_step319 (s : MachineState) :
    Steps signDecoderImage (sgGlobal318.toState s 0x1038#64)
      128 128 (sgGlobal319.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput319 sgGlobal318 signLocal319.res localInputWords319 sgGlobalWords318
    (literalWords signLocal319.res.st.mem) signLocal319 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees319 s

theorem sign_sparse_steps_319 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      40960 40960 (sgGlobal319.toState s 0x1038#64) := by
  have previous := sign_sparse_steps_287 s
  have h288 := sparse_step288 s
  have h289 := sparse_step289 s
  have h290 := sparse_step290 s
  have h291 := sparse_step291 s
  have h292 := sparse_step292 s
  have h293 := sparse_step293 s
  have h294 := sparse_step294 s
  have h295 := sparse_step295 s
  have h296 := sparse_step296 s
  have h297 := sparse_step297 s
  have h298 := sparse_step298 s
  have h299 := sparse_step299 s
  have h300 := sparse_step300 s
  have h301 := sparse_step301 s
  have h302 := sparse_step302 s
  have h303 := sparse_step303 s
  have h304 := sparse_step304 s
  have h305 := sparse_step305 s
  have h306 := sparse_step306 s
  have h307 := sparse_step307 s
  have h308 := sparse_step308 s
  have h309 := sparse_step309 s
  have h310 := sparse_step310 s
  have h311 := sparse_step311 s
  have h312 := sparse_step312 s
  have h313 := sparse_step313 s
  have h314 := sparse_step314 s
  have h315 := sparse_step315 s
  have h316 := sparse_step316 s
  have h317 := sparse_step317 s
  have h318 := sparse_step318 s
  have h319 := sparse_step319 s
  exact (previous.trans (h288.trans (h289.trans (h290.trans (h291.trans (h292.trans (h293.trans (h294.trans (h295.trans (h296.trans (h297.trans (h298.trans (h299.trans (h300.trans (h301.trans (h302.trans (h303.trans (h304.trans (h305.trans (h306.trans (h307.trans (h308.trans (h309.trans (h310.trans (h311.trans (h312.trans (h313.trans (h314.trans (h315.trans (h316.trans (h317.trans (h318.trans h319))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
