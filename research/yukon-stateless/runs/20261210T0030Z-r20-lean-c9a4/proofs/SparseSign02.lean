import SparseSign01

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords32 : List (Word × Word) := [(0x1001c8#64, 0x60#64), (0x1001d0#64, 0x0#64), (0xfff730#64, 0x5d84060f01620112#64)]
def localInput32 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff730#64)).set .x6 (.c 0x1001c9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x60#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords32, []⟩

shrincs_block signLocal32 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput32

def sgGlobalWords32 : List (Word × Word) :=
  literalWords signLocal32.res.st.mem ++ sgGlobalWords31
def sgGlobal32 : SymState :=
  { signLocal32.res.st with mem := literalMem sgGlobalWords32 }

theorem local_agrees32 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords32 sgGlobalWords31 = true := by decide +kernel

theorem sparse_step32 (s : MachineState) :
    Steps signDecoderImage (sgGlobal31.toState s 0x1020#64)
      128 128 (sgGlobal32.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1010#64 128
    localInput32 sgGlobal31 signLocal32.res localInputWords32 sgGlobalWords31
    (literalWords signLocal32.res.st.mem) signLocal32 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees32 s

def localInputWords33 : List (Word × Word) := [(0x1001d8#64, 0x0#64), (0x1001e0#64, 0x0#64), (0xfff730#64, 0x5d84060f01620112#64)]
def localInput33 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff733#64)).set .x6 (.c 0x1001d8#64)).set .x7 (.c 0x101810#64), literalMem localInputWords33, []⟩

shrincs_block signLocal33 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput33

def sgGlobalWords33 : List (Word × Word) :=
  literalWords signLocal33.res.st.mem ++ sgGlobalWords32
def sgGlobal33 : SymState :=
  { signLocal33.res.st with mem := literalMem sgGlobalWords33 }

theorem local_agrees33 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords33 sgGlobalWords32 = true := by decide +kernel

theorem sparse_step33 (s : MachineState) :
    Steps signDecoderImage (sgGlobal32.toState s 0x1010#64)
      128 128 (sgGlobal33.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1030#64 128
    localInput33 sgGlobal32 signLocal33.res localInputWords33 sgGlobalWords32
    (literalWords signLocal33.res.st.mem) signLocal33 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees33 s

def localInputWords34 : List (Word × Word) := [(0x1001e0#64, 0x5d8400#64), (0x1001e8#64, 0x0#64), (0x1001f0#64, 0x0#64), (0xfff738#64, 0xc4060f80020e0701#64)]
def localInput34 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff738#64)).set .x6 (.c 0x1001e6#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords34, []⟩

shrincs_block signLocal34 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput34

def sgGlobalWords34 : List (Word × Word) :=
  literalWords signLocal34.res.st.mem ++ sgGlobalWords33
def sgGlobal34 : SymState :=
  { signLocal34.res.st with mem := literalMem sgGlobalWords34 }

theorem local_agrees34 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords34 sgGlobalWords33 = true := by decide +kernel

theorem sparse_step34 (s : MachineState) :
    Steps signDecoderImage (sgGlobal33.toState s 0x1030#64)
      128 128 (sgGlobal34.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput34 sgGlobal33 signLocal34.res localInputWords34 sgGlobalWords33
    (literalWords signLocal34.res.st.mem) signLocal34 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees34 s

def localInputWords35 : List (Word × Word) := [(0x1001f0#64, 0xf800200#64), (0x1001f8#64, 0x0#64), (0x100200#64, 0x0#64), (0xfff738#64, 0xc4060f80020e0701#64), (0xfff740#64, 0x108034858c0075d#64)]
def localInput35 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff73e#64)).set .x6 (.c 0x1001f4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords35, []⟩

shrincs_block signLocal35 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput35

def sgGlobalWords35 : List (Word × Word) :=
  literalWords signLocal35.res.st.mem ++ sgGlobalWords34
def sgGlobal35 : SymState :=
  { signLocal35.res.st with mem := literalMem sgGlobalWords35 }

theorem local_agrees35 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords35 sgGlobalWords34 = true := by decide +kernel

theorem sparse_step35 (s : MachineState) :
    Steps signDecoderImage (sgGlobal34.toState s 0x1030#64)
      128 128 (sgGlobal35.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput35 sgGlobal34 signLocal35.res localInputWords35 sgGlobalWords34
    (literalWords signLocal35.res.st.mem) signLocal35 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees35 s

def localInputWords36 : List (Word × Word) := [(0x100200#64, 0x58c0#64), (0x100208#64, 0x0#64), (0xfff740#64, 0x108034858c0075d#64), (0xfff748#64, 0x3015e3c06000b01#64)]
def localInput36 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff744#64)).set .x6 (.c 0x100202#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords36, []⟩

shrincs_block signLocal36 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput36

def sgGlobalWords36 : List (Word × Word) :=
  literalWords signLocal36.res.st.mem ++ sgGlobalWords35
def sgGlobal36 : SymState :=
  { signLocal36.res.st with mem := literalMem sgGlobalWords36 }

theorem local_agrees36 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords36 sgGlobalWords35 = true := by decide +kernel

theorem sparse_step36 (s : MachineState) :
    Steps signDecoderImage (sgGlobal35.toState s 0x1028#64)
      128 128 (sgGlobal36.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1030#64 128
    localInput36 sgGlobal35 signLocal36.res localInputWords36 sgGlobalWords35
    (literalWords signLocal36.res.st.mem) signLocal36 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees36 s

def localInputWords37 : List (Word × Word) := [(0x100210#64, 0x0#64), (0x100218#64, 0x0#64), (0xfff748#64, 0x3015e3c06000b01#64)]
def localInput37 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff74a#64)).set .x6 (.c 0x100210#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xb#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords37, []⟩

shrincs_block signLocal37 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput37

def sgGlobalWords37 : List (Word × Word) :=
  literalWords signLocal37.res.st.mem ++ sgGlobalWords36
def sgGlobal37 : SymState :=
  { signLocal37.res.st with mem := literalMem sgGlobalWords37 }

theorem local_agrees37 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords37 sgGlobalWords36 = true := by decide +kernel

theorem sparse_step37 (s : MachineState) :
    Steps signDecoderImage (sgGlobal36.toState s 0x1030#64)
      128 128 (sgGlobal37.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput37 sgGlobal36 signLocal37.res localInputWords37 sgGlobalWords36
    (literalWords signLocal37.res.st.mem) signLocal37 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees37 s

def localInputWords38 : List (Word × Word) := [(0x100220#64, 0x0#64), (0x100228#64, 0x0#64), (0xfff748#64, 0x3015e3c06000b01#64)]
def localInput38 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff74b#64)).set .x6 (.c 0x100220#64)).set .x7 (.c 0x101810#64), literalMem localInputWords38, []⟩

shrincs_block signLocal38 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput38

def sgGlobalWords38 : List (Word × Word) :=
  literalWords signLocal38.res.st.mem ++ sgGlobalWords37
def sgGlobal38 : SymState :=
  { signLocal38.res.st with mem := literalMem sgGlobalWords38 }

theorem local_agrees38 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords38 sgGlobalWords37 = true := by decide +kernel

theorem sparse_step38 (s : MachineState) :
    Steps signDecoderImage (sgGlobal37.toState s 0x1040#64)
      128 128 (sgGlobal38.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput38 sgGlobal37 signLocal38.res localInputWords38 sgGlobalWords37
    (literalWords signLocal38.res.st.mem) signLocal38 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees38 s

def localInputWords39 : List (Word × Word) := [(0x100228#64, 0x3#64), (0x100230#64, 0x0#64), (0x100238#64, 0x0#64), (0xfff750#64, 0x6ffffffffff02fa#64), (0xfff758#64, 0x5e44#64)]
def localInput39 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff750#64)).set .x6 (.c 0x10022e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords39, []⟩

shrincs_block signLocal39 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput39

def sgGlobalWords39 : List (Word × Word) :=
  literalWords signLocal39.res.st.mem ++ sgGlobalWords38
def sgGlobal39 : SymState :=
  { signLocal39.res.st with mem := literalMem sgGlobalWords39 }

theorem local_agrees39 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords39 sgGlobalWords38 = true := by decide +kernel

theorem sparse_step39 (s : MachineState) :
    Steps signDecoderImage (sgGlobal38.toState s 0x1020#64)
      128 128 (sgGlobal39.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput39 sgGlobal38 signLocal39.res localInputWords39 sgGlobalWords38
    (literalWords signLocal39.res.st.mem) signLocal39 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees39 s

def localInputWords40 : List (Word × Word) := [(0x100238#64, 0x5e4400#64), (0x100240#64, 0x0#64), (0x100248#64, 0x0#64), (0xfff758#64, 0x5e44#64)]
def localInput40 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff75a#64)).set .x6 (.c 0x10023b#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5e#64)).set .x30 (.c 0x5#64), literalMem localInputWords40, []⟩

shrincs_block signLocal40 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput40

def sgGlobalWords40 : List (Word × Word) :=
  literalWords signLocal40.res.st.mem ++ sgGlobalWords39
def sgGlobal40 : SymState :=
  { signLocal40.res.st with mem := literalMem sgGlobalWords40 }

theorem local_agrees40 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords40 sgGlobalWords39 = true := by decide +kernel

theorem sparse_step40 (s : MachineState) :
    Steps signDecoderImage (sgGlobal39.toState s 0x1020#64)
      128 128 (sgGlobal40.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput40 sgGlobal39 signLocal40.res localInputWords40 sgGlobalWords39
    (literalWords signLocal40.res.st.mem) signLocal40 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees40 s

def localInputWords41 : List (Word × Word) := [(0x100248#64, 0x0#64), (0x100250#64, 0x0#64), (0x100258#64, 0x0#64), (0xfff758#64, 0x5e44#64)]
def localInput41 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff75c#64)).set .x6 (.c 0x10024a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords41, []⟩

shrincs_block signLocal41 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput41

def sgGlobalWords41 : List (Word × Word) :=
  literalWords signLocal41.res.st.mem ++ sgGlobalWords40
def sgGlobal41 : SymState :=
  { signLocal41.res.st with mem := literalMem sgGlobalWords41 }

theorem local_agrees41 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords41 sgGlobalWords40 = true := by decide +kernel

theorem sparse_step41 (s : MachineState) :
    Steps signDecoderImage (sgGlobal40.toState s 0x1020#64)
      128 128 (sgGlobal41.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput41 sgGlobal40 signLocal41.res localInputWords41 sgGlobalWords40
    (literalWords signLocal41.res.st.mem) signLocal41 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees41 s

def localInputWords42 : List (Word × Word) := [(0x100258#64, 0x0#64), (0x100260#64, 0x0#64), (0xfff758#64, 0x5e44#64)]
def localInput42 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff75e#64)).set .x6 (.c 0x100259#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords42, []⟩

shrincs_block signLocal42 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput42

def sgGlobalWords42 : List (Word × Word) :=
  literalWords signLocal42.res.st.mem ++ sgGlobalWords41
def sgGlobal42 : SymState :=
  { signLocal42.res.st with mem := literalMem sgGlobalWords42 }

theorem local_agrees42 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords42 sgGlobalWords41 = true := by decide +kernel

theorem sparse_step42 (s : MachineState) :
    Steps signDecoderImage (sgGlobal41.toState s 0x1020#64)
      128 128 (sgGlobal42.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput42 sgGlobal41 signLocal42.res localInputWords42 sgGlobalWords41
    (literalWords signLocal42.res.st.mem) signLocal42 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees42 s

def localInputWords43 : List (Word × Word) := [(0x100268#64, 0x0#64), (0x100270#64, 0x0#64), (0xfff760#64, 0xb0101f0030000#64)]
def localInput43 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff760#64)).set .x6 (.c 0x100268#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords43, []⟩

shrincs_block signLocal43 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput43

def sgGlobalWords43 : List (Word × Word) :=
  literalWords signLocal43.res.st.mem ++ sgGlobalWords42
def sgGlobal43 : SymState :=
  { signLocal43.res.st with mem := literalMem sgGlobalWords43 }

theorem local_agrees43 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords43 sgGlobalWords42 = true := by decide +kernel

theorem sparse_step43 (s : MachineState) :
    Steps signDecoderImage (sgGlobal42.toState s 0x1020#64)
      128 128 (sgGlobal43.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput43 sgGlobal42 signLocal43.res localInputWords43 sgGlobalWords42
    (literalWords signLocal43.res.st.mem) signLocal43 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees43 s

def localInputWords44 : List (Word × Word) := [(0x100278#64, 0x0#64), (0x100280#64, 0x0#64), (0xfff760#64, 0xb0101f0030000#64)]
def localInput44 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff761#64)).set .x6 (.c 0x100278#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords44, []⟩

shrincs_block signLocal44 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput44

def sgGlobalWords44 : List (Word × Word) :=
  literalWords signLocal44.res.st.mem ++ sgGlobalWords43
def sgGlobal44 : SymState :=
  { signLocal44.res.st with mem := literalMem sgGlobalWords44 }

theorem local_agrees44 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords44 sgGlobalWords43 = true := by decide +kernel

theorem sparse_step44 (s : MachineState) :
    Steps signDecoderImage (sgGlobal43.toState s 0x1038#64)
      128 128 (sgGlobal44.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput44 sgGlobal43 signLocal44.res localInputWords44 sgGlobalWords43
    (literalWords signLocal44.res.st.mem) signLocal44 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees44 s

def localInputWords45 : List (Word × Word) := [(0x100280#64, 0x1f0#64), (0x100288#64, 0x0#64), (0x100290#64, 0x0#64), (0xfff760#64, 0xb0101f0030000#64)]
def localInput45 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff765#64)).set .x6 (.c 0x100286#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords45, []⟩

shrincs_block signLocal45 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput45

def sgGlobalWords45 : List (Word × Word) :=
  literalWords signLocal45.res.st.mem ++ sgGlobalWords44
def sgGlobal45 : SymState :=
  { signLocal45.res.st with mem := literalMem sgGlobalWords45 }

theorem local_agrees45 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords45 sgGlobalWords44 = true := by decide +kernel

theorem sparse_step45 (s : MachineState) :
    Steps signDecoderImage (sgGlobal44.toState s 0x1020#64)
      128 128 (sgGlobal45.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput45 sgGlobal44 signLocal45.res localInputWords45 sgGlobalWords44
    (literalWords signLocal45.res.st.mem) signLocal45 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees45 s

def localInputWords46 : List (Word × Word) := [(0x100290#64, 0x0#64), (0x100298#64, 0x0#64), (0x1002a0#64, 0x0#64), (0xfff768#64, 0xa007000000000101#64)]
def localInput46 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff768#64)).set .x6 (.c 0x100295#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords46, []⟩

shrincs_block signLocal46 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput46

def sgGlobalWords46 : List (Word × Word) :=
  literalWords signLocal46.res.st.mem ++ sgGlobalWords45
def sgGlobal46 : SymState :=
  { signLocal46.res.st with mem := literalMem sgGlobalWords46 }

theorem local_agrees46 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords46 sgGlobalWords45 = true := by decide +kernel

theorem sparse_step46 (s : MachineState) :
    Steps signDecoderImage (sgGlobal45.toState s 0x1040#64)
      128 128 (sgGlobal46.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput46 sgGlobal45 signLocal46.res localInputWords46 sgGlobalWords45
    (literalWords signLocal46.res.st.mem) signLocal46 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees46 s

def localInputWords47 : List (Word × Word) := [(0x1002a0#64, 0x0#64), (0x1002a8#64, 0x0#64), (0x1002b0#64, 0x0#64), (0xfff768#64, 0xa007000000000101#64)]
def localInput47 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff76b#64)).set .x6 (.c 0x1002a4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords47, []⟩

shrincs_block signLocal47 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput47

def sgGlobalWords47 : List (Word × Word) :=
  literalWords signLocal47.res.st.mem ++ sgGlobalWords46
def sgGlobal47 : SymState :=
  { signLocal47.res.st with mem := literalMem sgGlobalWords47 }

theorem local_agrees47 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords47 sgGlobalWords46 = true := by decide +kernel

theorem sparse_step47 (s : MachineState) :
    Steps signDecoderImage (sgGlobal46.toState s 0x1038#64)
      128 128 (sgGlobal47.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput47 sgGlobal46 signLocal47.res localInputWords47 sgGlobalWords46
    (literalWords signLocal47.res.st.mem) signLocal47 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees47 s

def localInputWords48 : List (Word × Word) := [(0x1002b0#64, 0x0#64), (0x1002b8#64, 0x0#64), (0x1002c0#64, 0x0#64), (0xfff768#64, 0xa007000000000101#64)]
def localInput48 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff76d#64)).set .x6 (.c 0x1002b3#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords48, []⟩

shrincs_block signLocal48 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput48

def sgGlobalWords48 : List (Word × Word) :=
  literalWords signLocal48.res.st.mem ++ sgGlobalWords47
def sgGlobal48 : SymState :=
  { signLocal48.res.st with mem := literalMem sgGlobalWords48 }

theorem local_agrees48 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords48 sgGlobalWords47 = true := by decide +kernel

theorem sparse_step48 (s : MachineState) :
    Steps signDecoderImage (sgGlobal47.toState s 0x1038#64)
      128 128 (sgGlobal48.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput48 sgGlobal47 signLocal48.res localInputWords48 sgGlobalWords47
    (literalWords signLocal48.res.st.mem) signLocal48 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees48 s

def localInputWords49 : List (Word × Word) := [(0x1002c0#64, 0xa0#64), (0x1002c8#64, 0x0#64), (0xfff770#64, 0x4903060db0070ce4#64)]
def localInput49 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff770#64)).set .x6 (.c 0x1002c1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords49, []⟩

shrincs_block signLocal49 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput49

def sgGlobalWords49 : List (Word × Word) :=
  literalWords signLocal49.res.st.mem ++ sgGlobalWords48
def sgGlobal49 : SymState :=
  { signLocal49.res.st with mem := literalMem sgGlobalWords49 }

theorem local_agrees49 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords49 sgGlobalWords48 = true := by decide +kernel

theorem sparse_step49 (s : MachineState) :
    Steps signDecoderImage (sgGlobal48.toState s 0x1028#64)
      128 128 (sgGlobal49.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1038#64 128
    localInput49 sgGlobal48 signLocal49.res localInputWords49 sgGlobalWords48
    (literalWords signLocal49.res.st.mem) signLocal49 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees49 s

def localInputWords50 : List (Word × Word) := [(0x1002d0#64, 0x0#64), (0x1002d8#64, 0x0#64), (0xfff770#64, 0x4903060db0070ce4#64), (0xfff778#64, 0x9015b7c063f0120#64)]
def localInput50 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff776#64)).set .x6 (.c 0x1002d0#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords50, []⟩

shrincs_block signLocal50 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput50

def sgGlobalWords50 : List (Word × Word) :=
  literalWords signLocal50.res.st.mem ++ sgGlobalWords49
def sgGlobal50 : SymState :=
  { signLocal50.res.st with mem := literalMem sgGlobalWords50 }

theorem local_agrees50 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords50 sgGlobalWords49 = true := by decide +kernel

theorem sparse_step50 (s : MachineState) :
    Steps signDecoderImage (sgGlobal49.toState s 0x1038#64)
      128 128 (sgGlobal50.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput50 sgGlobal49 signLocal50.res localInputWords50 sgGlobalWords49
    (literalWords signLocal50.res.st.mem) signLocal50 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees50 s

def localInputWords51 : List (Word × Word) := [(0x1002d8#64, 0x3f#64), (0x1002e0#64, 0x0#64), (0x1002e8#64, 0x0#64), (0xfff778#64, 0x9015b7c063f0120#64)]
def localInput51 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff77b#64)).set .x6 (.c 0x1002de#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords51, []⟩

shrincs_block signLocal51 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput51

def sgGlobalWords51 : List (Word × Word) :=
  literalWords signLocal51.res.st.mem ++ sgGlobalWords50
def sgGlobal51 : SymState :=
  { signLocal51.res.st with mem := literalMem sgGlobalWords51 }

theorem local_agrees51 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords51 sgGlobalWords50 = true := by decide +kernel

theorem sparse_step51 (s : MachineState) :
    Steps signDecoderImage (sgGlobal50.toState s 0x1040#64)
      128 128 (sgGlobal51.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput51 sgGlobal50 signLocal51.res localInputWords51 sgGlobalWords50
    (literalWords signLocal51.res.st.mem) signLocal51 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees51 s

def localInputWords52 : List (Word × Word) := [(0x1002e8#64, 0x9#64), (0x1002f0#64, 0x0#64), (0x1002f8#64, 0x0#64), (0xfff780#64, 0x75b7c067ffe120e#64)]
def localInput52 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff780#64)).set .x6 (.c 0x1002ec#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords52, []⟩

shrincs_block signLocal52 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput52

def sgGlobalWords52 : List (Word × Word) :=
  literalWords signLocal52.res.st.mem ++ sgGlobalWords51
def sgGlobal52 : SymState :=
  { signLocal52.res.st with mem := literalMem sgGlobalWords52 }

theorem local_agrees52 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords52 sgGlobalWords51 = true := by decide +kernel

theorem sparse_step52 (s : MachineState) :
    Steps signDecoderImage (sgGlobal51.toState s 0x1020#64)
      128 128 (sgGlobal52.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput52 sgGlobal51 signLocal52.res localInputWords52 sgGlobalWords51
    (literalWords signLocal52.res.st.mem) signLocal52 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees52 s

def localInputWords53 : List (Word × Word) := [(0x1002f8#64, 0x7c00#64), (0x100300#64, 0x0#64), (0xfff780#64, 0x75b7c067ffe120e#64), (0xfff788#64, 0x3013ad007203020#64)]
def localInput53 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff786#64)).set .x6 (.c 0x1002fa#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x7c#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords53, []⟩

shrincs_block signLocal53 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput53

def sgGlobalWords53 : List (Word × Word) :=
  literalWords signLocal53.res.st.mem ++ sgGlobalWords52
def sgGlobal53 : SymState :=
  { signLocal53.res.st with mem := literalMem sgGlobalWords53 }

theorem local_agrees53 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords53 sgGlobalWords52 = true := by decide +kernel

theorem sparse_step53 (s : MachineState) :
    Steps signDecoderImage (sgGlobal52.toState s 0x1020#64)
      128 128 (sgGlobal53.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput53 sgGlobal52 signLocal53.res localInputWords53 sgGlobalWords52
    (literalWords signLocal53.res.st.mem) signLocal53 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees53 s

def localInputWords54 : List (Word × Word) := [(0x100308#64, 0x0#64), (0x100310#64, 0x0#64), (0xfff788#64, 0x3013ad007203020#64), (0xfff790#64, 0x15b6406ff01068f#64)]
def localInput54 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff78c#64)).set .x6 (.c 0x100308#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords54, []⟩

shrincs_block signLocal54 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput54

def sgGlobalWords54 : List (Word × Word) :=
  literalWords signLocal54.res.st.mem ++ sgGlobalWords53
def sgGlobal54 : SymState :=
  { signLocal54.res.st with mem := literalMem sgGlobalWords54 }

theorem local_agrees54 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords54 sgGlobalWords53 = true := by decide +kernel

theorem sparse_step54 (s : MachineState) :
    Steps signDecoderImage (sgGlobal53.toState s 0x1020#64)
      128 128 (sgGlobal54.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput54 sgGlobal53 signLocal54.res localInputWords54 sgGlobalWords53
    (literalWords signLocal54.res.st.mem) signLocal54 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees54 s

def localInputWords55 : List (Word × Word) := [(0x100310#64, 0x68f#64), (0x100318#64, 0x0#64), (0x100320#64, 0x0#64), (0xfff790#64, 0x15b6406ff01068f#64)]
def localInput55 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff792#64)).set .x6 (.c 0x100316#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords55, []⟩

shrincs_block signLocal55 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput55

def sgGlobalWords55 : List (Word × Word) :=
  literalWords signLocal55.res.st.mem ++ sgGlobalWords54
def sgGlobal55 : SymState :=
  { signLocal55.res.st with mem := literalMem sgGlobalWords55 }

theorem local_agrees55 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords55 sgGlobalWords54 = true := by decide +kernel

theorem sparse_step55 (s : MachineState) :
    Steps signDecoderImage (sgGlobal54.toState s 0x1030#64)
      128 128 (sgGlobal55.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput55 sgGlobal54 signLocal55.res localInputWords55 sgGlobalWords54
    (literalWords signLocal55.res.st.mem) signLocal55 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees55 s

def localInputWords56 : List (Word × Word) := [(0x100320#64, 0x5b6400#64), (0x100328#64, 0x0#64), (0x100330#64, 0x0#64), (0xfff790#64, 0x15b6406ff01068f#64), (0xfff798#64, 0x5b84066ffc120e0b#64)]
def localInput56 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff797#64)).set .x6 (.c 0x100325#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords56, []⟩

shrincs_block signLocal56 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput56

def sgGlobalWords56 : List (Word × Word) :=
  literalWords signLocal56.res.st.mem ++ sgGlobalWords55
def sgGlobal56 : SymState :=
  { signLocal56.res.st with mem := literalMem sgGlobalWords56 }

theorem local_agrees56 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords56 sgGlobalWords55 = true := by decide +kernel

theorem sparse_step56 (s : MachineState) :
    Steps signDecoderImage (sgGlobal55.toState s 0x1038#64)
      128 128 (sgGlobal56.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput56 sgGlobal55 signLocal56.res localInputWords56 sgGlobalWords55
    (literalWords signLocal56.res.st.mem) signLocal56 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees56 s

def localInputWords57 : List (Word × Word) := [(0x100330#64, 0xfc1200#64), (0x100338#64, 0x0#64), (0x100340#64, 0x0#64), (0xfff798#64, 0x5b84066ffc120e0b#64), (0xfff7a0#64, 0x3996003253ba007#64)]
def localInput57 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff79c#64)).set .x6 (.c 0x100333#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xfc#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords57, []⟩

shrincs_block signLocal57 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput57

def sgGlobalWords57 : List (Word × Word) :=
  literalWords signLocal57.res.st.mem ++ sgGlobalWords56
def sgGlobal57 : SymState :=
  { signLocal57.res.st with mem := literalMem sgGlobalWords57 }

theorem local_agrees57 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords57 sgGlobalWords56 = true := by decide +kernel

theorem sparse_step57 (s : MachineState) :
    Steps signDecoderImage (sgGlobal56.toState s 0x1040#64)
      128 128 (sgGlobal57.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput57 sgGlobal56 signLocal57.res localInputWords57 sgGlobalWords56
    (literalWords signLocal57.res.st.mem) signLocal57 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees57 s

def localInputWords58 : List (Word × Word) := [(0x100340#64, 0xa0#64), (0x100348#64, 0x0#64), (0xfff7a0#64, 0x3996003253ba007#64)]
def localInput58 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7a2#64)).set .x6 (.c 0x100341#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xa0#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords58, []⟩

shrincs_block signLocal58 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput58

def sgGlobalWords58 : List (Word × Word) :=
  literalWords signLocal58.res.st.mem ++ sgGlobalWords57
def sgGlobal58 : SymState :=
  { signLocal58.res.st with mem := literalMem sgGlobalWords58 }

theorem local_agrees58 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords58 sgGlobalWords57 = true := by decide +kernel

theorem sparse_step58 (s : MachineState) :
    Steps signDecoderImage (sgGlobal57.toState s 0x1040#64)
      128 128 (sgGlobal58.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput58 sgGlobal57 signLocal58.res localInputWords58 sgGlobalWords57
    (literalWords signLocal58.res.st.mem) signLocal58 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees58 s

def localInputWords59 : List (Word × Word) := [(0x100348#64, 0x9960#64), (0x100350#64, 0x0#64), (0x100358#64, 0x0#64), (0xfff7a0#64, 0x3996003253ba007#64), (0xfff7a8#64, 0x15b8406ff010332#64)]
def localInput59 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7a7#64)).set .x6 (.c 0x10034f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords59, []⟩

shrincs_block signLocal59 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput59

def sgGlobalWords59 : List (Word × Word) :=
  literalWords signLocal59.res.st.mem ++ sgGlobalWords58
def sgGlobal59 : SymState :=
  { signLocal59.res.st with mem := literalMem sgGlobalWords59 }

theorem local_agrees59 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords59 sgGlobalWords58 = true := by decide +kernel

theorem sparse_step59 (s : MachineState) :
    Steps signDecoderImage (sgGlobal58.toState s 0x1030#64)
      128 128 (sgGlobal59.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput59 sgGlobal58 signLocal59.res localInputWords59 sgGlobalWords58
    (literalWords signLocal59.res.st.mem) signLocal59 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees59 s

def localInputWords60 : List (Word × Word) := [(0x100358#64, 0xff#64), (0x100360#64, 0x0#64), (0x100368#64, 0x0#64), (0xfff7a8#64, 0x15b8406ff010332#64), (0xfff7b0#64, 0x5bc4065ff8120e0b#64)]
def localInput60 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7ac#64)).set .x6 (.c 0x10035e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords60, []⟩

shrincs_block signLocal60 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput60

def sgGlobalWords60 : List (Word × Word) :=
  literalWords signLocal60.res.st.mem ++ sgGlobalWords59
def sgGlobal60 : SymState :=
  { signLocal60.res.st with mem := literalMem sgGlobalWords60 }

theorem local_agrees60 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords60 sgGlobalWords59 = true := by decide +kernel

theorem sparse_step60 (s : MachineState) :
    Steps signDecoderImage (sgGlobal59.toState s 0x1038#64)
      128 128 (sgGlobal60.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput60 sgGlobal59 signLocal60.res localInputWords60 sgGlobalWords59
    (literalWords signLocal60.res.st.mem) signLocal60 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees60 s

def localInputWords61 : List (Word × Word) := [(0x100368#64, 0xb#64), (0x100370#64, 0x0#64), (0x100378#64, 0x0#64), (0xfff7b0#64, 0x5bc4065ff8120e0b#64)]
def localInput61 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7b1#64)).set .x6 (.c 0x10036c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords61, []⟩

shrincs_block signLocal61 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput61

def sgGlobalWords61 : List (Word × Word) :=
  literalWords signLocal61.res.st.mem ++ sgGlobalWords60
def sgGlobal61 : SymState :=
  { signLocal61.res.st with mem := literalMem sgGlobalWords61 }

theorem local_agrees61 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords61 sgGlobalWords60 = true := by decide +kernel

theorem sparse_step61 (s : MachineState) :
    Steps signDecoderImage (sgGlobal60.toState s 0x1040#64)
      128 128 (sgGlobal61.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput61 sgGlobal60 signLocal61.res localInputWords61 sgGlobalWords60
    (literalWords signLocal61.res.st.mem) signLocal61 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees61 s

def localInputWords62 : List (Word × Word) := [(0x100378#64, 0xc400#64), (0x100380#64, 0x0#64), (0xfff7b0#64, 0x5bc4065ff8120e0b#64), (0xfff7b8#64, 0x352e00329a3a007#64)]
def localInput62 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7b7#64)).set .x6 (.c 0x10037a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xc4#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords62, []⟩

shrincs_block signLocal62 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput62

def sgGlobalWords62 : List (Word × Word) :=
  literalWords signLocal62.res.st.mem ++ sgGlobalWords61
def sgGlobal62 : SymState :=
  { signLocal62.res.st with mem := literalMem sgGlobalWords62 }

theorem local_agrees62 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords62 sgGlobalWords61 = true := by decide +kernel

theorem sparse_step62 (s : MachineState) :
    Steps signDecoderImage (sgGlobal61.toState s 0x1040#64)
      128 128 (sgGlobal62.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1018#64 128
    localInput62 sgGlobal61 signLocal62.res localInputWords62 sgGlobalWords61
    (literalWords signLocal62.res.st.mem) signLocal62 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees62 s

def localInputWords63 : List (Word × Word) := [(0x100388#64, 0x0#64), (0x100390#64, 0x0#64), (0xfff7b8#64, 0x352e00329a3a007#64), (0xfff7c0#64, 0x15c04067f0101ba#64)]
def localInput63 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff7bd#64)).set .x6 (.c 0x100388#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64), literalMem localInputWords63, []⟩

shrincs_block signLocal63 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput63

def sgGlobalWords63 : List (Word × Word) :=
  literalWords signLocal63.res.st.mem ++ sgGlobalWords62
def sgGlobal63 : SymState :=
  { signLocal63.res.st with mem := literalMem sgGlobalWords63 }

theorem local_agrees63 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords63 sgGlobalWords62 = true := by decide +kernel

theorem sparse_step63 (s : MachineState) :
    Steps signDecoderImage (sgGlobal62.toState s 0x1018#64)
      128 128 (sgGlobal63.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput63 sgGlobal62 signLocal63.res localInputWords63 sgGlobalWords62
    (literalWords signLocal63.res.st.mem) signLocal63 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees63 s

theorem sign_sparse_steps_63 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      8192 8192 (sgGlobal63.toState s 0x1030#64) := by
  have previous := sign_sparse_steps_31 s
  have h32 := sparse_step32 s
  have h33 := sparse_step33 s
  have h34 := sparse_step34 s
  have h35 := sparse_step35 s
  have h36 := sparse_step36 s
  have h37 := sparse_step37 s
  have h38 := sparse_step38 s
  have h39 := sparse_step39 s
  have h40 := sparse_step40 s
  have h41 := sparse_step41 s
  have h42 := sparse_step42 s
  have h43 := sparse_step43 s
  have h44 := sparse_step44 s
  have h45 := sparse_step45 s
  have h46 := sparse_step46 s
  have h47 := sparse_step47 s
  have h48 := sparse_step48 s
  have h49 := sparse_step49 s
  have h50 := sparse_step50 s
  have h51 := sparse_step51 s
  have h52 := sparse_step52 s
  have h53 := sparse_step53 s
  have h54 := sparse_step54 s
  have h55 := sparse_step55 s
  have h56 := sparse_step56 s
  have h57 := sparse_step57 s
  have h58 := sparse_step58 s
  have h59 := sparse_step59 s
  have h60 := sparse_step60 s
  have h61 := sparse_step61 s
  have h62 := sparse_step62 s
  have h63 := sparse_step63 s
  exact (previous.trans (h32.trans (h33.trans (h34.trans (h35.trans (h36.trans (h37.trans (h38.trans (h39.trans (h40.trans (h41.trans (h42.trans (h43.trans (h44.trans (h45.trans (h46.trans (h47.trans (h48.trans (h49.trans (h50.trans (h51.trans (h52.trans (h53.trans (h54.trans (h55.trans (h56.trans (h57.trans (h58.trans (h59.trans (h60.trans (h61.trans (h62.trans h63))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
