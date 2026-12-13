import SparseSign03

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords96 : List (Word × Word) := [(0x100560#64, 0x0#64), (0x100568#64, 0x0#64), (0xfff858#64, 0x15b7e061f011c03#64), (0xfff860#64, 0x5b7e066ffe220e08#64)]
def localInput96 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff85d#64)).set .x6 (.c 0x100561#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords96, []⟩

shrincs_block signLocal96 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput96

def sgGlobalWords96 : List (Word × Word) :=
  literalWords signLocal96.res.st.mem ++ sgGlobalWords95
def sgGlobal96 : SymState :=
  { signLocal96.res.st with mem := literalMem sgGlobalWords96 }

theorem local_agrees96 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords96 sgGlobalWords95 = true := by decide +kernel

theorem sparse_step96 (s : MachineState) :
    Steps signDecoderImage (sgGlobal95.toState s 0x1020#64)
      128 128 (sgGlobal96.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput96 sgGlobal95 signLocal96.res localInputWords96 sgGlobalWords95
    (literalWords signLocal96.res.st.mem) signLocal96 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees96 s

def localInputWords97 : List (Word × Word) := [(0x100570#64, 0x0#64), (0x100578#64, 0x0#64), (0xfff860#64, 0x5b7e066ffe220e08#64)]
def localInput97 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff861#64)).set .x6 (.c 0x100570#64)).set .x7 (.c 0x101810#64), literalMem localInputWords97, []⟩

shrincs_block signLocal97 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput97

def sgGlobalWords97 : List (Word × Word) :=
  literalWords signLocal97.res.st.mem ++ sgGlobalWords96
def sgGlobal97 : SymState :=
  { signLocal97.res.st with mem := literalMem sgGlobalWords97 }

theorem local_agrees97 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords97 sgGlobalWords96 = true := by decide +kernel

theorem sparse_step97 (s : MachineState) :
    Steps signDecoderImage (sgGlobal96.toState s 0x1040#64)
      128 128 (sgGlobal97.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput97 sgGlobal96 signLocal97.res localInputWords97 sgGlobalWords96
    (literalWords signLocal97.res.st.mem) signLocal97 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees97 s

def localInputWords98 : List (Word × Word) := [(0x100578#64, 0x5b7e00#64), (0x100580#64, 0x0#64), (0x100588#64, 0x0#64), (0xfff868#64, 0x12930071edc6007#64)]
def localInput98 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff868#64)).set .x6 (.c 0x10057e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords98, []⟩

shrincs_block signLocal98 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput98

def sgGlobalWords98 : List (Word × Word) :=
  literalWords signLocal98.res.st.mem ++ sgGlobalWords97
def sgGlobal98 : SymState :=
  { signLocal98.res.st with mem := literalMem sgGlobalWords98 }

theorem local_agrees98 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords98 sgGlobalWords97 = true := by decide +kernel

theorem sparse_step98 (s : MachineState) :
    Steps signDecoderImage (sgGlobal97.toState s 0x1038#64)
      128 128 (sgGlobal98.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput98 sgGlobal97 signLocal98.res localInputWords98 sgGlobalWords97
    (literalWords signLocal98.res.st.mem) signLocal98 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees98 s

def localInputWords99 : List (Word × Word) := [(0x100588#64, 0x12930#64), (0x100590#64, 0x0#64), (0x100598#64, 0x0#64), (0xfff870#64, 0x5b6206ff01063103#64)]
def localInput99 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff870#64)).set .x6 (.c 0x10058b#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x5#64), literalMem localInputWords99, []⟩

shrincs_block signLocal99 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput99

def sgGlobalWords99 : List (Word × Word) :=
  literalWords signLocal99.res.st.mem ++ sgGlobalWords98
def sgGlobal99 : SymState :=
  { signLocal99.res.st with mem := literalMem sgGlobalWords99 }

theorem local_agrees99 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords99 sgGlobalWords98 = true := by decide +kernel

theorem sparse_step99 (s : MachineState) :
    Steps signDecoderImage (sgGlobal98.toState s 0x1020#64)
      128 128 (sgGlobal99.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput99 sgGlobal98 signLocal99.res localInputWords99 sgGlobalWords98
    (literalWords signLocal99.res.st.mem) signLocal99 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees99 s

def localInputWords100 : List (Word × Word) := [(0x100598#64, 0xff#64), (0x1005a0#64, 0x0#64), (0xfff870#64, 0x5b6206ff01063103#64), (0xfff878#64, 0x82065ffc220e0b01#64)]
def localInput100 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff875#64)).set .x6 (.c 0x100599#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords100, []⟩

shrincs_block signLocal100 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput100

def sgGlobalWords100 : List (Word × Word) :=
  literalWords signLocal100.res.st.mem ++ sgGlobalWords99
def sgGlobal100 : SymState :=
  { signLocal100.res.st with mem := literalMem sgGlobalWords100 }

theorem local_agrees100 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords100 sgGlobalWords99 = true := by decide +kernel

theorem sparse_step100 (s : MachineState) :
    Steps signDecoderImage (sgGlobal99.toState s 0x1030#64)
      128 128 (sgGlobal100.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1018#64 128
    localInput100 sgGlobal99 signLocal100.res localInputWords100 sgGlobalWords99
    (literalWords signLocal100.res.st.mem) signLocal100 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees100 s

def localInputWords101 : List (Word × Word) := [(0x1005a8#64, 0x0#64), (0x1005b0#64, 0x0#64), (0xfff878#64, 0x82065ffc220e0b01#64)]
def localInput101 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff879#64)).set .x6 (.c 0x1005a8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64), literalMem localInputWords101, []⟩

shrincs_block signLocal101 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput101

def sgGlobalWords101 : List (Word × Word) :=
  literalWords signLocal101.res.st.mem ++ sgGlobalWords100
def sgGlobal101 : SymState :=
  { signLocal101.res.st with mem := literalMem sgGlobalWords101 }

theorem local_agrees101 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords101 sgGlobalWords100 = true := by decide +kernel

theorem sparse_step101 (s : MachineState) :
    Steps signDecoderImage (sgGlobal100.toState s 0x1018#64)
      128 128 (sgGlobal101.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput101 sgGlobal100 signLocal101.res localInputWords101 sgGlobalWords100
    (literalWords signLocal101.res.st.mem) signLocal101 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees101 s

def localInputWords102 : List (Word × Word) := [(0x1005b0#64, 0x5ffc2200#64), (0x1005b8#64, 0x0#64), (0x1005c0#64, 0x0#64), (0xfff878#64, 0x82065ffc220e0b01#64), (0xfff880#64, 0x975003236b60075b#64)]
def localInput102 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff87e#64)).set .x6 (.c 0x1005b6#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords102, []⟩

shrincs_block signLocal102 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput102

def sgGlobalWords102 : List (Word × Word) :=
  literalWords signLocal102.res.st.mem ++ sgGlobalWords101
def sgGlobal102 : SymState :=
  { signLocal102.res.st with mem := literalMem sgGlobalWords102 }

theorem local_agrees102 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords102 sgGlobalWords101 = true := by decide +kernel

theorem sparse_step102 (s : MachineState) :
    Steps signDecoderImage (sgGlobal101.toState s 0x1030#64)
      128 128 (sgGlobal102.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput102 sgGlobal101 signLocal102.res localInputWords102 sgGlobalWords101
    (literalWords signLocal102.res.st.mem) signLocal102 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees102 s

def localInputWords103 : List (Word × Word) := [(0x1005c0#64, 0x236b60#64), (0x1005c8#64, 0x0#64), (0x1005d0#64, 0x0#64), (0xfff880#64, 0x975003236b60075b#64), (0xfff888#64, 0x5b8206ff01032703#64)]
def localInput103 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff885#64)).set .x6 (.c 0x1005c4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords103, []⟩

shrincs_block signLocal103 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput103

def sgGlobalWords103 : List (Word × Word) :=
  literalWords signLocal103.res.st.mem ++ sgGlobalWords102
def sgGlobal103 : SymState :=
  { signLocal103.res.st with mem := literalMem sgGlobalWords103 }

theorem local_agrees103 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords103 sgGlobalWords102 = true := by decide +kernel

theorem sparse_step103 (s : MachineState) :
    Steps signDecoderImage (sgGlobal102.toState s 0x1020#64)
      128 128 (sgGlobal103.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput103 sgGlobal102 signLocal103.res localInputWords103 sgGlobalWords102
    (literalWords signLocal103.res.st.mem) signLocal103 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees103 s

def localInputWords104 : List (Word × Word) := [(0x1005d0#64, 0x327#64), (0x1005d8#64, 0x0#64), (0x1005e0#64, 0x0#64), (0xfff888#64, 0x5b8206ff01032703#64)]
def localInput104 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff88b#64)).set .x6 (.c 0x1005d2#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3#64)).set .x30 (.c 0x6#64), literalMem localInputWords104, []⟩

shrincs_block signLocal104 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput104

def sgGlobalWords104 : List (Word × Word) :=
  literalWords signLocal104.res.st.mem ++ sgGlobalWords103
def sgGlobal104 : SymState :=
  { signLocal104.res.st with mem := literalMem sgGlobalWords104 }

theorem local_agrees104 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords104 sgGlobalWords103 = true := by decide +kernel

theorem sparse_step104 (s : MachineState) :
    Steps signDecoderImage (sgGlobal103.toState s 0x1020#64)
      128 128 (sgGlobal104.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput104 sgGlobal103 signLocal104.res localInputWords104 sgGlobalWords103
    (literalWords signLocal104.res.st.mem) signLocal104 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees104 s

def localInputWords105 : List (Word × Word) := [(0x1005e0#64, 0x0#64), (0x1005e8#64, 0x0#64), (0xfff888#64, 0x5b8206ff01032703#64), (0xfff890#64, 0xc2064ff8220e0b01#64)]
def localInput105 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfff88e#64)).set .x6 (.c 0x1005e1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64), literalMem localInputWords105, []⟩

shrincs_block signLocal105 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput105

def sgGlobalWords105 : List (Word × Word) :=
  literalWords signLocal105.res.st.mem ++ sgGlobalWords104
def sgGlobal105 : SymState :=
  { signLocal105.res.st with mem := literalMem sgGlobalWords105 }

theorem local_agrees105 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords105 sgGlobalWords104 = true := by decide +kernel

theorem sparse_step105 (s : MachineState) :
    Steps signDecoderImage (sgGlobal104.toState s 0x1040#64)
      128 128 (sgGlobal105.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput105 sgGlobal104 signLocal105.res localInputWords105 sgGlobalWords104
    (literalWords signLocal105.res.st.mem) signLocal105 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees105 s

def localInputWords106 : List (Word × Word) := [(0x1005f0#64, 0x0#64), (0x1005f8#64, 0x0#64), (0xfff890#64, 0xc2064ff8220e0b01#64), (0xfff898#64, 0x3e400328fc60075b#64)]
def localInput106 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff892#64)).set .x6 (.c 0x1005f0#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords106, []⟩

shrincs_block signLocal106 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput106

def sgGlobalWords106 : List (Word × Word) :=
  literalWords signLocal106.res.st.mem ++ sgGlobalWords105
def sgGlobal106 : SymState :=
  { signLocal106.res.st with mem := literalMem sgGlobalWords106 }

theorem local_agrees106 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords106 sgGlobalWords105 = true := by decide +kernel

theorem sparse_step106 (s : MachineState) :
    Steps signDecoderImage (sgGlobal105.toState s 0x1038#64)
      128 128 (sgGlobal106.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput106 sgGlobal105 signLocal106.res localInputWords106 sgGlobalWords105
    (literalWords signLocal106.res.st.mem) signLocal106 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees106 s

def localInputWords107 : List (Word × Word) := [(0x1005f8#64, 0x5bc200#64), (0x100600#64, 0x0#64), (0x100608#64, 0x0#64), (0xfff898#64, 0x3e400328fc60075b#64)]
def localInput107 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff899#64)).set .x6 (.c 0x1005fd#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords107, []⟩

shrincs_block signLocal107 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput107

def sgGlobalWords107 : List (Word × Word) :=
  literalWords signLocal107.res.st.mem ++ sgGlobalWords106
def sgGlobal107 : SymState :=
  { signLocal107.res.st with mem := literalMem sgGlobalWords107 }

theorem local_agrees107 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords107 sgGlobalWords106 = true := by decide +kernel

theorem sparse_step107 (s : MachineState) :
    Steps signDecoderImage (sgGlobal106.toState s 0x1030#64)
      128 128 (sgGlobal107.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput107 sgGlobal106 signLocal107.res localInputWords107 sgGlobalWords106
    (literalWords signLocal107.res.st.mem) signLocal107 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees107 s

def localInputWords108 : List (Word × Word) := [(0x100608#64, 0x3e40#64), (0x100610#64, 0x0#64), (0x100618#64, 0x0#64), (0xfff8a0#64, 0x5c22063f01014c03#64)]
def localInput108 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8a0#64)).set .x6 (.c 0x10060b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords108, []⟩

shrincs_block signLocal108 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput108

def sgGlobalWords108 : List (Word × Word) :=
  literalWords signLocal108.res.st.mem ++ sgGlobalWords107
def sgGlobal108 : SymState :=
  { signLocal108.res.st with mem := literalMem sgGlobalWords108 }

theorem local_agrees108 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords108 sgGlobalWords107 = true := by decide +kernel

theorem sparse_step108 (s : MachineState) :
    Steps signDecoderImage (sgGlobal107.toState s 0x1020#64)
      128 128 (sgGlobal108.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput108 sgGlobal107 signLocal108.res localInputWords108 sgGlobalWords107
    (literalWords signLocal108.res.st.mem) signLocal108 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees108 s

def localInputWords109 : List (Word × Word) := [(0x100618#64, 0x3f#64), (0x100620#64, 0x0#64), (0xfff8a0#64, 0x5c22063f01014c03#64), (0xfff8a8#64, 0x42063ff0220e0901#64)]
def localInput109 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8a5#64)).set .x6 (.c 0x100619#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords109, []⟩

shrincs_block signLocal109 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput109

def sgGlobalWords109 : List (Word × Word) :=
  literalWords signLocal109.res.st.mem ++ sgGlobalWords108
def sgGlobal109 : SymState :=
  { signLocal109.res.st with mem := literalMem sgGlobalWords109 }

theorem local_agrees109 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords109 sgGlobalWords108 = true := by decide +kernel

theorem sparse_step109 (s : MachineState) :
    Steps signDecoderImage (sgGlobal108.toState s 0x1030#64)
      128 128 (sgGlobal109.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1018#64 128
    localInput109 sgGlobal108 signLocal109.res localInputWords109 sgGlobalWords108
    (literalWords signLocal109.res.st.mem) signLocal109 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees109 s

def localInputWords110 : List (Word × Word) := [(0x100628#64, 0x0#64), (0x100630#64, 0x0#64), (0xfff8a8#64, 0x42063ff0220e0901#64)]
def localInput110 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8a9#64)).set .x6 (.c 0x100628#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64), literalMem localInputWords110, []⟩

shrincs_block signLocal110 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput110

def sgGlobalWords110 : List (Word × Word) :=
  literalWords signLocal110.res.st.mem ++ sgGlobalWords109
def sgGlobal110 : SymState :=
  { signLocal110.res.st with mem := literalMem sgGlobalWords110 }

theorem local_agrees110 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords110 sgGlobalWords109 = true := by decide +kernel

theorem sparse_step110 (s : MachineState) :
    Steps signDecoderImage (sgGlobal109.toState s 0x1018#64)
      128 128 (sgGlobal110.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput110 sgGlobal109 signLocal110.res localInputWords110 sgGlobalWords109
    (literalWords signLocal110.res.st.mem) signLocal110 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees110 s

def localInputWords111 : List (Word × Word) := [(0x100630#64, 0x3ff02200#64), (0x100638#64, 0x0#64), (0x100640#64, 0x0#64), (0xfff8a8#64, 0x42063ff0220e0901#64), (0xfff8b0#64, 0x2c10032b4260075c#64)]
def localInput111 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8ae#64)).set .x6 (.c 0x100636#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords111, []⟩

shrincs_block signLocal111 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput111

def sgGlobalWords111 : List (Word × Word) :=
  literalWords signLocal111.res.st.mem ++ sgGlobalWords110
def sgGlobal111 : SymState :=
  { signLocal111.res.st with mem := literalMem sgGlobalWords111 }

theorem local_agrees111 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords111 sgGlobalWords110 = true := by decide +kernel

theorem sparse_step111 (s : MachineState) :
    Steps signDecoderImage (sgGlobal110.toState s 0x1030#64)
      128 128 (sgGlobal111.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput111 sgGlobal110 signLocal111.res localInputWords111 sgGlobalWords110
    (literalWords signLocal111.res.st.mem) signLocal111 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees111 s

def localInputWords112 : List (Word × Word) := [(0x100640#64, 0x2b4260#64), (0x100648#64, 0x0#64), (0x100650#64, 0x0#64), (0xfff8b0#64, 0x2c10032b4260075c#64), (0xfff8b8#64, 0x15c42063f01eb01#64)]
def localInput112 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8b5#64)).set .x6 (.c 0x100644#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords112, []⟩

shrincs_block signLocal112 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput112

def sgGlobalWords112 : List (Word × Word) :=
  literalWords signLocal112.res.st.mem ++ sgGlobalWords111
def sgGlobal112 : SymState :=
  { signLocal112.res.st with mem := literalMem sgGlobalWords112 }

theorem local_agrees112 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords112 sgGlobalWords111 = true := by decide +kernel

theorem sparse_step112 (s : MachineState) :
    Steps signDecoderImage (sgGlobal111.toState s 0x1020#64)
      128 128 (sgGlobal112.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput112 sgGlobal111 signLocal112.res localInputWords112 sgGlobalWords111
    (literalWords signLocal112.res.st.mem) signLocal112 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees112 s

def localInputWords113 : List (Word × Word) := [(0x100650#64, 0xeb#64), (0x100658#64, 0x0#64), (0x100660#64, 0x0#64), (0xfff8b8#64, 0x15c42063f01eb01#64)]
def localInput113 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8ba#64)).set .x6 (.c 0x100652#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords113, []⟩

shrincs_block signLocal113 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput113

def sgGlobalWords113 : List (Word × Word) :=
  literalWords signLocal113.res.st.mem ++ sgGlobalWords112
def sgGlobal113 : SymState :=
  { signLocal113.res.st with mem := literalMem sgGlobalWords113 }

theorem local_agrees113 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords113 sgGlobalWords112 = true := by decide +kernel

theorem sparse_step113 (s : MachineState) :
    Steps signDecoderImage (sgGlobal112.toState s 0x1030#64)
      128 128 (sgGlobal113.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput113 sgGlobal112 signLocal113.res localInputWords113 sgGlobalWords112
    (literalWords signLocal113.res.st.mem) signLocal113 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees113 s

def localInputWords114 : List (Word × Word) := [(0x100660#64, 0x0#64), (0x100668#64, 0x0#64), (0xfff8b8#64, 0x15c42063f01eb01#64), (0xfff8c0#64, 0x5c82062fe0220e09#64)]
def localInput114 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8bd#64)).set .x6 (.c 0x100661#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords114, []⟩

shrincs_block signLocal114 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput114

def sgGlobalWords114 : List (Word × Word) :=
  literalWords signLocal114.res.st.mem ++ sgGlobalWords113
def sgGlobal114 : SymState :=
  { signLocal114.res.st with mem := literalMem sgGlobalWords114 }

theorem local_agrees114 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords114 sgGlobalWords113 = true := by decide +kernel

theorem sparse_step114 (s : MachineState) :
    Steps signDecoderImage (sgGlobal113.toState s 0x1020#64)
      128 128 (sgGlobal114.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput114 sgGlobal113 signLocal114.res localInputWords114 sgGlobalWords113
    (literalWords signLocal114.res.st.mem) signLocal114 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees114 s

def localInputWords115 : List (Word × Word) := [(0x100670#64, 0x0#64), (0x100678#64, 0x0#64), (0xfff8c0#64, 0x5c82062fe0220e09#64)]
def localInput115 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff8c1#64)).set .x6 (.c 0x100670#64)).set .x7 (.c 0x101810#64), literalMem localInputWords115, []⟩

shrincs_block signLocal115 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput115

def sgGlobalWords115 : List (Word × Word) :=
  literalWords signLocal115.res.st.mem ++ sgGlobalWords114
def sgGlobal115 : SymState :=
  { signLocal115.res.st with mem := literalMem sgGlobalWords115 }

theorem local_agrees115 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords115 sgGlobalWords114 = true := by decide +kernel

theorem sparse_step115 (s : MachineState) :
    Steps signDecoderImage (sgGlobal114.toState s 0x1040#64)
      128 128 (sgGlobal115.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput115 sgGlobal114 signLocal115.res localInputWords115 sgGlobalWords114
    (literalWords signLocal115.res.st.mem) signLocal115 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees115 s

def localInputWords116 : List (Word × Word) := [(0x100678#64, 0x5c8200#64), (0x100680#64, 0x0#64), (0x100688#64, 0x0#64), (0xfff8c8#64, 0x116e003308e6007#64)]
def localInput116 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8c8#64)).set .x6 (.c 0x10067e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords116, []⟩

shrincs_block signLocal116 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput116

def sgGlobalWords116 : List (Word × Word) :=
  literalWords signLocal116.res.st.mem ++ sgGlobalWords115
def sgGlobal116 : SymState :=
  { signLocal116.res.st with mem := literalMem sgGlobalWords116 }

theorem local_agrees116 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords116 sgGlobalWords115 = true := by decide +kernel

theorem sparse_step116 (s : MachineState) :
    Steps signDecoderImage (sgGlobal115.toState s 0x1038#64)
      128 128 (sgGlobal116.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput116 sgGlobal115 signLocal116.res localInputWords116 sgGlobalWords115
    (literalWords signLocal116.res.st.mem) signLocal116 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees116 s

def localInputWords117 : List (Word × Word) := [(0x100688#64, 0x16e0#64), (0x100690#64, 0x0#64), (0x100698#64, 0x0#64), (0xfff8c8#64, 0x116e003308e6007#64), (0xfff8d0#64, 0x7015ce2060f017a#64)]
def localInput117 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8cf#64)).set .x6 (.c 0x10068b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords117, []⟩

shrincs_block signLocal117 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput117

def sgGlobalWords117 : List (Word × Word) :=
  literalWords signLocal117.res.st.mem ++ sgGlobalWords116
def sgGlobal117 : SymState :=
  { signLocal117.res.st with mem := literalMem sgGlobalWords117 }

theorem local_agrees117 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords117 sgGlobalWords116 = true := by decide +kernel

theorem sparse_step117 (s : MachineState) :
    Steps signDecoderImage (sgGlobal116.toState s 0x1030#64)
      128 128 (sgGlobal117.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput117 sgGlobal116 signLocal117.res localInputWords117 sgGlobalWords116
    (literalWords signLocal117.res.st.mem) signLocal117 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees117 s

def localInputWords118 : List (Word × Word) := [(0x100698#64, 0xf#64), (0x1006a0#64, 0x0#64), (0xfff8d0#64, 0x7015ce2060f017a#64)]
def localInput118 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8d3#64)).set .x6 (.c 0x10069a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords118, []⟩

shrincs_block signLocal118 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput118

def sgGlobalWords118 : List (Word × Word) :=
  literalWords signLocal118.res.st.mem ++ sgGlobalWords117
def sgGlobal118 : SymState :=
  { signLocal118.res.st with mem := literalMem sgGlobalWords118 }

theorem local_agrees118 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords118 sgGlobalWords117 = true := by decide +kernel

theorem sparse_step118 (s : MachineState) :
    Steps signDecoderImage (sgGlobal117.toState s 0x1040#64)
      128 128 (sgGlobal118.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1028#64 128
    localInput118 sgGlobal117 signLocal118.res localInputWords118 sgGlobalWords117
    (literalWords signLocal118.res.st.mem) signLocal118 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees118 s

def localInputWords119 : List (Word × Word) := [(0x1006a8#64, 0x0#64), (0x1006b0#64, 0x0#64), (0xfff8d0#64, 0x7015ce2060f017a#64), (0xfff8d8#64, 0x75d02061fc0220e#64)]
def localInput119 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8d7#64)).set .x6 (.c 0x1006a8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords119, []⟩

shrincs_block signLocal119 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput119

def sgGlobalWords119 : List (Word × Word) :=
  literalWords signLocal119.res.st.mem ++ sgGlobalWords118
def sgGlobal119 : SymState :=
  { signLocal119.res.st with mem := literalMem sgGlobalWords119 }

theorem local_agrees119 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords119 sgGlobalWords118 = true := by decide +kernel

theorem sparse_step119 (s : MachineState) :
    Steps signDecoderImage (sgGlobal118.toState s 0x1028#64)
      128 128 (sgGlobal119.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1040#64 128
    localInput119 sgGlobal118 signLocal119.res localInputWords119 sgGlobalWords118
    (literalWords signLocal119.res.st.mem) signLocal119 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees119 s

def localInputWords120 : List (Word × Word) := [(0x1006b0#64, 0x1fc02200#64), (0x1006b8#64, 0x0#64), (0x1006c0#64, 0x0#64), (0xfff8d8#64, 0x75d02061fc0220e#64), (0xfff8e0#64, 0x630112900332b660#64)]
def localInput120 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8dc#64)).set .x6 (.c 0x1006b7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords120, []⟩

shrincs_block signLocal120 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput120

def sgGlobalWords120 : List (Word × Word) :=
  literalWords signLocal120.res.st.mem ++ sgGlobalWords119
def sgGlobal120 : SymState :=
  { signLocal120.res.st with mem := literalMem sgGlobalWords120 }

theorem local_agrees120 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords120 sgGlobalWords119 = true := by decide +kernel

theorem sparse_step120 (s : MachineState) :
    Steps signDecoderImage (sgGlobal119.toState s 0x1040#64)
      128 128 (sgGlobal120.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput120 sgGlobal119 signLocal120.res localInputWords120 sgGlobalWords119
    (literalWords signLocal120.res.st.mem) signLocal120 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees120 s

def localInputWords121 : List (Word × Word) := [(0x1006c0#64, 0x32b660#64), (0x1006c8#64, 0x0#64), (0x1006d0#64, 0x0#64), (0xfff8e0#64, 0x630112900332b660#64)]
def localInput121 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8e3#64)).set .x6 (.c 0x1006c5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords121, []⟩

shrincs_block signLocal121 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput121

def sgGlobalWords121 : List (Word × Word) :=
  literalWords signLocal121.res.st.mem ++ sgGlobalWords120
def sgGlobal121 : SymState :=
  { signLocal121.res.st with mem := literalMem sgGlobalWords121 }

theorem local_agrees121 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords121 sgGlobalWords120 = true := by decide +kernel

theorem sparse_step121 (s : MachineState) :
    Steps signDecoderImage (sgGlobal120.toState s 0x1038#64)
      128 128 (sgGlobal121.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput121 sgGlobal120 signLocal121.res localInputWords121 sgGlobalWords120
    (literalWords signLocal121.res.st.mem) signLocal121 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees121 s

def localInputWords122 : List (Word × Word) := [(0x1006d0#64, 0x63#64), (0x1006d8#64, 0x0#64), (0x1006e0#64, 0x0#64), (0xfff8e8#64, 0xe07015d02060f01#64)]
def localInput122 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8e8#64)).set .x6 (.c 0x1006d3#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords122, []⟩

shrincs_block signLocal122 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput122

def sgGlobalWords122 : List (Word × Word) :=
  literalWords signLocal122.res.st.mem ++ sgGlobalWords121
def sgGlobal122 : SymState :=
  { signLocal122.res.st with mem := literalMem sgGlobalWords122 }

theorem local_agrees122 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords122 sgGlobalWords121 = true := by decide +kernel

theorem sparse_step122 (s : MachineState) :
    Steps signDecoderImage (sgGlobal121.toState s 0x1040#64)
      128 128 (sgGlobal122.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput122 sgGlobal121 signLocal122.res localInputWords122 sgGlobalWords121
    (literalWords signLocal122.res.st.mem) signLocal122 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees122 s

def localInputWords123 : List (Word × Word) := [(0x1006e0#64, 0x0#64), (0x1006e8#64, 0x0#64), (0xfff8e8#64, 0xe07015d02060f01#64)]
def localInput123 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8ec#64)).set .x6 (.c 0x1006e1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x2#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords123, []⟩

shrincs_block signLocal123 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput123

def sgGlobalWords123 : List (Word × Word) :=
  literalWords signLocal123.res.st.mem ++ sgGlobalWords122
def sgGlobal123 : SymState :=
  { signLocal123.res.st with mem := literalMem sgGlobalWords123 }

theorem local_agrees123 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords123 sgGlobalWords122 = true := by decide +kernel

theorem sparse_step123 (s : MachineState) :
    Steps signDecoderImage (sgGlobal122.toState s 0x1030#64)
      128 128 (sgGlobal123.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1018#64 128
    localInput123 sgGlobal122 signLocal123.res localInputWords123 sgGlobalWords122
    (literalWords signLocal123.res.st.mem) signLocal123 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees123 s

def localInputWords124 : List (Word × Word) := [(0x1006f0#64, 0x0#64), (0x1006f8#64, 0x0#64), (0xfff8f0#64, 0x60075d42060f8022#64)]
def localInput124 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8f0#64)).set .x6 (.c 0x1006f0#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xe#64), literalMem localInputWords124, []⟩

shrincs_block signLocal124 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput124

def sgGlobalWords124 : List (Word × Word) :=
  literalWords signLocal124.res.st.mem ++ sgGlobalWords123
def sgGlobal124 : SymState :=
  { signLocal124.res.st with mem := literalMem sgGlobalWords124 }

theorem local_agrees124 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords124 sgGlobalWords123 = true := by decide +kernel

theorem sparse_step124 (s : MachineState) :
    Steps signDecoderImage (sgGlobal123.toState s 0x1018#64)
      128 128 (sgGlobal124.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1020#64 128
    localInput124 sgGlobal123 signLocal124.res localInputWords124 sgGlobalWords123
    (literalWords signLocal124.res.st.mem) signLocal124 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees124 s

def localInputWords125 : List (Word × Word) := [(0x1006f8#64, 0x5d4200#64), (0x100700#64, 0x0#64), (0x100708#64, 0x0#64), (0xfff8f0#64, 0x60075d42060f8022#64), (0xfff8f8#64, 0xb01010803443e#64)]
def localInput125 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8f6#64)).set .x6 (.c 0x1006fe#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords125, []⟩

shrincs_block signLocal125 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput125

def sgGlobalWords125 : List (Word × Word) :=
  literalWords signLocal125.res.st.mem ++ sgGlobalWords124
def sgGlobal125 : SymState :=
  { signLocal125.res.st with mem := literalMem sgGlobalWords125 }

theorem local_agrees125 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords125 sgGlobalWords124 = true := by decide +kernel

theorem sparse_step125 (s : MachineState) :
    Steps signDecoderImage (sgGlobal124.toState s 0x1020#64)
      128 128 (sgGlobal125.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput125 sgGlobal124 signLocal125.res localInputWords125 sgGlobalWords124
    (literalWords signLocal125.res.st.mem) signLocal125 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees125 s

def localInputWords126 : List (Word × Word) := [(0x100708#64, 0x108#64), (0x100710#64, 0x0#64), (0x100718#64, 0x0#64), (0xfff8f8#64, 0xb01010803443e#64)]
def localInput126 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff8fd#64)).set .x6 (.c 0x10070c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords126, []⟩

shrincs_block signLocal126 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput126

def sgGlobalWords126 : List (Word × Word) :=
  literalWords signLocal126.res.st.mem ++ sgGlobalWords125
def sgGlobal126 : SymState :=
  { signLocal126.res.st with mem := literalMem sgGlobalWords126 }

theorem local_agrees126 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords126 sgGlobalWords125 = true := by decide +kernel

theorem sparse_step126 (s : MachineState) :
    Steps signDecoderImage (sgGlobal125.toState s 0x1040#64)
      128 128 (sgGlobal126.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput126 sgGlobal125 signLocal126.res localInputWords126 sgGlobalWords125
    (literalWords signLocal126.res.st.mem) signLocal126 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees126 s

def localInputWords127 : List (Word × Word) := [(0x100718#64, 0x0#64), (0x100720#64, 0x0#64), (0x100728#64, 0x0#64), (0xfff900#64, 0xff22fa03015dba06#64)]
def localInput127 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff900#64)).set .x6 (.c 0x10071b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords127, []⟩

shrincs_block signLocal127 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput127

def sgGlobalWords127 : List (Word × Word) :=
  literalWords signLocal127.res.st.mem ++ sgGlobalWords126
def sgGlobal127 : SymState :=
  { signLocal127.res.st with mem := literalMem sgGlobalWords127 }

theorem local_agrees127 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords127 sgGlobalWords126 = true := by decide +kernel

theorem sparse_step127 (s : MachineState) :
    Steps signDecoderImage (sgGlobal126.toState s 0x1038#64)
      128 128 (sgGlobal127.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput127 sgGlobal126 signLocal127.res localInputWords127 sgGlobalWords126
    (literalWords signLocal127.res.st.mem) signLocal127 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees127 s

theorem sign_sparse_steps_127 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      16384 16384 (sgGlobal127.toState s 0x1040#64) := by
  have previous := sign_sparse_steps_95 s
  have h96 := sparse_step96 s
  have h97 := sparse_step97 s
  have h98 := sparse_step98 s
  have h99 := sparse_step99 s
  have h100 := sparse_step100 s
  have h101 := sparse_step101 s
  have h102 := sparse_step102 s
  have h103 := sparse_step103 s
  have h104 := sparse_step104 s
  have h105 := sparse_step105 s
  have h106 := sparse_step106 s
  have h107 := sparse_step107 s
  have h108 := sparse_step108 s
  have h109 := sparse_step109 s
  have h110 := sparse_step110 s
  have h111 := sparse_step111 s
  have h112 := sparse_step112 s
  have h113 := sparse_step113 s
  have h114 := sparse_step114 s
  have h115 := sparse_step115 s
  have h116 := sparse_step116 s
  have h117 := sparse_step117 s
  have h118 := sparse_step118 s
  have h119 := sparse_step119 s
  have h120 := sparse_step120 s
  have h121 := sparse_step121 s
  have h122 := sparse_step122 s
  have h123 := sparse_step123 s
  have h124 := sparse_step124 s
  have h125 := sparse_step125 s
  have h126 := sparse_step126 s
  have h127 := sparse_step127 s
  exact (previous.trans (h96.trans (h97.trans (h98.trans (h99.trans (h100.trans (h101.trans (h102.trans (h103.trans (h104.trans (h105.trans (h106.trans (h107.trans (h108.trans (h109.trans (h110.trans (h111.trans (h112.trans (h113.trans (h114.trans (h115.trans (h116.trans (h117.trans (h118.trans (h119.trans (h120.trans (h121.trans (h122.trans (h123.trans (h124.trans (h125.trans (h126.trans h127))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
