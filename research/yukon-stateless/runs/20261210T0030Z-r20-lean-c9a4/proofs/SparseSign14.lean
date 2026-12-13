import SparseSign13

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords416 : List (Word × Word) := [(0x101718#64, 0x0#64), (0x101720#64, 0x0#64), (0x101728#64, 0x0#64), (0xffff30#64, 0x4030201ff000000#64), (0xffff38#64, 0xb0a09ff08070605#64)]
def localInput416 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff33#64)).set .x6 (.c 0x10171e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords416, []⟩

shrincs_block signLocal416 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput416

def sgGlobalWords416 : List (Word × Word) :=
  literalWords signLocal416.res.st.mem ++ sgGlobalWords415
def sgGlobal416 : SymState :=
  { signLocal416.res.st with mem := literalMem sgGlobalWords416 }

theorem local_agrees416 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords416 sgGlobalWords415 = true := by decide +kernel

theorem sparse_step416 (s : MachineState) :
    Steps signDecoderImage (sgGlobal415.toState s 0x1040#64)
      128 128 (sgGlobal416.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1028#64 128
    localInput416 sgGlobal415 signLocal416.res localInputWords416 sgGlobalWords415
    (literalWords signLocal416.res.st.mem) signLocal416 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees416 s

def localInputWords417 : List (Word × Word) := [(0x101728#64, 0xa09#64), (0x101730#64, 0x0#64), (0xffff38#64, 0xb0a09ff08070605#64), (0xffff40#64, 0xf0f1f0f0f0e0d0c#64), (0xffff48#64, 0x10101ff000e0f0f#64)]
def localInput417 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff3f#64)).set .x6 (.c 0x10172a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3f#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords417, []⟩

shrincs_block signLocal417 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput417

def sgGlobalWords417 : List (Word × Word) :=
  literalWords signLocal417.res.st.mem ++ sgGlobalWords416
def sgGlobal417 : SymState :=
  { signLocal417.res.st with mem := literalMem sgGlobalWords417 }

theorem local_agrees417 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords417 sgGlobalWords416 = true := by decide +kernel

theorem sparse_step417 (s : MachineState) :
    Steps signDecoderImage (sgGlobal416.toState s 0x1028#64)
      128 128 (sgGlobal417.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1020#64 128
    localInput417 sgGlobal416 signLocal417.res localInputWords417 sgGlobalWords416
    (literalWords signLocal417.res.st.mem) signLocal417 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees417 s

def localInputWords418 : List (Word × Word) := [(0x101730#64, 0xe0f0f0f0f#64), (0x101738#64, 0x0#64), (0x101740#64, 0x0#64), (0xffff48#64, 0x10101ff000e0f0f#64), (0xffff50#64, 0x101ff0101010101#64)]
def localInput418 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff4b#64)).set .x6 (.c 0x101737#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords418, []⟩

shrincs_block signLocal418 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput418

def sgGlobalWords418 : List (Word × Word) :=
  literalWords signLocal418.res.st.mem ++ sgGlobalWords417
def sgGlobal418 : SymState :=
  { signLocal418.res.st with mem := literalMem sgGlobalWords418 }

theorem local_agrees418 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords418 sgGlobalWords417 = true := by decide +kernel

theorem sparse_step418 (s : MachineState) :
    Steps signDecoderImage (sgGlobal417.toState s 0x1020#64)
      128 128 (sgGlobal418.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput418 sgGlobal417 signLocal418.res localInputWords418 sgGlobalWords417
    (literalWords signLocal418.res.st.mem) signLocal418 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees418 s

def localInputWords419 : List (Word × Word) := [(0x101740#64, 0x101010101#64), (0x101748#64, 0x0#64), (0x101750#64, 0x0#64), (0xffff50#64, 0x101ff0101010101#64), (0xffff58#64, 0x10f010101010101#64)]
def localInput419 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff52#64)).set .x6 (.c 0x101745#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords419, []⟩

shrincs_block signLocal419 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput419

def sgGlobalWords419 : List (Word × Word) :=
  literalWords signLocal419.res.st.mem ++ sgGlobalWords418
def sgGlobal419 : SymState :=
  { signLocal419.res.st with mem := literalMem sgGlobalWords419 }

theorem local_agrees419 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords419 sgGlobalWords418 = true := by decide +kernel

theorem sparse_step419 (s : MachineState) :
    Steps signDecoderImage (sgGlobal418.toState s 0x1040#64)
      128 128 (sgGlobal419.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput419 sgGlobal418 signLocal419.res localInputWords419 sgGlobalWords418
    (literalWords signLocal419.res.st.mem) signLocal419 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees419 s

def localInputWords420 : List (Word × Word) := [(0x101750#64, 0x1#64), (0x101758#64, 0x0#64), (0xffff60#64, 0x10100010101#64)]
def localInput420 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff60#64)).set .x6 (.c 0x101751#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords420, []⟩

shrincs_block signLocal420 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput420

def sgGlobalWords420 : List (Word × Word) :=
  literalWords signLocal420.res.st.mem ++ sgGlobalWords419
def sgGlobal420 : SymState :=
  { signLocal420.res.st with mem := literalMem sgGlobalWords420 }

theorem local_agrees420 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords420 sgGlobalWords419 = true := by decide +kernel

theorem sparse_step420 (s : MachineState) :
    Steps signDecoderImage (sgGlobal419.toState s 0x1040#64)
      128 128 (sgGlobal420.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput420 sgGlobal419 signLocal420.res localInputWords420 sgGlobalWords419
    (literalWords signLocal420.res.st.mem) signLocal420 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees420 s

def localInputWords421 : List (Word × Word) := [(0x101760#64, 0x0#64), (0x101768#64, 0x0#64), (0xffff60#64, 0x10100010101#64)]
def localInput421 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff64#64)).set .x6 (.c 0x101760#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords421, []⟩

shrincs_block signLocal421 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput421

def sgGlobalWords421 : List (Word × Word) :=
  literalWords signLocal421.res.st.mem ++ sgGlobalWords420
def sgGlobal421 : SymState :=
  { signLocal421.res.st with mem := literalMem sgGlobalWords421 }

theorem local_agrees421 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords421 sgGlobalWords420 = true := by decide +kernel

theorem sparse_step421 (s : MachineState) :
    Steps signDecoderImage (sgGlobal420.toState s 0x1038#64)
      128 128 (sgGlobal421.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput421 sgGlobal420 signLocal421.res localInputWords421 sgGlobalWords420
    (literalWords signLocal421.res.st.mem) signLocal421 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees421 s

def localInputWords422 : List (Word × Word) := [(0x101768#64, 0x0#64), (0x101770#64, 0x0#64), (0x101778#64, 0x0#64), (0xffff60#64, 0x10100010101#64), (0xffff68#64, 0x60504060809ee00#64)]
def localInput422 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff67#64)).set .x6 (.c 0x10176e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords422, []⟩

shrincs_block signLocal422 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput422

def sgGlobalWords422 : List (Word × Word) :=
  literalWords signLocal422.res.st.mem ++ sgGlobalWords421
def sgGlobal422 : SymState :=
  { signLocal422.res.st with mem := literalMem sgGlobalWords422 }

theorem local_agrees422 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords422 sgGlobalWords421 = true := by decide +kernel

theorem sparse_step422 (s : MachineState) :
    Steps signDecoderImage (sgGlobal421.toState s 0x1030#64)
      128 128 (sgGlobal422.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput422 sgGlobal421 signLocal422.res localInputWords422 sgGlobalWords421
    (literalWords signLocal422.res.st.mem) signLocal422 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees422 s

def localInputWords423 : List (Word × Word) := [(0x101778#64, 0x0#64), (0x101780#64, 0x0#64), (0x101788#64, 0x0#64), (0xffff68#64, 0x60504060809ee00#64), (0xffff70#64, 0x4040406080807ef#64)]
def localInput423 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff69#64)).set .x6 (.c 0x10177d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords423, []⟩

shrincs_block signLocal423 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput423

def sgGlobalWords423 : List (Word × Word) :=
  literalWords signLocal423.res.st.mem ++ sgGlobalWords422
def sgGlobal423 : SymState :=
  { signLocal423.res.st with mem := literalMem sgGlobalWords423 }

theorem local_agrees423 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords423 sgGlobalWords422 = true := by decide +kernel

theorem sparse_step423 (s : MachineState) :
    Steps signDecoderImage (sgGlobal422.toState s 0x1030#64)
      128 128 (sgGlobal423.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput423 sgGlobal422 signLocal423.res localInputWords423 sgGlobalWords422
    (literalWords signLocal423.res.st.mem) signLocal423 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees423 s

def localInputWords424 : List (Word × Word) := [(0x101788#64, 0x807#64), (0x101790#64, 0x0#64), (0xffff70#64, 0x4040406080807ef#64), (0xffff78#64, 0x4040608080706df#64)]
def localInput424 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff73#64)).set .x6 (.c 0x10178a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3b#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords424, []⟩

shrincs_block signLocal424 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput424

def sgGlobalWords424 : List (Word × Word) :=
  literalWords signLocal424.res.st.mem ++ sgGlobalWords423
def sgGlobal424 : SymState :=
  { signLocal424.res.st with mem := literalMem sgGlobalWords424 }

theorem local_agrees424 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords424 sgGlobalWords423 = true := by decide +kernel

theorem sparse_step424 (s : MachineState) :
    Steps signDecoderImage (sgGlobal423.toState s 0x1028#64)
      128 128 (sgGlobal424.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1020#64 128
    localInput424 sgGlobal423 signLocal424.res localInputWords424 sgGlobalWords423
    (literalWords signLocal424.res.st.mem) signLocal424 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees424 s

def localInputWords425 : List (Word × Word) := [(0x101790#64, 0x4000608080706#64), (0x101798#64, 0x0#64), (0x1017a0#64, 0x0#64), (0xffff78#64, 0x4040608080706df#64), (0xffff80#64, 0x4040508080606df#64), (0xffff88#64, 0x8090408070604ef#64)]
def localInput425 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff7f#64)).set .x6 (.c 0x101797#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x4#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords425, []⟩

shrincs_block signLocal425 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput425

def sgGlobalWords425 : List (Word × Word) :=
  literalWords signLocal425.res.st.mem ++ sgGlobalWords424
def sgGlobal425 : SymState :=
  { signLocal425.res.st with mem := literalMem sgGlobalWords425 }

theorem local_agrees425 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords425 sgGlobalWords424 = true := by decide +kernel

theorem sparse_step425 (s : MachineState) :
    Steps signDecoderImage (sgGlobal424.toState s 0x1020#64)
      128 128 (sgGlobal425.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1028#64 128
    localInput425 sgGlobal424 signLocal425.res localInputWords425 sgGlobalWords424
    (literalWords signLocal425.res.st.mem) signLocal425 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees425 s

def localInputWords426 : List (Word × Word) := [(0x1017a0#64, 0x70604#64), (0x1017a8#64, 0x0#64), (0xffff88#64, 0x8090408070604ef#64), (0xffff90#64, 0x8080706050406fd#64)]
def localInput426 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff8c#64)).set .x6 (.c 0x1017a3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1d#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords426, []⟩

shrincs_block signLocal426 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput426

def sgGlobalWords426 : List (Word × Word) :=
  literalWords signLocal426.res.st.mem ++ sgGlobalWords425
def sgGlobal426 : SymState :=
  { signLocal426.res.st with mem := literalMem sgGlobalWords426 }

theorem local_agrees426 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords426 sgGlobalWords425 = true := by decide +kernel

theorem sparse_step426 (s : MachineState) :
    Steps signDecoderImage (sgGlobal425.toState s 0x1028#64)
      128 128 (sgGlobal426.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1010#64 128
    localInput426 sgGlobal425 signLocal426.res localInputWords426 sgGlobalWords425
    (literalWords signLocal426.res.st.mem) signLocal426 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees426 s

def localInputWords427 : List (Word × Word) := [(0x1017b0#64, 0x0#64), (0x1017b8#64, 0x0#64), (0xffff98#64, 0x8080706040406fd#64), (0xffffa0#64, 0x8080606040406fd#64)]
def localInput427 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xffff98#64)).set .x6 (.c 0x1017b0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords427, []⟩

shrincs_block signLocal427 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput427

def sgGlobalWords427 : List (Word × Word) :=
  literalWords signLocal427.res.st.mem ++ sgGlobalWords426
def sgGlobal427 : SymState :=
  { signLocal427.res.st with mem := literalMem sgGlobalWords427 }

theorem local_agrees427 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords427 sgGlobalWords426 = true := by decide +kernel

theorem sparse_step427 (s : MachineState) :
    Steps signDecoderImage (sgGlobal426.toState s 0x1010#64)
      128 128 (sgGlobal427.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1030#64 128
    localInput427 sgGlobal426 signLocal427.res localInputWords427 sgGlobalWords426
    (literalWords signLocal427.res.st.mem) signLocal427 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees427 s

def localInputWords428 : List (Word × Word) := [(0x1017b8#64, 0x4040006#64), (0x1017c0#64, 0x0#64), (0x1017c8#64, 0x0#64), (0xffffa0#64, 0x8080606040406fd#64), (0xffffa8#64, 0x8070604040405fd#64), (0xffffb0#64, 0xdf050406080904de#64)]
def localInput428 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffffa5#64)).set .x6 (.c 0x1017bc#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0x6#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords428, []⟩

shrincs_block signLocal428 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput428

def sgGlobalWords428 : List (Word × Word) :=
  literalWords signLocal428.res.st.mem ++ sgGlobalWords427
def sgGlobal428 : SymState :=
  { signLocal428.res.st with mem := literalMem sgGlobalWords428 }

theorem local_agrees428 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords428 sgGlobalWords427 = true := by decide +kernel

theorem sparse_step428 (s : MachineState) :
    Steps signDecoderImage (sgGlobal427.toState s 0x1030#64)
      128 128 (sgGlobal428.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput428 sgGlobal427 signLocal428.res localInputWords428 sgGlobalWords427
    (literalWords signLocal428.res.st.mem) signLocal428 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees428 s

def localInputWords429 : List (Word × Word) := [(0x1017c8#64, 0x0#64), (0x1017d0#64, 0x0#64), (0xffffb0#64, 0xdf050406080904de#64), (0xffffb8#64, 0xbf04040608080706#64)]
def localInput429 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xffffb1#64)).set .x6 (.c 0x1017c9#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x6f#64)).set .x30 (.c 0x7#64), literalMem localInputWords429, []⟩

shrincs_block signLocal429 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput429

def sgGlobalWords429 : List (Word × Word) :=
  literalWords signLocal429.res.st.mem ++ sgGlobalWords428
def sgGlobal429 : SymState :=
  { signLocal429.res.st with mem := literalMem sgGlobalWords429 }

theorem local_agrees429 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords429 sgGlobalWords428 = true := by decide +kernel

theorem sparse_step429 (s : MachineState) :
    Steps signDecoderImage (sgGlobal428.toState s 0x1040#64)
      128 128 (sgGlobal429.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput429 sgGlobal428 signLocal429.res localInputWords429 sgGlobalWords428
    (literalWords signLocal429.res.st.mem) signLocal429 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees429 s

def localInputWords430 : List (Word × Word) := [(0x1017d0#64, 0x608080706#64), (0x1017d8#64, 0x0#64), (0x1017e0#64, 0x0#64), (0xffffb8#64, 0xbf04040608080706#64), (0xffffc0#64, 0xbf04060808070604#64), (0xffffc8#64, 0xef04050808060604#64)]
def localInput430 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xffffbd#64)).set .x6 (.c 0x1017d6#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x6#64)).set .x30 (.c 0x3#64), literalMem localInputWords430, []⟩

shrincs_block signLocal430 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput430

def sgGlobalWords430 : List (Word × Word) :=
  literalWords signLocal430.res.st.mem ++ sgGlobalWords429
def sgGlobal430 : SymState :=
  { signLocal430.res.st with mem := literalMem sgGlobalWords430 }

theorem local_agrees430 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords430 sgGlobalWords429 = true := by decide +kernel

theorem sparse_step430 (s : MachineState) :
    Steps signDecoderImage (sgGlobal429.toState s 0x1038#64)
      128 128 (sgGlobal430.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput430 sgGlobal429 signLocal430.res localInputWords430 sgGlobalWords429
    (literalWords signLocal430.res.st.mem) signLocal430 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees430 s

def localInputWords431 : List (Word × Word) := [(0x1017e0#64, 0x604#64), (0x1017e8#64, 0x0#64), (0xffffc8#64, 0xef04050808060604#64), (0xffffd0#64, 0xfb09040408070604#64)]
def localInput431 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffffca#64)).set .x6 (.c 0x1017e2#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x2f#64)).set .x29 (.c 0x6#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords431, []⟩

shrincs_block signLocal431 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput431

def sgGlobalWords431 : List (Word × Word) :=
  literalWords signLocal431.res.st.mem ++ sgGlobalWords430
def sgGlobal431 : SymState :=
  { signLocal431.res.st with mem := literalMem sgGlobalWords431 }

theorem local_agrees431 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords431 sgGlobalWords430 = true := by decide +kernel

theorem sparse_step431 (s : MachineState) :
    Steps signDecoderImage (sgGlobal430.toState s 0x1040#64)
      128 128 (sgGlobal431.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput431 sgGlobal430 signLocal431.res localInputWords431 sgGlobalWords430
    (literalWords signLocal431.res.st.mem) signLocal431 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees431 s

def localInputWords432 : List (Word × Word) := [(0x1017e8#64, 0x4040008070604#64), (0x1017f0#64, 0x0#64), (0x1017f8#64, 0x0#64), (0xffffd0#64, 0xfb09040408070604#64), (0xffffd8#64, 0xfb08070605040608#64), (0xffffe0#64, 0xfb08070604040608#64)]
def localInput432 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffffd6#64)).set .x6 (.c 0x1017ef#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x4#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords432, []⟩

shrincs_block signLocal432 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput432

def sgGlobalWords432 : List (Word × Word) :=
  literalWords signLocal432.res.st.mem ++ sgGlobalWords431
def sgGlobal432 : SymState :=
  { signLocal432.res.st with mem := literalMem sgGlobalWords432 }

theorem local_agrees432 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords432 sgGlobalWords431 = true := by decide +kernel

theorem sparse_step432 (s : MachineState) :
    Steps signDecoderImage (sgGlobal431.toState s 0x1038#64)
      128 128 (sgGlobal432.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1020#64 128
    localInput432 sgGlobal431 signLocal432.res localInputWords432 sgGlobalWords431
    (literalWords signLocal432.res.st.mem) signLocal432 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees432 s

def localInputWords433 : List (Word × Word) := [(0x1017f8#64, 0x608#64), (0x101800#64, 0x0#64), (0xffffe0#64, 0xfb08070604040608#64), (0xffffe8#64, 0xfb08060604040608#64)]
def localInput433 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xffffe2#64)).set .x6 (.c 0x1017fb#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords433, []⟩

shrincs_block signLocal433 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput433

def sgGlobalWords433 : List (Word × Word) :=
  literalWords signLocal433.res.st.mem ++ sgGlobalWords432
def sgGlobal433 : SymState :=
  { signLocal433.res.st with mem := literalMem sgGlobalWords433 }

theorem local_agrees433 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords433 sgGlobalWords432 = true := by decide +kernel

theorem sparse_step433 (s : MachineState) :
    Steps signDecoderImage (sgGlobal432.toState s 0x1020#64)
      128 128 (sgGlobal433.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput433 sgGlobal432 signLocal433.res localInputWords433 sgGlobalWords432
    (literalWords signLocal433.res.st.mem) signLocal433 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees433 s

def localInputWords434 : List (Word × Word) := [(0x100000#64, 0x100#64), (0x100008#64, 0xb#64), (0x100010#64, 0x0#64), (0x100018#64, 0x1#64), (0x100020#64, 0x0#64), (0x100028#64, 0x0#64), (0x100030#64, 0x0#64), (0x101808#64, 0x0#64), (0xffe7f0#64, 0x0#64), (0xffe7f8#64, 0x0#64), (0xffe800#64, 0x0#64), (0xffe808#64, 0x0#64), (0xffe810#64, 0x0#64), (0xffe818#64, 0x0#64), (0xffe820#64, 0x0#64), (0xffffe8#64, 0xfb08060604040608#64), (0xfffff0#64, 0x8070604040508#64)]
def localInput434 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffffef#64)).set .x6 (.c 0x101808#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x8#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords434, []⟩

shrincs_block signLocal434 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput434

def sgGlobalWords434 : List (Word × Word) :=
  literalWords signLocal434.res.st.mem ++ sgGlobalWords433
def sgGlobal434 : SymState :=
  { signLocal434.res.st with mem := literalMem sgGlobalWords434 }

theorem local_agrees434 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords434 sgGlobalWords433 = true := by decide +kernel

theorem sparse_step434 (s : MachineState) :
    Steps signDecoderImage (sgGlobal433.toState s 0x1038#64)
      128 128 (sgGlobal434.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1060#64 128
    localInput434 sgGlobal433 signLocal434.res localInputWords434 sgGlobalWords433
    (literalWords signLocal434.res.st.mem) signLocal434 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees434 s

def localInputWords435 : List (Word × Word) := [(0x100030#64, 0x0#64), (0x100038#64, 0x0#64), (0x100040#64, 0xd33c0#64), (0x100048#64, 0x5e620#64), (0x100050#64, 0x1f76#64), (0x100058#64, 0x3f#64), (0x100060#64, 0x5b7c00#64), (0x100068#64, 0x9#64), (0x100070#64, 0x6ffe0200#64), (0x100078#64, 0x5b7c00#64), (0x100080#64, 0x1ffb40#64), (0x100088#64, 0x13440#64), (0x100090#64, 0x66c#64), (0x100098#64, 0xff#64), (0x1000a0#64, 0x5b6400#64), (0x1000a8#64, 0xb#64), (0x1000b0#64, 0x5ffc0200#64), (0x1000b8#64, 0x5b8400#64), (0x1000c0#64, 0x24eec0#64), (0x1000c8#64, 0x95d0#64), (0x1000d0#64, 0x31f#64), (0x1000d8#64, 0xff#64), (0xffe828#64, 0x0#64), (0xffe830#64, 0x0#64), (0xffe838#64, 0x0#64), (0xffe840#64, 0x0#64), (0xffe848#64, 0x0#64), (0xffe850#64, 0x0#64), (0xffe858#64, 0x0#64), (0xffe860#64, 0x0#64), (0xffe868#64, 0x0#64), (0xffe870#64, 0x0#64), (0xffe878#64, 0x0#64), (0xffe880#64, 0x0#64), (0xffe888#64, 0x0#64), (0xffe890#64, 0x0#64), (0xffe898#64, 0x0#64), (0xffe8a0#64, 0x0#64), (0xffe8a8#64, 0x0#64), (0xffe8b0#64, 0x0#64), (0xffe8b8#64, 0x0#64), (0xffe8c0#64, 0x0#64), (0xffe8c8#64, 0x0#64)]
def localInput435 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffe820#64)).set .x6 (.c 0x100030#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords435, []⟩

shrincs_block signLocal435 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput435

def sgGlobalWords435 : List (Word × Word) :=
  literalWords signLocal435.res.st.mem ++ sgGlobalWords434
def sgGlobal435 : SymState :=
  { signLocal435.res.st with mem := literalMem sgGlobalWords435 }

theorem local_agrees435 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords435 sgGlobalWords434 = true := by decide +kernel

theorem sparse_step435 (s : MachineState) :
    Steps signDecoderImage (sgGlobal434.toState s 0x1060#64)
      128 128 (sgGlobal435.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput435 sgGlobal434 signLocal435.res localInputWords435 sgGlobalWords434
    (literalWords signLocal435.res.st.mem) signLocal435 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees435 s

def localInputWords436 : List (Word × Word) := [(0x1000e0#64, 0x5b8400#64), (0x1000e8#64, 0xb#64), (0x1000f0#64, 0x4ff80200#64), (0x1000f8#64, 0x5bc400#64), (0x100100#64, 0x2944c0#64), (0x100108#64, 0x5070#64), (0x100110#64, 0x1ad#64), (0x100118#64, 0x7f#64), (0x100120#64, 0x5c0400#64), (0x100128#64, 0xa#64), (0x100130#64, 0x3ff00200#64), (0x100138#64, 0x5c4400#64), (0x100140#64, 0x2d88c0#64), (0x100148#64, 0x2e50#64), (0x100150#64, 0xf7#64), (0x100158#64, 0x3f#64), (0x100160#64, 0x5c8400#64), (0x100168#64, 0x9#64), (0x100170#64, 0x2fe00200#64), (0x100178#64, 0x5cc400#64), (0x100180#64, 0x3208c0#64), (0xffe8d0#64, 0x0#64), (0xffe8d8#64, 0x0#64), (0xffe8e0#64, 0x0#64), (0xffe8e8#64, 0x0#64), (0xffe8f0#64, 0x0#64), (0xffe8f8#64, 0x0#64), (0xffe900#64, 0x0#64), (0xffe908#64, 0x0#64), (0xffe910#64, 0x0#64), (0xffe918#64, 0x0#64), (0xffe920#64, 0x0#64), (0xffe928#64, 0x0#64), (0xffe930#64, 0x0#64), (0xffe938#64, 0x0#64), (0xffe940#64, 0x0#64), (0xffe948#64, 0x0#64), (0xffe950#64, 0x0#64), (0xffe958#64, 0x0#64), (0xffe960#64, 0x0#64), (0xffe968#64, 0x0#64), (0xffe970#64, 0x0#64)]
def localInput436 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffe8c8#64)).set .x6 (.c 0x1000e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xff#64)).set .x31 (.c 0x1#64), literalMem localInputWords436, []⟩

shrincs_block signLocal436 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput436

def sgGlobalWords436 : List (Word × Word) :=
  literalWords signLocal436.res.st.mem ++ sgGlobalWords435
def sgGlobal436 : SymState :=
  { signLocal436.res.st with mem := literalMem sgGlobalWords436 }

theorem local_agrees436 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords436 sgGlobalWords435 = true := by decide +kernel

theorem sparse_step436 (s : MachineState) :
    Steps signDecoderImage (sgGlobal435.toState s 0x1068#64)
      128 128 (sgGlobal436.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput436 sgGlobal435 signLocal436.res localInputWords436 sgGlobalWords435
    (literalWords signLocal436.res.st.mem) signLocal436 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees436 s

def localInputWords437 : List (Word × Word) := [(0x100188#64, 0x1c50#64), (0x100190#64, 0x97#64), (0x100198#64, 0x1f#64), (0x1001a0#64, 0x5d0400#64), (0x1001a8#64, 0x8#64), (0x1001b0#64, 0x1fc00200#64), (0x1001b8#64, 0x5d4400#64), (0x1001c0#64, 0x3700c0#64), (0x1001c8#64, 0x1260#64), (0x1001d0#64, 0x62#64), (0x1001d8#64, 0xf#64), (0x1001e0#64, 0x5d8400#64), (0x1001e8#64, 0x7#64), (0x1001f0#64, 0xf800200#64), (0x1001f8#64, 0x5dc400#64), (0x100200#64, 0x4858c0#64), (0x100208#64, 0x108#64), (0x100210#64, 0xb#64), (0x100218#64, 0x0#64), (0x100220#64, 0x5e3c00#64), (0x100228#64, 0x3#64), (0x100230#64, 0xffffffffff000200#64), (0xffe978#64, 0x0#64), (0xffe980#64, 0x0#64), (0xffe988#64, 0x0#64), (0xffe990#64, 0x0#64), (0xffe998#64, 0x0#64), (0xffe9a0#64, 0x0#64), (0xffe9a8#64, 0x0#64), (0xffe9b0#64, 0x0#64), (0xffe9b8#64, 0x0#64), (0xffe9c0#64, 0x0#64), (0xffe9c8#64, 0x0#64), (0xffe9d0#64, 0x0#64), (0xffe9d8#64, 0x0#64), (0xffe9e0#64, 0x0#64), (0xffe9e8#64, 0x0#64), (0xffe9f0#64, 0x0#64), (0xffe9f8#64, 0x0#64), (0xffea00#64, 0x0#64), (0xffea08#64, 0x0#64), (0xffea10#64, 0x0#64), (0xffea18#64, 0x0#64), (0xffea20#64, 0x0#64)]
def localInput437 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffe978#64)).set .x6 (.c 0x100188#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3208c0#64)).set .x31 (.c 0x1#64), literalMem localInputWords437, []⟩

shrincs_block signLocal437 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput437

def sgGlobalWords437 : List (Word × Word) :=
  literalWords signLocal437.res.st.mem ++ sgGlobalWords436
def sgGlobal437 : SymState :=
  { signLocal437.res.st with mem := literalMem sgGlobalWords437 }

theorem local_agrees437 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords437 sgGlobalWords436 = true := by decide +kernel

theorem sparse_step437 (s : MachineState) :
    Steps signDecoderImage (sgGlobal436.toState s 0x1058#64)
      128 128 (sgGlobal437.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput437 sgGlobal436 signLocal437.res localInputWords437 sgGlobalWords436
    (literalWords signLocal437.res.st.mem) signLocal437 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees437 s

def localInputWords438 : List (Word × Word) := [(0x100230#64, 0xffffffffff000200#64), (0x100238#64, 0x5e4400#64), (0x100240#64, 0x0#64), (0x100248#64, 0x0#64), (0x100250#64, 0x0#64), (0x100258#64, 0x0#64), (0x100260#64, 0x0#64), (0x100268#64, 0x0#64), (0x100270#64, 0x0#64), (0x100278#64, 0x0#64), (0x100280#64, 0x1f0#64), (0x100288#64, 0xb#64), (0x100290#64, 0x0#64), (0x100298#64, 0x1#64), (0x1002a0#64, 0x0#64), (0x1002a8#64, 0x0#64), (0x1002b0#64, 0x0#64), (0x1002b8#64, 0x0#64), (0x1002c0#64, 0xce4a0#64), (0x1002c8#64, 0x60db0#64), (0x1002d0#64, 0x2049#64), (0x1002d8#64, 0x3f#64), (0xffea28#64, 0x0#64), (0xffea30#64, 0x0#64), (0xffea38#64, 0x0#64), (0xffea40#64, 0x0#64), (0xffea48#64, 0x0#64), (0xffea50#64, 0x0#64), (0xffea58#64, 0x0#64), (0xffea60#64, 0x0#64), (0xffea68#64, 0x0#64), (0xffea70#64, 0x0#64), (0xffea78#64, 0x0#64), (0xffea80#64, 0x0#64), (0xffea88#64, 0x0#64), (0xffea90#64, 0x0#64), (0xffea98#64, 0x0#64), (0xffeaa0#64, 0x0#64), (0xffeaa8#64, 0x0#64), (0xffeab0#64, 0x0#64), (0xffeab8#64, 0x0#64), (0xffeac0#64, 0x0#64), (0xffeac8#64, 0x0#64)]
def localInput438 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffea20#64)).set .x6 (.c 0x100230#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xffffffffff000200#64)).set .x31 (.c 0x1#64), literalMem localInputWords438, []⟩

shrincs_block signLocal438 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput438

def sgGlobalWords438 : List (Word × Word) :=
  literalWords signLocal438.res.st.mem ++ sgGlobalWords437
def sgGlobal438 : SymState :=
  { signLocal438.res.st with mem := literalMem sgGlobalWords438 }

theorem local_agrees438 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords438 sgGlobalWords437 = true := by decide +kernel

theorem sparse_step438 (s : MachineState) :
    Steps signDecoderImage (sgGlobal437.toState s 0x1060#64)
      128 128 (sgGlobal438.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput438 sgGlobal437 signLocal438.res localInputWords438 sgGlobalWords437
    (literalWords signLocal438.res.st.mem) signLocal438 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees438 s

def localInputWords439 : List (Word × Word) := [(0x1002e0#64, 0x5b7c00#64), (0x1002e8#64, 0x9#64), (0x1002f0#64, 0x7ffe1200#64), (0x1002f8#64, 0x5b7c00#64), (0x100300#64, 0x203020#64), (0x100308#64, 0x13ad0#64), (0x100310#64, 0x68f#64), (0x100318#64, 0xff#64), (0x100320#64, 0x5b6400#64), (0x100328#64, 0xb#64), (0x100330#64, 0x6ffc1200#64), (0x100338#64, 0x5b8400#64), (0x100340#64, 0x253ba0#64), (0x100348#64, 0x9960#64), (0x100350#64, 0x332#64), (0x100358#64, 0xff#64), (0x100360#64, 0x5b8400#64), (0x100368#64, 0xb#64), (0x100370#64, 0x5ff81200#64), (0x100378#64, 0x5bc400#64), (0x100380#64, 0x29a3a0#64), (0xffead0#64, 0x0#64), (0xffead8#64, 0x0#64), (0xffeae0#64, 0x0#64), (0xffeae8#64, 0x0#64), (0xffeaf0#64, 0x0#64), (0xffeaf8#64, 0x0#64), (0xffeb00#64, 0x0#64), (0xffeb08#64, 0x0#64), (0xffeb10#64, 0x0#64), (0xffeb18#64, 0x0#64), (0xffeb20#64, 0x0#64), (0xffeb28#64, 0x0#64), (0xffeb30#64, 0x0#64), (0xffeb38#64, 0x0#64), (0xffeb40#64, 0x0#64), (0xffeb48#64, 0x0#64), (0xffeb50#64, 0x0#64), (0xffeb58#64, 0x0#64), (0xffeb60#64, 0x0#64), (0xffeb68#64, 0x0#64), (0xffeb70#64, 0x0#64)]
def localInput439 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffeac8#64)).set .x6 (.c 0x1002e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3f#64)).set .x31 (.c 0x1#64), literalMem localInputWords439, []⟩

shrincs_block signLocal439 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput439

def sgGlobalWords439 : List (Word × Word) :=
  literalWords signLocal439.res.st.mem ++ sgGlobalWords438
def sgGlobal439 : SymState :=
  { signLocal439.res.st with mem := literalMem sgGlobalWords439 }

theorem local_agrees439 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords439 sgGlobalWords438 = true := by decide +kernel

theorem sparse_step439 (s : MachineState) :
    Steps signDecoderImage (sgGlobal438.toState s 0x1068#64)
      128 128 (sgGlobal439.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput439 sgGlobal438 signLocal439.res localInputWords439 sgGlobalWords438
    (literalWords signLocal439.res.st.mem) signLocal439 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees439 s

def localInputWords440 : List (Word × Word) := [(0x100388#64, 0x52e0#64), (0x100390#64, 0x1ba#64), (0x100398#64, 0x7f#64), (0x1003a0#64, 0x5c0400#64), (0x1003a8#64, 0xa#64), (0x1003b0#64, 0x4ff01200#64), (0x1003b8#64, 0x5c4400#64), (0x1003c0#64, 0x2df9a0#64), (0x1003c8#64, 0x3030#64), (0x1003d0#64, 0x101#64), (0x1003d8#64, 0x3f#64), (0x1003e0#64, 0x5c8400#64), (0x1003e8#64, 0x9#64), (0x1003f0#64, 0x3fe01200#64), (0x1003f8#64, 0x5cc400#64), (0x100400#64, 0x344da0#64), (0x100408#64, 0x16e0#64), (0x100410#64, 0x7a#64), (0x100418#64, 0xf#64), (0x100420#64, 0x5d2400#64), (0x100428#64, 0x7#64), (0x100430#64, 0x2fc01200#64), (0xffeb78#64, 0x0#64), (0xffeb80#64, 0x0#64), (0xffeb88#64, 0x0#64), (0xffeb90#64, 0x0#64), (0xffeb98#64, 0x0#64), (0xffeba0#64, 0x0#64), (0xffeba8#64, 0x0#64), (0xffebb0#64, 0x0#64), (0xffebb8#64, 0x0#64), (0xffebc0#64, 0x0#64), (0xffebc8#64, 0x0#64), (0xffebd0#64, 0x0#64), (0xffebd8#64, 0x0#64), (0xffebe0#64, 0x0#64), (0xffebe8#64, 0x0#64), (0xffebf0#64, 0x0#64), (0xffebf8#64, 0x0#64), (0xffec00#64, 0x0#64), (0xffec08#64, 0x0#64), (0xffec10#64, 0x0#64), (0xffec18#64, 0x0#64), (0xffec20#64, 0x0#64)]
def localInput440 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffeb78#64)).set .x6 (.c 0x100388#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x29a3a0#64)).set .x31 (.c 0x1#64), literalMem localInputWords440, []⟩

shrincs_block signLocal440 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput440

def sgGlobalWords440 : List (Word × Word) :=
  literalWords signLocal440.res.st.mem ++ sgGlobalWords439
def sgGlobal440 : SymState :=
  { signLocal440.res.st with mem := literalMem sgGlobalWords440 }

theorem local_agrees440 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords440 sgGlobalWords439 = true := by decide +kernel

theorem sparse_step440 (s : MachineState) :
    Steps signDecoderImage (sgGlobal439.toState s 0x1058#64)
      128 128 (sgGlobal440.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput440 sgGlobal439 signLocal440.res localInputWords440 sgGlobalWords439
    (literalWords signLocal440.res.st.mem) signLocal440 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees440 s

def localInputWords441 : List (Word × Word) := [(0x100430#64, 0x2fc01200#64), (0x100438#64, 0x5d4400#64), (0x100440#64, 0x36bda0#64), (0x100448#64, 0x1200#64), (0x100450#64, 0x60#64), (0x100458#64, 0xf#64), (0x100460#64, 0x5d4400#64), (0x100468#64, 0x7#64), (0x100470#64, 0x1f801200#64), (0x100478#64, 0x5d8400#64), (0x100480#64, 0x380da0#64), (0x100488#64, 0x10b0#64), (0x100490#64, 0x59#64), (0x100498#64, 0xf#64), (0x1004a0#64, 0x5d8400#64), (0x1004a8#64, 0x7#64), (0x1004b0#64, 0xf001200#64), (0x1004b8#64, 0x5e0400#64), (0x1004c0#64, 0x575da0#64), (0x1004c8#64, 0x108#64), (0x1004d0#64, 0xb#64), (0x1004d8#64, 0x0#64), (0xffec28#64, 0x0#64), (0xffec30#64, 0x0#64), (0xffec38#64, 0x0#64), (0xffec40#64, 0x0#64), (0xffec48#64, 0x0#64), (0xffec50#64, 0x0#64), (0xffec58#64, 0x0#64), (0xffec60#64, 0x0#64), (0xffec68#64, 0x0#64), (0xffec70#64, 0x0#64), (0xffec78#64, 0x0#64), (0xffec80#64, 0x0#64), (0xffec88#64, 0x0#64), (0xffec90#64, 0x0#64), (0xffec98#64, 0x0#64), (0xffeca0#64, 0x0#64), (0xffeca8#64, 0x0#64), (0xffecb0#64, 0x0#64), (0xffecb8#64, 0x0#64), (0xffecc0#64, 0x0#64), (0xffecc8#64, 0x0#64)]
def localInput441 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffec20#64)).set .x6 (.c 0x100430#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x2fc01200#64)).set .x31 (.c 0x1#64), literalMem localInputWords441, []⟩

shrincs_block signLocal441 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput441

def sgGlobalWords441 : List (Word × Word) :=
  literalWords signLocal441.res.st.mem ++ sgGlobalWords440
def sgGlobal441 : SymState :=
  { signLocal441.res.st with mem := literalMem sgGlobalWords441 }

theorem local_agrees441 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords441 sgGlobalWords440 = true := by decide +kernel

theorem sparse_step441 (s : MachineState) :
    Steps signDecoderImage (sgGlobal440.toState s 0x1060#64)
      128 128 (sgGlobal441.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput441 sgGlobal440 signLocal441.res localInputWords441 sgGlobalWords440
    (literalWords signLocal441.res.st.mem) signLocal441 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees441 s

def localInputWords442 : List (Word × Word) := [(0x1004e0#64, 0x5ef400#64), (0x1004e8#64, 0x3#64), (0x1004f0#64, 0xfffffffffe001200#64), (0x1004f8#64, 0x5f0400#64), (0x100500#64, 0x100#64), (0x100508#64, 0xb#64), (0x100510#64, 0x0#64), (0x100518#64, 0x1#64), (0x100520#64, 0x0#64), (0x100528#64, 0x0#64), (0x100530#64, 0x0#64), (0x100538#64, 0x0#64), (0x100540#64, 0xe7ee0#64), (0x100548#64, 0x54090#64), (0x100550#64, 0x1c03#64), (0x100558#64, 0x1f#64), (0x100560#64, 0x5b7e00#64), (0x100568#64, 0x8#64), (0x100570#64, 0x6ffe2200#64), (0x100578#64, 0x5b7e00#64), (0x100580#64, 0x1edc60#64), (0xffecd0#64, 0x0#64), (0xffecd8#64, 0x0#64), (0xffece0#64, 0x0#64), (0xffece8#64, 0x0#64), (0xffecf0#64, 0x0#64), (0xffecf8#64, 0x0#64), (0xffed00#64, 0x0#64), (0xffed08#64, 0x0#64), (0xffed10#64, 0x0#64), (0xffed18#64, 0x0#64), (0xffed20#64, 0x0#64), (0xffed28#64, 0x0#64), (0xffed30#64, 0x0#64), (0xffed38#64, 0x0#64), (0xffed40#64, 0x0#64), (0xffed48#64, 0x0#64), (0xffed50#64, 0x0#64), (0xffed58#64, 0x0#64), (0xffed60#64, 0x0#64), (0xffed68#64, 0x0#64), (0xffed70#64, 0x0#64)]
def localInput442 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffecc8#64)).set .x6 (.c 0x1004e0#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords442, []⟩

shrincs_block signLocal442 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput442

def sgGlobalWords442 : List (Word × Word) :=
  literalWords signLocal442.res.st.mem ++ sgGlobalWords441
def sgGlobal442 : SymState :=
  { signLocal442.res.st with mem := literalMem sgGlobalWords442 }

theorem local_agrees442 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords442 sgGlobalWords441 = true := by decide +kernel

theorem sparse_step442 (s : MachineState) :
    Steps signDecoderImage (sgGlobal441.toState s 0x1068#64)
      128 128 (sgGlobal442.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput442 sgGlobal441 signLocal442.res localInputWords442 sgGlobalWords441
    (literalWords signLocal442.res.st.mem) signLocal442 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees442 s

def localInputWords443 : List (Word × Word) := [(0x100588#64, 0x12930#64), (0x100590#64, 0x631#64), (0x100598#64, 0xff#64), (0x1005a0#64, 0x5b6200#64), (0x1005a8#64, 0xb#64), (0x1005b0#64, 0x5ffc2200#64), (0x1005b8#64, 0x5b8200#64), (0x1005c0#64, 0x236b60#64), (0x1005c8#64, 0x9750#64), (0x1005d0#64, 0x327#64), (0x1005d8#64, 0xff#64), (0x1005e0#64, 0x5b8200#64), (0x1005e8#64, 0xb#64), (0x1005f0#64, 0x4ff82200#64), (0x1005f8#64, 0x5bc200#64), (0x100600#64, 0x28fc60#64), (0x100608#64, 0x3e40#64), (0x100610#64, 0x14c#64), (0x100618#64, 0x3f#64), (0x100620#64, 0x5c2200#64), (0x100628#64, 0x9#64), (0x100630#64, 0x3ff02200#64), (0xffed78#64, 0x0#64), (0xffed80#64, 0x0#64), (0xffed88#64, 0x0#64), (0xffed90#64, 0x0#64), (0xffed98#64, 0x0#64), (0xffeda0#64, 0x0#64), (0xffeda8#64, 0x0#64), (0xffedb0#64, 0x0#64), (0xffedb8#64, 0x0#64), (0xffedc0#64, 0x0#64), (0xffedc8#64, 0x0#64), (0xffedd0#64, 0x0#64), (0xffedd8#64, 0x0#64), (0xffede0#64, 0x0#64), (0xffede8#64, 0x0#64), (0xffedf0#64, 0x0#64), (0xffedf8#64, 0x0#64), (0xffee00#64, 0x0#64), (0xffee08#64, 0x0#64), (0xffee10#64, 0x0#64), (0xffee18#64, 0x0#64), (0xffee20#64, 0x0#64)]
def localInput443 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffed78#64)).set .x6 (.c 0x100588#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1edc60#64)).set .x31 (.c 0x1#64), literalMem localInputWords443, []⟩

shrincs_block signLocal443 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput443

def sgGlobalWords443 : List (Word × Word) :=
  literalWords signLocal443.res.st.mem ++ sgGlobalWords442
def sgGlobal443 : SymState :=
  { signLocal443.res.st with mem := literalMem sgGlobalWords443 }

theorem local_agrees443 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords443 sgGlobalWords442 = true := by decide +kernel

theorem sparse_step443 (s : MachineState) :
    Steps signDecoderImage (sgGlobal442.toState s 0x1058#64)
      128 128 (sgGlobal443.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput443 sgGlobal442 signLocal443.res localInputWords443 sgGlobalWords442
    (literalWords signLocal443.res.st.mem) signLocal443 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees443 s

def localInputWords444 : List (Word × Word) := [(0x100630#64, 0x3ff02200#64), (0x100638#64, 0x5c4200#64), (0x100640#64, 0x2b4260#64), (0x100648#64, 0x2c10#64), (0x100650#64, 0xeb#64), (0x100658#64, 0x3f#64), (0x100660#64, 0x5c4200#64), (0x100668#64, 0x9#64), (0x100670#64, 0x2fe02200#64), (0x100678#64, 0x5c8200#64), (0x100680#64, 0x308e60#64), (0x100688#64, 0x16e0#64), (0x100690#64, 0x7a#64), (0x100698#64, 0xf#64), (0x1006a0#64, 0x5ce200#64), (0x1006a8#64, 0x7#64), (0x1006b0#64, 0x1fc02200#64), (0x1006b8#64, 0x5d0200#64), (0x1006c0#64, 0x32b660#64), (0x1006c8#64, 0x1290#64), (0x1006d0#64, 0x63#64), (0x1006d8#64, 0xf#64), (0xffee28#64, 0x0#64), (0xffee30#64, 0x0#64), (0xffee38#64, 0x0#64), (0xffee40#64, 0x0#64), (0xffee48#64, 0x0#64), (0xffee50#64, 0x0#64), (0xffee58#64, 0x0#64), (0xffee60#64, 0x0#64), (0xffee68#64, 0x0#64), (0xffee70#64, 0x0#64), (0xffee78#64, 0x0#64), (0xffee80#64, 0x0#64), (0xffee88#64, 0x0#64), (0xffee90#64, 0x0#64), (0xffee98#64, 0x0#64), (0xffeea0#64, 0x0#64), (0xffeea8#64, 0x0#64), (0xffeeb0#64, 0x0#64), (0xffeeb8#64, 0x0#64), (0xffeec0#64, 0x0#64), (0xffeec8#64, 0x0#64)]
def localInput444 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffee20#64)).set .x6 (.c 0x100630#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3ff02200#64)).set .x31 (.c 0x1#64), literalMem localInputWords444, []⟩

shrincs_block signLocal444 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput444

def sgGlobalWords444 : List (Word × Word) :=
  literalWords signLocal444.res.st.mem ++ sgGlobalWords443
def sgGlobal444 : SymState :=
  { signLocal444.res.st with mem := literalMem sgGlobalWords444 }

theorem local_agrees444 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords444 sgGlobalWords443 = true := by decide +kernel

theorem sparse_step444 (s : MachineState) :
    Steps signDecoderImage (sgGlobal443.toState s 0x1060#64)
      128 128 (sgGlobal444.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput444 sgGlobal443 signLocal444.res localInputWords444 sgGlobalWords443
    (literalWords signLocal444.res.st.mem) signLocal444 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees444 s

def localInputWords445 : List (Word × Word) := [(0x1006e0#64, 0x5d0200#64), (0x1006e8#64, 0x7#64), (0x1006f0#64, 0xf802200#64), (0x1006f8#64, 0x5d4200#64), (0x100700#64, 0x443e60#64), (0x100708#64, 0x108#64), (0x100710#64, 0xb#64), (0x100718#64, 0x0#64), (0x100720#64, 0x5dba00#64), (0x100728#64, 0x3#64), (0x100730#64, 0xffffffffff002200#64), (0x100738#64, 0x5dc200#64), (0x100740#64, 0x0#64), (0x100748#64, 0x0#64), (0x100750#64, 0x0#64), (0x100758#64, 0x0#64), (0x100760#64, 0x0#64), (0x100768#64, 0x0#64), (0x100770#64, 0x0#64), (0x100778#64, 0x0#64), (0x100780#64, 0xce#64), (0xffeed0#64, 0x0#64), (0xffeed8#64, 0x0#64), (0xffeee0#64, 0x0#64), (0xffeee8#64, 0x0#64), (0xffeef0#64, 0x0#64), (0xffeef8#64, 0x0#64), (0xffef00#64, 0x0#64), (0xffef08#64, 0x0#64), (0xffef10#64, 0x0#64), (0xffef18#64, 0x0#64), (0xffef20#64, 0x0#64), (0xffef28#64, 0x0#64), (0xffef30#64, 0x0#64), (0xffef38#64, 0x0#64), (0xffef40#64, 0x0#64), (0xffef48#64, 0x0#64), (0xffef50#64, 0x0#64), (0xffef58#64, 0x0#64), (0xffef60#64, 0x0#64), (0xffef68#64, 0x0#64), (0xffef70#64, 0x0#64)]
def localInput445 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffeec8#64)).set .x6 (.c 0x1006e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xf#64)).set .x31 (.c 0x1#64), literalMem localInputWords445, []⟩

shrincs_block signLocal445 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput445

def sgGlobalWords445 : List (Word × Word) :=
  literalWords signLocal445.res.st.mem ++ sgGlobalWords444
def sgGlobal445 : SymState :=
  { signLocal445.res.st with mem := literalMem sgGlobalWords445 }

theorem local_agrees445 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords445 sgGlobalWords444 = true := by decide +kernel

theorem sparse_step445 (s : MachineState) :
    Steps signDecoderImage (sgGlobal444.toState s 0x1068#64)
      128 128 (sgGlobal445.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput445 sgGlobal444 signLocal445.res localInputWords445 sgGlobalWords444
    (literalWords signLocal445.res.st.mem) signLocal445 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees445 s

def localInputWords446 : List (Word × Word) := [(0x100788#64, 0xf#64), (0x100790#64, 0x0#64), (0x100798#64, 0x0#64), (0x1007a0#64, 0x0#64), (0x1007a8#64, 0x0#64), (0x1007b0#64, 0x0#64), (0x1007b8#64, 0x0#64), (0x1007c0#64, 0xe7a60#64), (0x1007c8#64, 0x542d0#64), (0x1007d0#64, 0x1c0f#64), (0x1007d8#64, 0x7ffff#64), (0x1007e0#64, 0xffffffffffdb8000#64), (0x1007e8#64, 0x16#64), (0x1007f0#64, 0x6ffe3200#64), (0x1007f8#64, 0xffffffffffdb8000#64), (0x100800#64, 0x1e60a0#64), (0x100808#64, 0x14940#64), (0x100810#64, 0x6dc#64), (0x100818#64, 0xff#64), (0x100820#64, 0xdb6000#64), (0x100828#64, 0xb#64), (0x100830#64, 0x5ffc3200#64), (0xffef78#64, 0x0#64), (0xffef80#64, 0x0#64), (0xffef88#64, 0x0#64), (0xffef90#64, 0x0#64), (0xffef98#64, 0x0#64), (0xffefa0#64, 0x0#64), (0xffefa8#64, 0x0#64), (0xffefb0#64, 0x0#64), (0xffefb8#64, 0x0#64), (0xffefc0#64, 0x0#64), (0xffefc8#64, 0x0#64), (0xffefd0#64, 0x0#64), (0xffefd8#64, 0x0#64), (0xffefe0#64, 0x0#64), (0xffefe8#64, 0x0#64), (0xffeff0#64, 0x0#64), (0xffeff8#64, 0x0#64), (0xfff000#64, 0x0#64), (0xfff008#64, 0x0#64), (0xfff010#64, 0x0#64), (0xfff018#64, 0x0#64), (0xfff020#64, 0x0#64)]
def localInput446 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffef78#64)).set .x6 (.c 0x100788#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xce#64)).set .x31 (.c 0x1#64), literalMem localInputWords446, []⟩

shrincs_block signLocal446 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput446

def sgGlobalWords446 : List (Word × Word) :=
  literalWords signLocal446.res.st.mem ++ sgGlobalWords445
def sgGlobal446 : SymState :=
  { signLocal446.res.st with mem := literalMem sgGlobalWords446 }

theorem local_agrees446 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords446 sgGlobalWords445 = true := by decide +kernel

theorem sparse_step446 (s : MachineState) :
    Steps signDecoderImage (sgGlobal445.toState s 0x1058#64)
      128 128 (sgGlobal446.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput446 sgGlobal445 signLocal446.res localInputWords446 sgGlobalWords445
    (literalWords signLocal446.res.st.mem) signLocal446 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees446 s

def localInputWords447 : List (Word × Word) := [(0x100830#64, 0x5ffc3200#64), (0x100838#64, 0xdb8000#64), (0x100840#64, 0x2463a0#64), (0x100848#64, 0x88e0#64), (0x100850#64, 0x2da#64), (0x100858#64, 0x7f#64), (0x100860#64, 0xdba000#64), (0x100868#64, 0xa#64), (0x100870#64, 0x4ff83200#64), (0x100878#64, 0xdbc000#64), (0x100880#64, 0x2838a0#64), (0x100888#64, 0x4b90#64), (0x100890#64, 0x193#64), (0x100898#64, 0x3f#64), (0x1008a0#64, 0xdbe000#64), (0x1008a8#64, 0x9#64), (0x1008b0#64, 0x3ff03200#64), (0x1008b8#64, 0xdc0000#64), (0x1008c0#64, 0x2ccaa0#64), (0x1008c8#64, 0x2700#64), (0x1008d0#64, 0xd0#64), (0x1008d8#64, 0xf#64), (0xfff028#64, 0x0#64), (0xfff030#64, 0x0#64), (0xfff038#64, 0x0#64), (0xfff040#64, 0x0#64), (0xfff048#64, 0x0#64), (0xfff050#64, 0x0#64), (0xfff058#64, 0x0#64), (0xfff060#64, 0x0#64), (0xfff068#64, 0x0#64), (0xfff070#64, 0x0#64), (0xfff078#64, 0x0#64), (0xfff080#64, 0x0#64), (0xfff088#64, 0x0#64), (0xfff090#64, 0x0#64), (0xfff098#64, 0x0#64), (0xfff0a0#64, 0x0#64), (0xfff0a8#64, 0x0#64), (0xfff0b0#64, 0x0#64), (0xfff0b8#64, 0x0#64), (0xfff0c0#64, 0x0#64), (0xfff0c8#64, 0x0#64)]
def localInput447 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff020#64)).set .x6 (.c 0x100830#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5ffc3200#64)).set .x31 (.c 0x1#64), literalMem localInputWords447, []⟩

shrincs_block signLocal447 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput447

def sgGlobalWords447 : List (Word × Word) :=
  literalWords signLocal447.res.st.mem ++ sgGlobalWords446
def sgGlobal447 : SymState :=
  { signLocal447.res.st with mem := literalMem sgGlobalWords447 }

theorem local_agrees447 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords447 sgGlobalWords446 = true := by decide +kernel

theorem sparse_step447 (s : MachineState) :
    Steps signDecoderImage (sgGlobal446.toState s 0x1060#64)
      128 128 (sgGlobal447.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput447 sgGlobal446 signLocal447.res localInputWords447 sgGlobalWords446
    (literalWords signLocal447.res.st.mem) signLocal447 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees447 s

theorem sign_sparse_steps_447 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      57344 57344 (sgGlobal447.toState s 0x1068#64) := by
  have previous := sign_sparse_steps_415 s
  have h416 := sparse_step416 s
  have h417 := sparse_step417 s
  have h418 := sparse_step418 s
  have h419 := sparse_step419 s
  have h420 := sparse_step420 s
  have h421 := sparse_step421 s
  have h422 := sparse_step422 s
  have h423 := sparse_step423 s
  have h424 := sparse_step424 s
  have h425 := sparse_step425 s
  have h426 := sparse_step426 s
  have h427 := sparse_step427 s
  have h428 := sparse_step428 s
  have h429 := sparse_step429 s
  have h430 := sparse_step430 s
  have h431 := sparse_step431 s
  have h432 := sparse_step432 s
  have h433 := sparse_step433 s
  have h434 := sparse_step434 s
  have h435 := sparse_step435 s
  have h436 := sparse_step436 s
  have h437 := sparse_step437 s
  have h438 := sparse_step438 s
  have h439 := sparse_step439 s
  have h440 := sparse_step440 s
  have h441 := sparse_step441 s
  have h442 := sparse_step442 s
  have h443 := sparse_step443 s
  have h444 := sparse_step444 s
  have h445 := sparse_step445 s
  have h446 := sparse_step446 s
  have h447 := sparse_step447 s
  exact (previous.trans (h416.trans (h417.trans (h418.trans (h419.trans (h420.trans (h421.trans (h422.trans (h423.trans (h424.trans (h425.trans (h426.trans (h427.trans (h428.trans (h429.trans (h430.trans (h431.trans (h432.trans (h433.trans (h434.trans (h435.trans (h436.trans (h437.trans (h438.trans (h439.trans (h440.trans (h441.trans (h442.trans (h443.trans (h444.trans (h445.trans (h446.trans h447))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
