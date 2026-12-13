import SparseSign00

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords1 : List (Word × Word) := [(0x100008#64, 0xb#64), (0x100010#64, 0x0#64), (0x100018#64, 0x0#64), (0xfff690#64, 0x101000b010102#64)]
def localInput1 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff694#64)).set .x6 (.c 0x10000e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords1, []⟩

shrincs_block signLocal1 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput1

def sgGlobalWords1 : List (Word × Word) :=
  literalWords signLocal1.res.st.mem ++ sgGlobalWords0
def sgGlobal1 : SymState :=
  { signLocal1.res.st with mem := literalMem sgGlobalWords1 }

theorem local_agrees1 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords1 sgGlobalWords0 = true := by decide +kernel

theorem sparse_step1 (s : MachineState) :
    Steps signDecoderImage (sgGlobal0.toState s 0x1020#64)
      128 128 (sgGlobal1.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput1 sgGlobal0 signLocal1.res localInputWords1 sgGlobalWords0
    (literalWords signLocal1.res.st.mem) signLocal1 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees1 s

def localInputWords2 : List (Word × Word) := [(0x100018#64, 0x1#64), (0x100020#64, 0x0#64), (0x100028#64, 0x0#64), (0xfff690#64, 0x101000b010102#64), (0xfff698#64, 0x70d33c007000000#64)]
def localInput2 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff697#64)).set .x6 (.c 0x10001d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords2, []⟩

shrincs_block signLocal2 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput2

def sgGlobalWords2 : List (Word × Word) :=
  literalWords signLocal2.res.st.mem ++ sgGlobalWords1
def sgGlobal2 : SymState :=
  { signLocal2.res.st with mem := literalMem sgGlobalWords2 }

theorem local_agrees2 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords2 sgGlobalWords1 = true := by decide +kernel

theorem sparse_step2 (s : MachineState) :
    Steps signDecoderImage (sgGlobal1.toState s 0x1040#64)
      128 128 (sgGlobal2.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput2 sgGlobal1 signLocal2.res localInputWords2 sgGlobalWords1
    (literalWords signLocal2.res.st.mem) signLocal2 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees2 s

def localInputWords3 : List (Word × Word) := [(0x100028#64, 0x0#64), (0x100030#64, 0x0#64), (0x100038#64, 0x0#64), (0xfff698#64, 0x70d33c007000000#64)]
def localInput3 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff699#64)).set .x6 (.c 0x10002c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords3, []⟩

shrincs_block signLocal3 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput3

def sgGlobalWords3 : List (Word × Word) :=
  literalWords signLocal3.res.st.mem ++ sgGlobalWords2
def sgGlobal3 : SymState :=
  { signLocal3.res.st with mem := literalMem sgGlobalWords3 }

theorem local_agrees3 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords3 sgGlobalWords2 = true := by decide +kernel

theorem sparse_step3 (s : MachineState) :
    Steps signDecoderImage (sgGlobal2.toState s 0x1040#64)
      128 128 (sgGlobal3.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput3 sgGlobal2 signLocal3.res localInputWords3 sgGlobalWords2
    (literalWords signLocal3.res.st.mem) signLocal3 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees3 s

def localInputWords4 : List (Word × Word) := [(0x100038#64, 0x0#64), (0x100040#64, 0x0#64), (0x100048#64, 0x0#64), (0xfff698#64, 0x70d33c007000000#64), (0xfff6a0#64, 0x3f011f760305e620#64)]
def localInput4 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff69b#64)).set .x6 (.c 0x10003b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords4, []⟩

shrincs_block signLocal4 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput4

def sgGlobalWords4 : List (Word × Word) :=
  literalWords signLocal4.res.st.mem ++ sgGlobalWords3
def sgGlobal4 : SymState :=
  { signLocal4.res.st with mem := literalMem sgGlobalWords4 }

theorem local_agrees4 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords4 sgGlobalWords3 = true := by decide +kernel

theorem sparse_step4 (s : MachineState) :
    Steps signDecoderImage (sgGlobal3.toState s 0x1040#64)
      128 128 (sgGlobal4.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput4 sgGlobal3 signLocal4.res localInputWords4 sgGlobalWords3
    (literalWords signLocal4.res.st.mem) signLocal4 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees4 s

def localInputWords5 : List (Word × Word) := [(0x100048#64, 0x20#64), (0x100050#64, 0x0#64), (0xfff6a0#64, 0x3f011f760305e620#64)]
def localInput5 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6a1#64)).set .x6 (.c 0x100049#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x20#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords5, []⟩

shrincs_block signLocal5 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput5

def sgGlobalWords5 : List (Word × Word) :=
  literalWords signLocal5.res.st.mem ++ sgGlobalWords4
def sgGlobal5 : SymState :=
  { signLocal5.res.st with mem := literalMem sgGlobalWords5 }

theorem local_agrees5 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords5 sgGlobalWords4 = true := by decide +kernel

theorem sparse_step5 (s : MachineState) :
    Steps signDecoderImage (sgGlobal4.toState s 0x1040#64)
      128 128 (sgGlobal5.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput5 sgGlobal4 signLocal5.res localInputWords5 sgGlobalWords4
    (literalWords signLocal5.res.st.mem) signLocal5 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees5 s

def localInputWords6 : List (Word × Word) := [(0x100050#64, 0x1f76#64), (0x100058#64, 0x0#64), (0x100060#64, 0x0#64), (0xfff6a0#64, 0x3f011f760305e620#64), (0xfff6a8#64, 0xfe020e09015b7c06#64)]
def localInput6 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6a6#64)).set .x6 (.c 0x100057#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords6, []⟩

shrincs_block signLocal6 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput6

def sgGlobalWords6 : List (Word × Word) :=
  literalWords signLocal6.res.st.mem ++ sgGlobalWords5
def sgGlobal6 : SymState :=
  { signLocal6.res.st with mem := literalMem sgGlobalWords6 }

theorem local_agrees6 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords6 sgGlobalWords5 = true := by decide +kernel

theorem sparse_step6 (s : MachineState) :
    Steps signDecoderImage (sgGlobal5.toState s 0x1030#64)
      128 128 (sgGlobal6.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput6 sgGlobal5 signLocal6.res localInputWords6 sgGlobalWords5
    (literalWords signLocal6.res.st.mem) signLocal6 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees6 s

def localInputWords7 : List (Word × Word) := [(0x100060#64, 0x5b7c00#64), (0x100068#64, 0x0#64), (0x100070#64, 0x0#64), (0xfff6a8#64, 0xfe020e09015b7c06#64), (0xfff6b0#64, 0x1ffb40075b7c066f#64)]
def localInput7 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6ab#64)).set .x6 (.c 0x100066#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords7, []⟩

shrincs_block signLocal7 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput7

def sgGlobalWords7 : List (Word × Word) :=
  literalWords signLocal7.res.st.mem ++ sgGlobalWords6
def sgGlobal7 : SymState :=
  { signLocal7.res.st with mem := literalMem sgGlobalWords7 }

theorem local_agrees7 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords7 sgGlobalWords6 = true := by decide +kernel

theorem sparse_step7 (s : MachineState) :
    Steps signDecoderImage (sgGlobal6.toState s 0x1038#64)
      128 128 (sgGlobal7.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput7 sgGlobal6 signLocal7.res localInputWords7 sgGlobalWords6
    (literalWords signLocal7.res.st.mem) signLocal7 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees7 s

def localInputWords8 : List (Word × Word) := [(0x100070#64, 0x6ffe0200#64), (0x100078#64, 0x0#64), (0x100080#64, 0x0#64), (0xfff6b0#64, 0x1ffb40075b7c066f#64)]
def localInput8 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6b1#64)).set .x6 (.c 0x100074#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x6f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords8, []⟩

shrincs_block signLocal8 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput8

def sgGlobalWords8 : List (Word × Word) :=
  literalWords signLocal8.res.st.mem ++ sgGlobalWords7
def sgGlobal8 : SymState :=
  { signLocal8.res.st with mem := literalMem sgGlobalWords8 }

theorem local_agrees8 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords8 sgGlobalWords7 = true := by decide +kernel

theorem sparse_step8 (s : MachineState) :
    Steps signDecoderImage (sgGlobal7.toState s 0x1038#64)
      128 128 (sgGlobal8.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput8 sgGlobal7 signLocal8.res localInputWords8 sgGlobalWords7
    (literalWords signLocal8.res.st.mem) signLocal8 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees8 s

def localInputWords9 : List (Word × Word) := [(0x100080#64, 0xfb40#64), (0x100088#64, 0x0#64), (0xfff6b0#64, 0x1ffb40075b7c066f#64), (0xfff6b8#64, 0x1066c0301344007#64)]
def localInput9 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6b7#64)).set .x6 (.c 0x100082#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xfb#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords9, []⟩

shrincs_block signLocal9 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput9

def sgGlobalWords9 : List (Word × Word) :=
  literalWords signLocal9.res.st.mem ++ sgGlobalWords8
def sgGlobal9 : SymState :=
  { signLocal9.res.st with mem := literalMem sgGlobalWords9 }

theorem local_agrees9 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords9 sgGlobalWords8 = true := by decide +kernel

theorem sparse_step9 (s : MachineState) :
    Steps signDecoderImage (sgGlobal8.toState s 0x1038#64)
      128 128 (sgGlobal9.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1010#64 128
    localInput9 sgGlobal8 signLocal9.res localInputWords9 sgGlobalWords8
    (literalWords signLocal9.res.st.mem) signLocal9 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees9 s

def localInputWords10 : List (Word × Word) := [(0x100090#64, 0x0#64), (0x100098#64, 0x0#64), (0xfff6b8#64, 0x1066c0301344007#64), (0xfff6c0#64, 0x20e0b015b6406ff#64)]
def localInput10 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff6bc#64)).set .x6 (.c 0x100090#64)).set .x7 (.c 0x101810#64), literalMem localInputWords10, []⟩

shrincs_block signLocal10 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput10

def sgGlobalWords10 : List (Word × Word) :=
  literalWords signLocal10.res.st.mem ++ sgGlobalWords9
def sgGlobal10 : SymState :=
  { signLocal10.res.st with mem := literalMem sgGlobalWords10 }

theorem local_agrees10 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords10 sgGlobalWords9 = true := by decide +kernel

theorem sparse_step10 (s : MachineState) :
    Steps signDecoderImage (sgGlobal9.toState s 0x1010#64)
      128 128 (sgGlobal10.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1030#64 128
    localInput10 sgGlobal9 signLocal10.res localInputWords10 sgGlobalWords9
    (literalWords signLocal10.res.st.mem) signLocal10 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees10 s

def localInputWords11 : List (Word × Word) := [(0x100098#64, 0xff#64), (0x1000a0#64, 0x0#64), (0x1000a8#64, 0x0#64), (0xfff6c0#64, 0x20e0b015b6406ff#64)]
def localInput11 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6c1#64)).set .x6 (.c 0x10009e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords11, []⟩

shrincs_block signLocal11 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput11

def sgGlobalWords11 : List (Word × Word) :=
  literalWords signLocal11.res.st.mem ++ sgGlobalWords10
def sgGlobal11 : SymState :=
  { signLocal11.res.st with mem := literalMem sgGlobalWords11 }

theorem local_agrees11 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords11 sgGlobalWords10 = true := by decide +kernel

theorem sparse_step11 (s : MachineState) :
    Steps signDecoderImage (sgGlobal10.toState s 0x1030#64)
      128 128 (sgGlobal11.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput11 sgGlobal10 signLocal11.res localInputWords11 sgGlobalWords10
    (literalWords signLocal11.res.st.mem) signLocal11 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees11 s

def localInputWords12 : List (Word × Word) := [(0x1000a8#64, 0xb#64), (0x1000b0#64, 0x0#64), (0x1000b8#64, 0x0#64), (0xfff6c0#64, 0x20e0b015b6406ff#64), (0xfff6c8#64, 0xeec0075b84065ffc#64)]
def localInput12 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6c6#64)).set .x6 (.c 0x1000ad#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords12, []⟩

shrincs_block signLocal12 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput12

def sgGlobalWords12 : List (Word × Word) :=
  literalWords signLocal12.res.st.mem ++ sgGlobalWords11
def sgGlobal12 : SymState :=
  { signLocal12.res.st with mem := literalMem sgGlobalWords12 }

theorem local_agrees12 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords12 sgGlobalWords11 = true := by decide +kernel

theorem sparse_step12 (s : MachineState) :
    Steps signDecoderImage (sgGlobal11.toState s 0x1038#64)
      128 128 (sgGlobal12.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput12 sgGlobal11 signLocal12.res localInputWords12 sgGlobalWords11
    (literalWords signLocal12.res.st.mem) signLocal12 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees12 s

def localInputWords13 : List (Word × Word) := [(0x1000b8#64, 0x8400#64), (0x1000c0#64, 0x0#64), (0xfff6c8#64, 0xeec0075b84065ffc#64), (0xfff6d0#64, 0x1031f0395d00324#64)]
def localInput13 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6cd#64)).set .x6 (.c 0x1000ba#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5b#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords13, []⟩

shrincs_block signLocal13 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput13

def sgGlobalWords13 : List (Word × Word) :=
  literalWords signLocal13.res.st.mem ++ sgGlobalWords12
def sgGlobal13 : SymState :=
  { signLocal13.res.st with mem := literalMem sgGlobalWords13 }

theorem local_agrees13 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords13 sgGlobalWords12 = true := by decide +kernel

theorem sparse_step13 (s : MachineState) :
    Steps signDecoderImage (sgGlobal12.toState s 0x1030#64)
      128 128 (sgGlobal13.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput13 sgGlobal12 signLocal13.res localInputWords13 sgGlobalWords12
    (literalWords signLocal13.res.st.mem) signLocal13 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees13 s

def localInputWords14 : List (Word × Word) := [(0x1000c8#64, 0x0#64), (0x1000d0#64, 0x0#64), (0xfff6d0#64, 0x1031f0395d00324#64)]
def localInput14 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6d3#64)).set .x6 (.c 0x1000c8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0xd0#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords14, []⟩

shrincs_block signLocal14 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput14

def sgGlobalWords14 : List (Word × Word) :=
  literalWords signLocal14.res.st.mem ++ sgGlobalWords13
def sgGlobal14 : SymState :=
  { signLocal14.res.st with mem := literalMem sgGlobalWords14 }

theorem local_agrees14 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords14 sgGlobalWords13 = true := by decide +kernel

theorem sparse_step14 (s : MachineState) :
    Steps signDecoderImage (sgGlobal13.toState s 0x1030#64)
      128 128 (sgGlobal14.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput14 sgGlobal13 signLocal14.res localInputWords14 sgGlobalWords13
    (literalWords signLocal14.res.st.mem) signLocal14 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees14 s

def localInputWords15 : List (Word × Word) := [(0x1000d0#64, 0x31f#64), (0x1000d8#64, 0x0#64), (0x1000e0#64, 0x0#64), (0xfff6d0#64, 0x1031f0395d00324#64), (0xfff6d8#64, 0x20e0b015b8406ff#64)]
def localInput15 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6d7#64)).set .x6 (.c 0x1000d7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords15, []⟩

shrincs_block signLocal15 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput15

def sgGlobalWords15 : List (Word × Word) :=
  literalWords signLocal15.res.st.mem ++ sgGlobalWords14
def sgGlobal15 : SymState :=
  { signLocal15.res.st with mem := literalMem sgGlobalWords15 }

theorem local_agrees15 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords15 sgGlobalWords14 = true := by decide +kernel

theorem sparse_step15 (s : MachineState) :
    Steps signDecoderImage (sgGlobal14.toState s 0x1020#64)
      128 128 (sgGlobal15.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput15 sgGlobal14 signLocal15.res localInputWords15 sgGlobalWords14
    (literalWords signLocal15.res.st.mem) signLocal15 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees15 s

def localInputWords16 : List (Word × Word) := [(0x1000e0#64, 0x5b8400#64), (0x1000e8#64, 0x0#64), (0x1000f0#64, 0x0#64), (0xfff6d8#64, 0x20e0b015b8406ff#64), (0xfff6e0#64, 0x44c0075bc4064ff8#64)]
def localInput16 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6dc#64)).set .x6 (.c 0x1000e5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords16, []⟩

shrincs_block signLocal16 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput16

def sgGlobalWords16 : List (Word × Word) :=
  literalWords signLocal16.res.st.mem ++ sgGlobalWords15
def sgGlobal16 : SymState :=
  { signLocal16.res.st with mem := literalMem sgGlobalWords16 }

theorem local_agrees16 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords16 sgGlobalWords15 = true := by decide +kernel

theorem sparse_step16 (s : MachineState) :
    Steps signDecoderImage (sgGlobal15.toState s 0x1030#64)
      128 128 (sgGlobal16.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput16 sgGlobal15 signLocal16.res localInputWords16 sgGlobalWords15
    (literalWords signLocal16.res.st.mem) signLocal16 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees16 s

def localInputWords17 : List (Word × Word) := [(0x1000f0#64, 0xf80200#64), (0x1000f8#64, 0x0#64), (0x100100#64, 0x0#64), (0xfff6e0#64, 0x44c0075bc4064ff8#64)]
def localInput17 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6e2#64)).set .x6 (.c 0x1000f3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x4f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords17, []⟩

shrincs_block signLocal17 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput17

def sgGlobalWords17 : List (Word × Word) :=
  literalWords signLocal17.res.st.mem ++ sgGlobalWords16
def sgGlobal17 : SymState :=
  { signLocal17.res.st with mem := literalMem sgGlobalWords17 }

theorem local_agrees17 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords17 sgGlobalWords16 = true := by decide +kernel

theorem sparse_step17 (s : MachineState) :
    Steps signDecoderImage (sgGlobal16.toState s 0x1030#64)
      128 128 (sgGlobal17.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput17 sgGlobal16 signLocal17.res localInputWords17 sgGlobalWords16
    (literalWords signLocal17.res.st.mem) signLocal17 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees17 s

def localInputWords18 : List (Word × Word) := [(0x100100#64, 0xc0#64), (0x100108#64, 0x0#64), (0xfff6e8#64, 0x101ad0350700329#64)]
def localInput18 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6e8#64)).set .x6 (.c 0x100101#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x44#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords18, []⟩

shrincs_block signLocal18 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput18

def sgGlobalWords18 : List (Word × Word) :=
  literalWords signLocal18.res.st.mem ++ sgGlobalWords17
def sgGlobal18 : SymState :=
  { signLocal18.res.st with mem := literalMem sgGlobalWords18 }

theorem local_agrees18 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords18 sgGlobalWords17 = true := by decide +kernel

theorem sparse_step18 (s : MachineState) :
    Steps signDecoderImage (sgGlobal17.toState s 0x1030#64)
      128 128 (sgGlobal18.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1010#64 128
    localInput18 sgGlobal17 signLocal18.res localInputWords18 sgGlobalWords17
    (literalWords signLocal18.res.st.mem) signLocal18 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees18 s

def localInputWords19 : List (Word × Word) := [(0x100110#64, 0x0#64), (0x100118#64, 0x0#64), (0xfff6e8#64, 0x101ad0350700329#64), (0xfff6f0#64, 0x20e0a015c04067f#64)]
def localInput19 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfff6ec#64)).set .x6 (.c 0x100110#64)).set .x7 (.c 0x101810#64), literalMem localInputWords19, []⟩

shrincs_block signLocal19 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput19

def sgGlobalWords19 : List (Word × Word) :=
  literalWords signLocal19.res.st.mem ++ sgGlobalWords18
def sgGlobal19 : SymState :=
  { signLocal19.res.st with mem := literalMem sgGlobalWords19 }

theorem local_agrees19 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords19 sgGlobalWords18 = true := by decide +kernel

theorem sparse_step19 (s : MachineState) :
    Steps signDecoderImage (sgGlobal18.toState s 0x1010#64)
      128 128 (sgGlobal19.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1030#64 128
    localInput19 sgGlobal18 signLocal19.res localInputWords19 sgGlobalWords18
    (literalWords signLocal19.res.st.mem) signLocal19 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees19 s

def localInputWords20 : List (Word × Word) := [(0x100118#64, 0x7f#64), (0x100120#64, 0x0#64), (0x100128#64, 0x0#64), (0xfff6f0#64, 0x20e0a015c04067f#64)]
def localInput20 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6f1#64)).set .x6 (.c 0x10011e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords20, []⟩

shrincs_block signLocal20 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput20

def sgGlobalWords20 : List (Word × Word) :=
  literalWords signLocal20.res.st.mem ++ sgGlobalWords19
def sgGlobal20 : SymState :=
  { signLocal20.res.st with mem := literalMem sgGlobalWords20 }

theorem local_agrees20 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords20 sgGlobalWords19 = true := by decide +kernel

theorem sparse_step20 (s : MachineState) :
    Steps signDecoderImage (sgGlobal19.toState s 0x1030#64)
      128 128 (sgGlobal20.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput20 sgGlobal19 signLocal20.res localInputWords20 sgGlobalWords19
    (literalWords signLocal20.res.st.mem) signLocal20 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees20 s

def localInputWords21 : List (Word × Word) := [(0x100128#64, 0xa#64), (0x100130#64, 0x0#64), (0x100138#64, 0x0#64), (0xfff6f0#64, 0x20e0a015c04067f#64), (0xfff6f8#64, 0x88c0075c44063ff0#64)]
def localInput21 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6f6#64)).set .x6 (.c 0x10012d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords21, []⟩

shrincs_block signLocal21 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput21

def sgGlobalWords21 : List (Word × Word) :=
  literalWords signLocal21.res.st.mem ++ sgGlobalWords20
def sgGlobal21 : SymState :=
  { signLocal21.res.st with mem := literalMem sgGlobalWords21 }

theorem local_agrees21 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords21 sgGlobalWords20 = true := by decide +kernel

theorem sparse_step21 (s : MachineState) :
    Steps signDecoderImage (sgGlobal20.toState s 0x1038#64)
      128 128 (sgGlobal21.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput21 sgGlobal20 signLocal21.res localInputWords21 sgGlobalWords20
    (literalWords signLocal21.res.st.mem) signLocal21 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees21 s

def localInputWords22 : List (Word × Word) := [(0x100138#64, 0x4400#64), (0x100140#64, 0x0#64), (0xfff6f8#64, 0x88c0075c44063ff0#64), (0xfff700#64, 0x3f01f7012e50032d#64)]
def localInput22 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff6fd#64)).set .x6 (.c 0x10013a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5c#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords22, []⟩

shrincs_block signLocal22 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput22

def sgGlobalWords22 : List (Word × Word) :=
  literalWords signLocal22.res.st.mem ++ sgGlobalWords21
def sgGlobal22 : SymState :=
  { signLocal22.res.st with mem := literalMem sgGlobalWords22 }

theorem local_agrees22 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords22 sgGlobalWords21 = true := by decide +kernel

theorem sparse_step22 (s : MachineState) :
    Steps signDecoderImage (sgGlobal21.toState s 0x1030#64)
      128 128 (sgGlobal22.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput22 sgGlobal21 signLocal22.res localInputWords22 sgGlobalWords21
    (literalWords signLocal22.res.st.mem) signLocal22 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees22 s

def localInputWords23 : List (Word × Word) := [(0x100148#64, 0x0#64), (0x100150#64, 0x0#64), (0xfff700#64, 0x3f01f7012e50032d#64)]
def localInput23 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff703#64)).set .x6 (.c 0x100148#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x50#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords23, []⟩

shrincs_block signLocal23 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput23

def sgGlobalWords23 : List (Word × Word) :=
  literalWords signLocal23.res.st.mem ++ sgGlobalWords22
def sgGlobal23 : SymState :=
  { signLocal23.res.st with mem := literalMem sgGlobalWords23 }

theorem local_agrees23 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords23 sgGlobalWords22 = true := by decide +kernel

theorem sparse_step23 (s : MachineState) :
    Steps signDecoderImage (sgGlobal22.toState s 0x1030#64)
      128 128 (sgGlobal23.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput23 sgGlobal22 signLocal23.res localInputWords23 sgGlobalWords22
    (literalWords signLocal23.res.st.mem) signLocal23 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees23 s

def localInputWords24 : List (Word × Word) := [(0x100150#64, 0xf7#64), (0x100158#64, 0x0#64), (0x100160#64, 0x0#64), (0xfff700#64, 0x3f01f7012e50032d#64), (0xfff708#64, 0xe0020e09015c8406#64)]
def localInput24 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff706#64)).set .x6 (.c 0x100157#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords24, []⟩

shrincs_block signLocal24 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput24

def sgGlobalWords24 : List (Word × Word) :=
  literalWords signLocal24.res.st.mem ++ sgGlobalWords23
def sgGlobal24 : SymState :=
  { signLocal24.res.st with mem := literalMem sgGlobalWords24 }

theorem local_agrees24 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords24 sgGlobalWords23 = true := by decide +kernel

theorem sparse_step24 (s : MachineState) :
    Steps signDecoderImage (sgGlobal23.toState s 0x1030#64)
      128 128 (sgGlobal24.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput24 sgGlobal23 signLocal24.res localInputWords24 sgGlobalWords23
    (literalWords signLocal24.res.st.mem) signLocal24 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees24 s

def localInputWords25 : List (Word × Word) := [(0x100160#64, 0x5c8400#64), (0x100168#64, 0x0#64), (0x100170#64, 0x0#64), (0xfff708#64, 0xe0020e09015c8406#64), (0xfff710#64, 0x3208c0075cc4062f#64)]
def localInput25 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff70b#64)).set .x6 (.c 0x100166#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords25, []⟩

shrincs_block signLocal25 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput25

def sgGlobalWords25 : List (Word × Word) :=
  literalWords signLocal25.res.st.mem ++ sgGlobalWords24
def sgGlobal25 : SymState :=
  { signLocal25.res.st with mem := literalMem sgGlobalWords25 }

theorem local_agrees25 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords25 sgGlobalWords24 = true := by decide +kernel

theorem sparse_step25 (s : MachineState) :
    Steps signDecoderImage (sgGlobal24.toState s 0x1038#64)
      128 128 (sgGlobal25.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput25 sgGlobal24 signLocal25.res localInputWords25 sgGlobalWords24
    (literalWords signLocal25.res.st.mem) signLocal25 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees25 s

def localInputWords26 : List (Word × Word) := [(0x100170#64, 0x2fe00200#64), (0x100178#64, 0x0#64), (0x100180#64, 0x0#64), (0xfff710#64, 0x3208c0075cc4062f#64)]
def localInput26 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff711#64)).set .x6 (.c 0x100174#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x2f#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords26, []⟩

shrincs_block signLocal26 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput26

def sgGlobalWords26 : List (Word × Word) :=
  literalWords signLocal26.res.st.mem ++ sgGlobalWords25
def sgGlobal26 : SymState :=
  { signLocal26.res.st with mem := literalMem sgGlobalWords26 }

theorem local_agrees26 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords26 sgGlobalWords25 = true := by decide +kernel

theorem sparse_step26 (s : MachineState) :
    Steps signDecoderImage (sgGlobal25.toState s 0x1038#64)
      128 128 (sgGlobal26.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput26 sgGlobal25 signLocal26.res localInputWords26 sgGlobalWords25
    (literalWords signLocal26.res.st.mem) signLocal26 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees26 s

def localInputWords27 : List (Word × Word) := [(0x100180#64, 0x8c0#64), (0x100188#64, 0x0#64), (0xfff710#64, 0x3208c0075cc4062f#64), (0xfff718#64, 0x61f0197011c5003#64)]
def localInput27 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff717#64)).set .x6 (.c 0x100182#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x8#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords27, []⟩

shrincs_block signLocal27 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput27

def sgGlobalWords27 : List (Word × Word) :=
  literalWords signLocal27.res.st.mem ++ sgGlobalWords26
def sgGlobal27 : SymState :=
  { signLocal27.res.st with mem := literalMem sgGlobalWords27 }

theorem local_agrees27 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords27 sgGlobalWords26 = true := by decide +kernel

theorem sparse_step27 (s : MachineState) :
    Steps signDecoderImage (sgGlobal26.toState s 0x1038#64)
      128 128 (sgGlobal27.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1018#64 128
    localInput27 sgGlobal26 signLocal27.res localInputWords27 sgGlobalWords26
    (literalWords signLocal27.res.st.mem) signLocal27 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees27 s

def localInputWords28 : List (Word × Word) := [(0x100190#64, 0x0#64), (0x100198#64, 0x0#64), (0xfff718#64, 0x61f0197011c5003#64)]
def localInput28 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff71c#64)).set .x6 (.c 0x100190#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64), literalMem localInputWords28, []⟩

shrincs_block signLocal28 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput28

def sgGlobalWords28 : List (Word × Word) :=
  literalWords signLocal28.res.st.mem ++ sgGlobalWords27
def sgGlobal28 : SymState :=
  { signLocal28.res.st with mem := literalMem sgGlobalWords28 }

theorem local_agrees28 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords28 sgGlobalWords27 = true := by decide +kernel

theorem sparse_step28 (s : MachineState) :
    Steps signDecoderImage (sgGlobal27.toState s 0x1018#64)
      128 128 (sgGlobal28.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1040#64 128
    localInput28 sgGlobal27 signLocal28.res localInputWords28 sgGlobalWords27
    (literalWords signLocal28.res.st.mem) signLocal28 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees28 s

def localInputWords29 : List (Word × Word) := [(0x100198#64, 0x1f#64), (0x1001a0#64, 0x0#64), (0x1001a8#64, 0x0#64), (0xfff718#64, 0x61f0197011c5003#64), (0xfff720#64, 0x1fc0020e08015d04#64)]
def localInput29 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff71f#64)).set .x6 (.c 0x10019f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords29, []⟩

shrincs_block signLocal29 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput29

def sgGlobalWords29 : List (Word × Word) :=
  literalWords signLocal29.res.st.mem ++ sgGlobalWords28
def sgGlobal29 : SymState :=
  { signLocal29.res.st with mem := literalMem sgGlobalWords29 }

theorem local_agrees29 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords29 sgGlobalWords28 = true := by decide +kernel

theorem sparse_step29 (s : MachineState) :
    Steps signDecoderImage (sgGlobal28.toState s 0x1040#64)
      128 128 (sgGlobal29.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput29 sgGlobal28 signLocal29.res localInputWords29 sgGlobalWords28
    (literalWords signLocal29.res.st.mem) signLocal29 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees29 s

def localInputWords30 : List (Word × Word) := [(0x1001a8#64, 0x8#64), (0x1001b0#64, 0x0#64), (0x1001b8#64, 0x0#64), (0xfff720#64, 0x1fc0020e08015d04#64), (0xfff728#64, 0x600337c0055d4406#64)]
def localInput30 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfff724#64)).set .x6 (.c 0x1001ad#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords30, []⟩

shrincs_block signLocal30 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput30

def sgGlobalWords30 : List (Word × Word) :=
  literalWords signLocal30.res.st.mem ++ sgGlobalWords29
def sgGlobal30 : SymState :=
  { signLocal30.res.st with mem := literalMem sgGlobalWords30 }

theorem local_agrees30 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords30 sgGlobalWords29 = true := by decide +kernel

theorem sparse_step30 (s : MachineState) :
    Steps signDecoderImage (sgGlobal29.toState s 0x1020#64)
      128 128 (sgGlobal30.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput30 sgGlobal29 signLocal30.res localInputWords30 sgGlobalWords29
    (literalWords signLocal30.res.st.mem) signLocal30 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees30 s

def localInputWords31 : List (Word × Word) := [(0x1001b8#64, 0x5d4400#64), (0x1001c0#64, 0x0#64), (0x1001c8#64, 0x0#64), (0xfff728#64, 0x600337c0055d4406#64)]
def localInput31 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfff72b#64)).set .x6 (.c 0x1001bb#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5d#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords31, []⟩

shrincs_block signLocal31 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput31

def sgGlobalWords31 : List (Word × Word) :=
  literalWords signLocal31.res.st.mem ++ sgGlobalWords30
def sgGlobal31 : SymState :=
  { signLocal31.res.st with mem := literalMem sgGlobalWords31 }

theorem local_agrees31 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords31 sgGlobalWords30 = true := by decide +kernel

theorem sparse_step31 (s : MachineState) :
    Steps signDecoderImage (sgGlobal30.toState s 0x1040#64)
      128 128 (sgGlobal31.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput31 sgGlobal30 signLocal31.res localInputWords31 sgGlobalWords30
    (literalWords signLocal31.res.st.mem) signLocal31 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees31 s

theorem sign_sparse_steps_31 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      4096 4096 (sgGlobal31.toState s 0x1020#64) := by
  have previous := sign_sparse_steps_0 s
  have h1 := sparse_step1 s
  have h2 := sparse_step2 s
  have h3 := sparse_step3 s
  have h4 := sparse_step4 s
  have h5 := sparse_step5 s
  have h6 := sparse_step6 s
  have h7 := sparse_step7 s
  have h8 := sparse_step8 s
  have h9 := sparse_step9 s
  have h10 := sparse_step10 s
  have h11 := sparse_step11 s
  have h12 := sparse_step12 s
  have h13 := sparse_step13 s
  have h14 := sparse_step14 s
  have h15 := sparse_step15 s
  have h16 := sparse_step16 s
  have h17 := sparse_step17 s
  have h18 := sparse_step18 s
  have h19 := sparse_step19 s
  have h20 := sparse_step20 s
  have h21 := sparse_step21 s
  have h22 := sparse_step22 s
  have h23 := sparse_step23 s
  have h24 := sparse_step24 s
  have h25 := sparse_step25 s
  have h26 := sparse_step26 s
  have h27 := sparse_step27 s
  have h28 := sparse_step28 s
  have h29 := sparse_step29 s
  have h30 := sparse_step30 s
  have h31 := sparse_step31 s
  exact (previous.trans (h1.trans (h2.trans (h3.trans (h4.trans (h5.trans (h6.trans (h7.trans (h8.trans (h9.trans (h10.trans (h11.trans (h12.trans (h13.trans (h14.trans (h15.trans (h16.trans (h17.trans (h18.trans (h19.trans (h20.trans (h21.trans (h22.trans (h23.trans (h24.trans (h25.trans (h26.trans (h27.trans (h28.trans (h29.trans (h30.trans h31)))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
