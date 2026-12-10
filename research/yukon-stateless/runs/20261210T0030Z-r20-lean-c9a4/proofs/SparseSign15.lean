import SparseSign14

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords448 : List (Word × Word) := [(0x1008e0#64, 0xdc3000#64), (0x1008e8#64, 0x7#64), (0x1008f0#64, 0x2fe03200#64), (0x1008f8#64, 0xdc4000#64), (0x100900#64, 0x2e4aa0#64), (0x100908#64, 0x2100#64), (0x100910#64, 0xb0#64), (0x100918#64, 0xf#64), (0x100920#64, 0xdc4000#64), (0x100928#64, 0x7#64), (0x100930#64, 0x1fc03200#64), (0x100938#64, 0xdc6000#64), (0x100940#64, 0x2ef2a0#64), (0x100948#64, 0x1fb0#64), (0x100950#64, 0xa9#64), (0x100958#64, 0xf#64), (0x100960#64, 0xdc6000#64), (0x100968#64, 0x7#64), (0x100970#64, 0xf803200#64), (0x100978#64, 0xdca000#64), (0x100980#64, 0x4d3aa0#64)]
def localInput448 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff0c8#64)).set .x6 (.c 0x1008e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xf#64)).set .x31 (.c 0x1#64), literalMem localInputWords448, []⟩

shrincs_block signLocal448 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput448

def sgGlobalWords448 : List (Word × Word) :=
  literalWords signLocal448.res.st.mem ++ sgGlobalWords447
def sgGlobal448 : SymState :=
  { signLocal448.res.st with mem := literalMem sgGlobalWords448 }

theorem local_agrees448 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords448 sgGlobalWords447 = true := by decide +kernel

theorem sparse_step448 (s : MachineState) :
    Steps signDecoderImage (sgGlobal447.toState s 0x1068#64)
      128 128 (sgGlobal448.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput448 sgGlobal447 signLocal448.res localInputWords448 sgGlobalWords447
    (literalWords signLocal448.res.st.mem) signLocal448 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees448 s

def localInputWords449 : List (Word × Word) := [(0x100988#64, 0x168#64), (0x100990#64, 0xf#64), (0x100998#64, 0x0#64), (0x1009a0#64, 0xdd1800#64), (0x1009a8#64, 0x3#64), (0x1009b0#64, 0xffffffffff003200#64), (0x1009b8#64, 0xdd2000#64), (0x1009c0#64, 0x0#64), (0x1009c8#64, 0x0#64), (0x1009d0#64, 0x0#64), (0x1009d8#64, 0x0#64), (0x1009e0#64, 0x0#64), (0x1009e8#64, 0x0#64), (0x1009f0#64, 0x0#64), (0x1009f8#64, 0x0#64), (0x100a00#64, 0x10#64), (0x100a08#64, 0x22#64), (0x100a10#64, 0x1#64), (0x100a18#64, 0x1#64), (0x100a20#64, 0x0#64), (0x100a28#64, 0x0#64), (0x100a30#64, 0x0#64)]
def localInput449 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff178#64)).set .x6 (.c 0x100988#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x4d3aa0#64)).set .x31 (.c 0x1#64), literalMem localInputWords449, []⟩

shrincs_block signLocal449 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput449

def sgGlobalWords449 : List (Word × Word) :=
  literalWords signLocal449.res.st.mem ++ sgGlobalWords448
def sgGlobal449 : SymState :=
  { signLocal449.res.st with mem := literalMem sgGlobalWords449 }

theorem local_agrees449 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords449 sgGlobalWords448 = true := by decide +kernel

theorem sparse_step449 (s : MachineState) :
    Steps signDecoderImage (sgGlobal448.toState s 0x1058#64)
      128 128 (sgGlobal449.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput449 sgGlobal448 signLocal449.res localInputWords449 sgGlobalWords448
    (literalWords signLocal449.res.st.mem) signLocal449 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees449 s

def localInputWords450 : List (Word × Word) := [(0x100a38#64, 0x0#64), (0x100a40#64, 0xf18a0#64), (0x100a48#64, 0x4f3b0#64), (0x100a50#64, 0x1a69#64), (0x100a58#64, 0x3f#64), (0x100a60#64, 0x5b7c00#64), (0x100a68#64, 0x9#64), (0x100a70#64, 0x1ffe0600#64), (0x100a78#64, 0x5b7c00#64), (0x100a80#64, 0x1e7ea0#64), (0x100a88#64, 0x11a30#64), (0x100a90#64, 0x5e1#64), (0x100a98#64, 0xff#64), (0x100aa0#64, 0x5b6400#64), (0x100aa8#64, 0xb#64), (0x100ab0#64, 0xffc0600#64), (0x100ab8#64, 0x5b8400#64), (0x100ac0#64, 0x212c20#64), (0x100ac8#64, 0xc480#64), (0x100ad0#64, 0x418#64), (0x100ad8#64, 0x1ff#64)]
def localInput450 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff220#64)).set .x6 (.c 0x100a30#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords450, []⟩

shrincs_block signLocal450 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput450

def sgGlobalWords450 : List (Word × Word) :=
  literalWords signLocal450.res.st.mem ++ sgGlobalWords449
def sgGlobal450 : SymState :=
  { signLocal450.res.st with mem := literalMem sgGlobalWords450 }

theorem local_agrees450 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords450 sgGlobalWords449 = true := by decide +kernel

theorem sparse_step450 (s : MachineState) :
    Steps signDecoderImage (sgGlobal449.toState s 0x1060#64)
      128 128 (sgGlobal450.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput450 sgGlobal449 signLocal450.res localInputWords450 sgGlobalWords449
    (literalWords signLocal450.res.st.mem) signLocal450 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees450 s

def localInputWords451 : List (Word × Word) := [(0x100ae0#64, 0x5b4400#64), (0x100ae8#64, 0xc#64), (0x100af0#64, 0xfffffffffff80600#64), (0x100af8#64, 0x5bc400#64), (0x100b00#64, 0x2d4120#64), (0x100b08#64, 0x330#64), (0x100b10#64, 0x22#64), (0x100b18#64, 0x0#64), (0x100b20#64, 0x5cc380#64), (0x100b28#64, 0x3#64), (0x100b30#64, 0x500#64), (0x100b38#64, 0x5cc400#64), (0x100b40#64, 0x0#64), (0x100b48#64, 0x0#64), (0x100b50#64, 0x0#64), (0x100b58#64, 0x0#64), (0x100b60#64, 0x0#64), (0x100b68#64, 0x0#64), (0x100b70#64, 0x0#64), (0x100b78#64, 0x0#64), (0x100b80#64, 0x0#64)]
def localInput451 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff2c8#64)).set .x6 (.c 0x100ae0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1ff#64)).set .x31 (.c 0x1#64), literalMem localInputWords451, []⟩

shrincs_block signLocal451 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput451

def sgGlobalWords451 : List (Word × Word) :=
  literalWords signLocal451.res.st.mem ++ sgGlobalWords450
def sgGlobal451 : SymState :=
  { signLocal451.res.st with mem := literalMem sgGlobalWords451 }

theorem local_agrees451 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords451 sgGlobalWords450 = true := by decide +kernel

theorem sparse_step451 (s : MachineState) :
    Steps signDecoderImage (sgGlobal450.toState s 0x1068#64)
      128 128 (sgGlobal451.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput451 sgGlobal450 signLocal451.res localInputWords451 sgGlobalWords450
    (literalWords signLocal451.res.st.mem) signLocal451 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees451 s

def localInputWords452 : List (Word × Word) := [(0x100b88#64, 0x0#64), (0x100b90#64, 0x0#64), (0x100b98#64, 0x0#64), (0x100ba0#64, 0x0#64), (0x100ba8#64, 0x0#64), (0x100bb0#64, 0x0#64), (0x100bb8#64, 0x0#64), (0x100bc0#64, 0x0#64), (0x100bc8#64, 0x0#64), (0x100bd0#64, 0x0#64), (0x100bd8#64, 0x0#64), (0x100be0#64, 0x0#64), (0x100be8#64, 0x0#64), (0x100bf0#64, 0x0#64), (0x100bf8#64, 0x0#64), (0x100c00#64, 0x0#64), (0x100c08#64, 0x0#64), (0x100c10#64, 0x0#64), (0x100c18#64, 0x0#64), (0x100c20#64, 0x0#64), (0x100c28#64, 0x0#64), (0x100c30#64, 0x0#64)]
def localInput452 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff378#64)).set .x6 (.c 0x100b88#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords452, []⟩

shrincs_block signLocal452 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput452

def sgGlobalWords452 : List (Word × Word) :=
  literalWords signLocal452.res.st.mem ++ sgGlobalWords451
def sgGlobal452 : SymState :=
  { signLocal452.res.st with mem := literalMem sgGlobalWords452 }

theorem local_agrees452 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords452 sgGlobalWords451 = true := by decide +kernel

theorem sparse_step452 (s : MachineState) :
    Steps signDecoderImage (sgGlobal451.toState s 0x1058#64)
      128 128 (sgGlobal452.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput452 sgGlobal451 signLocal452.res localInputWords452 sgGlobalWords451
    (literalWords signLocal452.res.st.mem) signLocal452 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees452 s

def localInputWords453 : List (Word × Word) := [(0x100c38#64, 0x0#64), (0x100c40#64, 0x0#64), (0x100c48#64, 0x0#64), (0x100c50#64, 0x0#64), (0x100c58#64, 0x0#64), (0x100c60#64, 0x0#64), (0x100c68#64, 0x0#64), (0x100c70#64, 0x0#64), (0x100c78#64, 0x0#64), (0x100c80#64, 0x20#64), (0x100c88#64, 0x22#64), (0x100c90#64, 0x1#64), (0x100c98#64, 0x1#64), (0x100ca0#64, 0x0#64), (0x100ca8#64, 0x0#64), (0x100cb0#64, 0x0#64), (0x100cb8#64, 0x0#64), (0x100cc0#64, 0xf18a0#64), (0x100cc8#64, 0x4f3b0#64), (0x100cd0#64, 0x1a69#64), (0x100cd8#64, 0x3f#64)]
def localInput453 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff420#64)).set .x6 (.c 0x100c30#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords453, []⟩

shrincs_block signLocal453 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput453

def sgGlobalWords453 : List (Word × Word) :=
  literalWords signLocal453.res.st.mem ++ sgGlobalWords452
def sgGlobal453 : SymState :=
  { signLocal453.res.st with mem := literalMem sgGlobalWords453 }

theorem local_agrees453 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords453 sgGlobalWords452 = true := by decide +kernel

theorem sparse_step453 (s : MachineState) :
    Steps signDecoderImage (sgGlobal452.toState s 0x1060#64)
      128 128 (sgGlobal453.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput453 sgGlobal452 signLocal453.res localInputWords453 sgGlobalWords452
    (literalWords signLocal453.res.st.mem) signLocal453 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees453 s

def localInputWords454 : List (Word × Word) := [(0x100ce0#64, 0x5b7c00#64), (0x100ce8#64, 0x9#64), (0x100cf0#64, 0x2ffe0600#64), (0x100cf8#64, 0x5b7c00#64), (0x100d00#64, 0x1e7ea0#64), (0x100d08#64, 0x11a30#64), (0x100d10#64, 0x5e1#64), (0x100d18#64, 0xff#64), (0x100d20#64, 0x5b6400#64), (0x100d28#64, 0xb#64), (0x100d30#64, 0x1ffc0600#64), (0x100d38#64, 0x5b8400#64), (0x100d40#64, 0x212c20#64), (0x100d48#64, 0xc480#64), (0x100d50#64, 0x418#64), (0x100d58#64, 0x1ff#64), (0x100d60#64, 0x5b4400#64), (0x100d68#64, 0xc#64), (0x100d70#64, 0xff80600#64), (0x100d78#64, 0x5bc400#64), (0x100d80#64, 0x2b2e20#64)]
def localInput454 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff4c8#64)).set .x6 (.c 0x100ce0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x3f#64)).set .x31 (.c 0x1#64), literalMem localInputWords454, []⟩

shrincs_block signLocal454 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput454

def sgGlobalWords454 : List (Word × Word) :=
  literalWords signLocal454.res.st.mem ++ sgGlobalWords453
def sgGlobal454 : SymState :=
  { signLocal454.res.st with mem := literalMem sgGlobalWords454 }

theorem local_agrees454 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords454 sgGlobalWords453 = true := by decide +kernel

theorem sparse_step454 (s : MachineState) :
    Steps signDecoderImage (sgGlobal453.toState s 0x1068#64)
      128 128 (sgGlobal454.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput454 sgGlobal453 signLocal454.res localInputWords454 sgGlobalWords453
    (literalWords signLocal454.res.st.mem) signLocal454 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees454 s

def localInputWords455 : List (Word × Word) := [(0x100d88#64, 0x2460#64), (0x100d90#64, 0xc2#64), (0x100d98#64, 0xf#64), (0x100da0#64, 0x5cbc00#64), (0x100da8#64, 0x7#64), (0x100db0#64, 0xfffffffffff00600#64), (0x100db8#64, 0x5cc400#64), (0x100dc0#64, 0x2f5420#64), (0x100dc8#64, 0x330#64), (0x100dd0#64, 0x22#64), (0x100dd8#64, 0x0#64), (0x100de0#64, 0x5cd300#64), (0x100de8#64, 0x3#64), (0x100df0#64, 0x500#64), (0x100df8#64, 0x5cd400#64), (0x100e00#64, 0x0#64), (0x100e08#64, 0x0#64), (0x100e10#64, 0x0#64), (0x100e18#64, 0x0#64), (0x100e20#64, 0x0#64), (0x100e28#64, 0x0#64), (0x100e30#64, 0x0#64)]
def localInput455 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff578#64)).set .x6 (.c 0x100d88#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x2b2e20#64)).set .x31 (.c 0x1#64), literalMem localInputWords455, []⟩

shrincs_block signLocal455 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput455

def sgGlobalWords455 : List (Word × Word) :=
  literalWords signLocal455.res.st.mem ++ sgGlobalWords454
def sgGlobal455 : SymState :=
  { signLocal455.res.st with mem := literalMem sgGlobalWords455 }

theorem local_agrees455 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords455 sgGlobalWords454 = true := by decide +kernel

theorem sparse_step455 (s : MachineState) :
    Steps signDecoderImage (sgGlobal454.toState s 0x1058#64)
      128 128 (sgGlobal455.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput455 sgGlobal454 signLocal455.res localInputWords455 sgGlobalWords454
    (literalWords signLocal455.res.st.mem) signLocal455 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees455 s

def localInputWords456 : List (Word × Word) := [(0x100e38#64, 0x0#64), (0x100e40#64, 0x0#64), (0x100e48#64, 0x0#64), (0x100e50#64, 0x0#64), (0x100e58#64, 0x0#64), (0x100e60#64, 0x0#64), (0x100e68#64, 0x0#64), (0x100e70#64, 0x0#64), (0x100e78#64, 0x0#64), (0x100e80#64, 0x0#64), (0x100e88#64, 0x0#64), (0x100e90#64, 0x0#64), (0x100e98#64, 0x0#64), (0x100ea0#64, 0x0#64), (0x100ea8#64, 0x0#64), (0x100eb0#64, 0x0#64), (0x100eb8#64, 0x0#64), (0x100ec0#64, 0x0#64), (0x100ec8#64, 0x0#64), (0x100ed0#64, 0x0#64), (0x100ed8#64, 0x0#64)]
def localInput456 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff620#64)).set .x6 (.c 0x100e30#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords456, []⟩

shrincs_block signLocal456 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput456

def sgGlobalWords456 : List (Word × Word) :=
  literalWords signLocal456.res.st.mem ++ sgGlobalWords455
def sgGlobal456 : SymState :=
  { signLocal456.res.st with mem := literalMem sgGlobalWords456 }

theorem local_agrees456 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords456 sgGlobalWords455 = true := by decide +kernel

theorem sparse_step456 (s : MachineState) :
    Steps signDecoderImage (sgGlobal455.toState s 0x1060#64)
      128 128 (sgGlobal456.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput456 sgGlobal455 signLocal456.res localInputWords456 sgGlobalWords455
    (literalWords signLocal456.res.st.mem) signLocal456 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees456 s

def localInputWords457 : List (Word × Word) := [(0x100ee0#64, 0x0#64), (0x100ee8#64, 0x0#64), (0x100ef0#64, 0x0#64), (0x100ef8#64, 0x0#64), (0x100f00#64, 0x40#64), (0x100f08#64, 0x22#64), (0x100f10#64, 0x1#64), (0x100f18#64, 0x1#64), (0x100f20#64, 0x0#64), (0x100f28#64, 0x0#64), (0x100f30#64, 0x0#64), (0x100f38#64, 0x0#64), (0x100f40#64, 0xf18a0#64), (0x100f48#64, 0x4f3b0#64), (0x100f50#64, 0x1a69#64), (0x100f58#64, 0x3f#64), (0x100f60#64, 0x5b7c00#64), (0x100f68#64, 0x9#64), (0x100f70#64, 0x3ffe0600#64), (0x100f78#64, 0x5b7c00#64), (0x100f80#64, 0x1e7ea0#64)]
def localInput457 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff6c8#64)).set .x6 (.c 0x100ee0#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords457, []⟩

shrincs_block signLocal457 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput457

def sgGlobalWords457 : List (Word × Word) :=
  literalWords signLocal457.res.st.mem ++ sgGlobalWords456
def sgGlobal457 : SymState :=
  { signLocal457.res.st with mem := literalMem sgGlobalWords457 }

theorem local_agrees457 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords457 sgGlobalWords456 = true := by decide +kernel

theorem sparse_step457 (s : MachineState) :
    Steps signDecoderImage (sgGlobal456.toState s 0x1068#64)
      128 128 (sgGlobal457.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput457 sgGlobal456 signLocal457.res localInputWords457 sgGlobalWords456
    (literalWords signLocal457.res.st.mem) signLocal457 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees457 s

def localInputWords458 : List (Word × Word) := [(0x100f88#64, 0x11a30#64), (0x100f90#64, 0x5e1#64), (0x100f98#64, 0xff#64), (0x100fa0#64, 0x5b6400#64), (0x100fa8#64, 0xb#64), (0x100fb0#64, 0x2ffc0600#64), (0x100fb8#64, 0x5b8400#64), (0x100fc0#64, 0x212c20#64), (0x100fc8#64, 0xc480#64), (0x100fd0#64, 0x418#64), (0x100fd8#64, 0x1ff#64), (0x100fe0#64, 0x5b4400#64), (0x100fe8#64, 0xc#64), (0x100ff0#64, 0x1ff80600#64), (0x100ff8#64, 0x5bc400#64), (0x101000#64, 0x2b2e20#64), (0x101008#64, 0x2460#64), (0x101010#64, 0xc2#64), (0x101018#64, 0xf#64), (0x101020#64, 0x5cbc00#64), (0x101028#64, 0x7#64), (0x101030#64, 0xff00600#64)]
def localInput458 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff778#64)).set .x6 (.c 0x100f88#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1e7ea0#64)).set .x31 (.c 0x1#64), literalMem localInputWords458, []⟩

shrincs_block signLocal458 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput458

def sgGlobalWords458 : List (Word × Word) :=
  literalWords signLocal458.res.st.mem ++ sgGlobalWords457
def sgGlobal458 : SymState :=
  { signLocal458.res.st with mem := literalMem sgGlobalWords458 }

theorem local_agrees458 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords458 sgGlobalWords457 = true := by decide +kernel

theorem sparse_step458 (s : MachineState) :
    Steps signDecoderImage (sgGlobal457.toState s 0x1058#64)
      128 128 (sgGlobal458.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput458 sgGlobal457 signLocal458.res localInputWords458 sgGlobalWords457
    (literalWords signLocal458.res.st.mem) signLocal458 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees458 s

def localInputWords459 : List (Word × Word) := [(0x101038#64, 0x5cc400#64), (0x101040#64, 0x2d5020#64), (0x101048#64, 0x1350#64), (0x101050#64, 0x67#64), (0x101058#64, 0xf#64), (0x101060#64, 0x5cc400#64), (0x101068#64, 0x7#64), (0x101070#64, 0xffffffffffe00600#64), (0x101078#64, 0x5cd400#64), (0x101080#64, 0x315820#64), (0x101088#64, 0x330#64), (0x101090#64, 0x22#64), (0x101098#64, 0x0#64), (0x1010a0#64, 0x5cf200#64), (0x1010a8#64, 0x3#64), (0x1010b0#64, 0x500#64), (0x1010b8#64, 0x5cf400#64), (0x1010c0#64, 0x0#64), (0x1010c8#64, 0x0#64), (0x1010d0#64, 0x0#64), (0x1010d8#64, 0x0#64)]
def localInput459 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff820#64)).set .x6 (.c 0x101030#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xff00600#64)).set .x31 (.c 0x1#64), literalMem localInputWords459, []⟩

shrincs_block signLocal459 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput459

def sgGlobalWords459 : List (Word × Word) :=
  literalWords signLocal459.res.st.mem ++ sgGlobalWords458
def sgGlobal459 : SymState :=
  { signLocal459.res.st with mem := literalMem sgGlobalWords459 }

theorem local_agrees459 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords459 sgGlobalWords458 = true := by decide +kernel

theorem sparse_step459 (s : MachineState) :
    Steps signDecoderImage (sgGlobal458.toState s 0x1060#64)
      128 128 (sgGlobal459.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput459 sgGlobal458 signLocal459.res localInputWords459 sgGlobalWords458
    (literalWords signLocal459.res.st.mem) signLocal459 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees459 s

def localInputWords460 : List (Word × Word) := [(0x1010e0#64, 0x0#64), (0x1010e8#64, 0x0#64), (0x1010f0#64, 0x0#64), (0x1010f8#64, 0x0#64), (0x101100#64, 0x0#64), (0x101108#64, 0x0#64), (0x101110#64, 0x0#64), (0x101118#64, 0x0#64), (0x101120#64, 0x0#64), (0x101128#64, 0x0#64), (0x101130#64, 0x0#64), (0x101138#64, 0x0#64), (0x101140#64, 0x0#64), (0x101148#64, 0x0#64), (0x101150#64, 0x0#64), (0x101158#64, 0x0#64), (0x101160#64, 0x0#64), (0x101168#64, 0x0#64), (0x101170#64, 0x0#64), (0x101178#64, 0x0#64), (0x101180#64, 0x100000000000000#64)]
def localInput460 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff8c8#64)).set .x6 (.c 0x1010e0#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords460, []⟩

shrincs_block signLocal460 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput460

def sgGlobalWords460 : List (Word × Word) :=
  literalWords signLocal460.res.st.mem ++ sgGlobalWords459
def sgGlobal460 : SymState :=
  { signLocal460.res.st with mem := literalMem sgGlobalWords460 }

theorem local_agrees460 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords460 sgGlobalWords459 = true := by decide +kernel

theorem sparse_step460 (s : MachineState) :
    Steps signDecoderImage (sgGlobal459.toState s 0x1068#64)
      128 128 (sgGlobal460.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput460 sgGlobal459 signLocal460.res localInputWords460 sgGlobalWords459
    (literalWords signLocal460.res.st.mem) signLocal460 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees460 s

def localInputWords461 : List (Word × Word) := [(0x101188#64, 0x202020101010101#64), (0x101190#64, 0x403030303030202#64), (0x101198#64, 0x505050404040404#64), (0x1011a0#64, 0x606060505050505#64), (0x1011a8#64, 0x707070706060606#64), (0x1011b0#64, 0x909080808080807#64), (0x1011b8#64, 0xa0a0a0a0a090909#64), (0x1011c0#64, 0xc0c0b0b0b0b0b0b#64), (0x1011c8#64, 0xd0d0c0c0c0c0c0c#64), (0x1011d0#64, 0xe0e0e0d0d0d0d0d#64), (0x1011d8#64, 0x10100f0f0f0f0e0e#64), (0x1011e0#64, 0x1212111111111010#64), (0x1011e8#64, 0x1313131313121212#64), (0x1011f0#64, 0x1414141414141313#64), (0x1011f8#64, 0x1616151515151514#64), (0x101200#64, 0x1818171717171616#64), (0x101208#64, 0x1a1a191919191818#64), (0x101210#64, 0x1b1b1b1b1a1a1a1a#64), (0x101218#64, 0x1d1c1c1c1c1c1b1b#64), (0x101220#64, 0x1f1e1e1e1e1d1d1d#64), (0x101228#64, 0x20202020201f1f1f#64), (0x101230#64, 0x2222222121212121#64)]
def localInput461 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfff978#64)).set .x6 (.c 0x101188#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x100000000000000#64)).set .x31 (.c 0x1#64), literalMem localInputWords461, []⟩

shrincs_block signLocal461 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput461

def sgGlobalWords461 : List (Word × Word) :=
  literalWords signLocal461.res.st.mem ++ sgGlobalWords460
def sgGlobal461 : SymState :=
  { signLocal461.res.st with mem := literalMem sgGlobalWords461 }

theorem local_agrees461 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords461 sgGlobalWords460 = true := by decide +kernel

theorem sparse_step461 (s : MachineState) :
    Steps signDecoderImage (sgGlobal460.toState s 0x1058#64)
      128 128 (sgGlobal461.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput461 sgGlobal460 signLocal461.res localInputWords461 sgGlobalWords460
    (literalWords signLocal461.res.st.mem) signLocal461 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees461 s

def localInputWords462 : List (Word × Word) := [(0x101238#64, 0x2424232323232222#64), (0x101240#64, 0x2625252525252424#64), (0x101248#64, 0x2727272726262626#64), (0x101250#64, 0x2929282828282827#64), (0x101258#64, 0x2a2a2a2a29292929#64), (0x101260#64, 0x2b2b2b2b2b2b2a2a#64), (0x101268#64, 0x2d2c2c2c2c2c2c2c#64), (0x101270#64, 0x2e2d2d2d2d2d2d2d#64), (0x101278#64, 0x2e2e2e2e2e2e2e#64), (0x101280#64, 0x9#64), (0x101288#64, 0x200#64), (0x101290#64, 0x0#64), (0x101298#64, 0x15#64), (0x1012a0#64, 0x36#64), (0x1012a8#64, 0x1bb#64), (0x1012b0#64, 0xba49#64), (0x1012b8#64, 0x996b3#64), (0x1012c0#64, 0x159928796#64), (0x1012c8#64, 0x432c189765343b65#64), (0x1012d0#64, 0xbda4cde88a5d#64), (0x1012d8#64, 0xacc98096c4fff22b#64)]
def localInput462 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffa20#64)).set .x6 (.c 0x101230#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x2222222121212121#64)).set .x31 (.c 0x1#64), literalMem localInputWords462, []⟩

shrincs_block signLocal462 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput462

def sgGlobalWords462 : List (Word × Word) :=
  literalWords signLocal462.res.st.mem ++ sgGlobalWords461
def sgGlobal462 : SymState :=
  { signLocal462.res.st with mem := literalMem sgGlobalWords462 }

theorem local_agrees462 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords462 sgGlobalWords461 = true := by decide +kernel

theorem sparse_step462 (s : MachineState) :
    Steps signDecoderImage (sgGlobal461.toState s 0x1060#64)
      128 128 (sgGlobal462.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput462 sgGlobal461 signLocal462.res localInputWords462 sgGlobalWords461
    (literalWords signLocal462.res.st.mem) signLocal462 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees462 s

def localInputWords463 : List (Word × Word) := [(0x1012e0#64, 0x28000#64), (0x1012e8#64, 0x200#64), (0x1012f0#64, 0x25e0#64), (0x1012f8#64, 0x0#64), (0x101300#64, 0xa#64), (0x101308#64, 0x3e0#64), (0x101310#64, 0x9#64), (0x101318#64, 0x16#64), (0x101320#64, 0x2b#64), (0x101328#64, 0x18f#64), (0x101330#64, 0xd827#64), (0x101338#64, 0xd7e1d#64), (0x101340#64, 0x190fa690a#64), (0x101348#64, 0x6c7a35c02dfc2524#64), (0x101350#64, 0xa370642c8d9b#64), (0x101358#64, 0xc87d9c6a2f0b3a95#64), (0x101360#64, 0x10000#64), (0x101368#64, 0x3c0#64), (0x101370#64, 0x2880#64), (0x101378#64, 0x0#64), (0x101380#64, 0x9#64)]
def localInput463 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffac8#64)).set .x6 (.c 0x1012e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xacc98096c4fff22b#64)).set .x31 (.c 0x1#64), literalMem localInputWords463, []⟩

shrincs_block signLocal463 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput463

def sgGlobalWords463 : List (Word × Word) :=
  literalWords signLocal463.res.st.mem ++ sgGlobalWords462
def sgGlobal463 : SymState :=
  { signLocal463.res.st with mem := literalMem sgGlobalWords463 }

theorem local_agrees463 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords463 sgGlobalWords462 = true := by decide +kernel

theorem sparse_step463 (s : MachineState) :
    Steps signDecoderImage (sgGlobal462.toState s 0x1068#64)
      128 128 (sgGlobal463.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput463 sgGlobal462 signLocal463.res localInputWords463 sgGlobalWords462
    (literalWords signLocal463.res.st.mem) signLocal463 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees463 s

def localInputWords464 : List (Word × Word) := [(0x101388#64, 0x200#64), (0x101390#64, 0x13#64), (0x101398#64, 0x15#64), (0x1013a0#64, 0x36#64), (0x1013a8#64, 0x1bb#64), (0x1013b0#64, 0xba49#64), (0x1013b8#64, 0xe2144#64), (0x1013c0#64, 0x159928796#64), (0x1013c8#64, 0x432c189765343b65#64), (0x1013d0#64, 0xbda4cde88a5d#64), (0x1013d8#64, 0xacc98096c4fff22b#64), (0x1013e0#64, 0x28000#64), (0x1013e8#64, 0x200#64), (0x1013f0#64, 0x2b40#64), (0x1013f8#64, 0x0#64), (0x101400#64, 0x9#64), (0x101408#64, 0x19c#64), (0x101410#64, 0x1c#64), (0x101418#64, 0x16#64), (0x101420#64, 0x2b#64), (0x101428#64, 0x18f#64), (0x101430#64, 0xd827#64)]
def localInput464 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffb78#64)).set .x6 (.c 0x101388#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x9#64)).set .x31 (.c 0x1#64), literalMem localInputWords464, []⟩

shrincs_block signLocal464 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput464

def sgGlobalWords464 : List (Word × Word) :=
  literalWords signLocal464.res.st.mem ++ sgGlobalWords463
def sgGlobal464 : SymState :=
  { signLocal464.res.st with mem := literalMem sgGlobalWords464 }

theorem local_agrees464 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords464 sgGlobalWords463 = true := by decide +kernel

theorem sparse_step464 (s : MachineState) :
    Steps signDecoderImage (sgGlobal463.toState s 0x1058#64)
      128 128 (sgGlobal464.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput464 sgGlobal463 signLocal464.res localInputWords464 sgGlobalWords463
    (literalWords signLocal464.res.st.mem) signLocal464 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees464 s

def localInputWords465 : List (Word × Word) := [(0x101438#64, 0x13f1e5#64), (0x101440#64, 0x190fa690a#64), (0x101448#64, 0x6c7a35c02dfc2524#64), (0x101450#64, 0xa370642c8d9b#64), (0x101458#64, 0xc87d9c6a2f0b3a95#64), (0x101460#64, 0x10000#64), (0x101468#64, 0x138#64), (0x101470#64, 0x2de0#64), (0x101478#64, 0x0#64), (0x101480#64, 0x3ffffeab45715#64), (0x101488#64, 0x3fffb3b071422385#64), (0x101490#64, 0x510837e25#64), (0x101498#64, 0xfa0eec0efa01#64), (0x1014a0#64, 0x830a#64), (0x1014a8#64, 0x677db2ea#64), (0x1014b0#64, 0x1c67e#64), (0x1014b8#64, 0x7fff6760e284470a#64), (0x1014c0#64, 0x1#64), (0x1014c8#64, 0x1#64), (0x1014d0#64, 0x1#64), (0x1014d8#64, 0x1#64)]
def localInput465 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffc20#64)).set .x6 (.c 0x101430#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0xd827#64)).set .x31 (.c 0x1#64), literalMem localInputWords465, []⟩

shrincs_block signLocal465 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput465

def sgGlobalWords465 : List (Word × Word) :=
  literalWords signLocal465.res.st.mem ++ sgGlobalWords464
def sgGlobal465 : SymState :=
  { signLocal465.res.st with mem := literalMem sgGlobalWords465 }

theorem local_agrees465 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords465 sgGlobalWords464 = true := by decide +kernel

theorem sparse_step465 (s : MachineState) :
    Steps signDecoderImage (sgGlobal464.toState s 0x1060#64)
      128 128 (sgGlobal465.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput465 sgGlobal464 signLocal465.res localInputWords465 sgGlobalWords464
    (literalWords signLocal465.res.st.mem) signLocal465 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees465 s

def localInputWords466 : List (Word × Word) := [(0x1014e0#64, 0xb#64), (0x1014e8#64, 0xb#64), (0x1014f0#64, 0xb#64), (0x1014f8#64, 0xf#64), (0x101500#64, 0x22#64), (0x101508#64, 0x9c0#64), (0x101510#64, 0xbe#64), (0x101518#64, 0xa4#64), (0x101520#64, 0xbe#64), (0x101528#64, 0xa4#64), (0x101530#64, 0x2#64), (0x101538#64, 0x200#64), (0x101540#64, 0x96#64), (0x101548#64, 0x100090408080604#64), (0x101550#64, 0x504090404070706#64), (0x101558#64, 0x908090300060808#64), (0x101560#64, 0xc08090300060808#64), (0x101568#64, 0xf08090300060808#64), (0x101570#64, 0x1208090300060808#64), (0x101578#64, 0x1508090300060808#64), (0x101580#64, 0x1808090300060808#64)]
def localInput466 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffcc8#64)).set .x6 (.c 0x1014e0#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords466, []⟩

shrincs_block signLocal466 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput466

def sgGlobalWords466 : List (Word × Word) :=
  literalWords signLocal466.res.st.mem ++ sgGlobalWords465
def sgGlobal466 : SymState :=
  { signLocal466.res.st with mem := literalMem sgGlobalWords466 }

theorem local_agrees466 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords466 sgGlobalWords465 = true := by decide +kernel

theorem sparse_step466 (s : MachineState) :
    Steps signDecoderImage (sgGlobal465.toState s 0x1068#64)
      128 128 (sgGlobal466.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput466 sgGlobal465 signLocal466.res localInputWords466 sgGlobalWords465
    (literalWords signLocal466.res.st.mem) signLocal466 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees466 s

def localInputWords467 : List (Word × Word) := [(0x101588#64, 0x1b08090300060808#64), (0x101590#64, 0x1e08090300060808#64), (0x101598#64, 0x2108090300060808#64), (0x1015a0#64, 0x2408090300060808#64), (0x1015a8#64, 0x2708090300060808#64), (0x1015b0#64, 0x2a08090300060808#64), (0x1015b8#64, 0x2d0b140300130e09#64), (0x1015c0#64, 0x231c150f0a060301#64), (0x1015c8#64, 0x2f2a#64), (0x1015d0#64, 0x0#64), (0x1015d8#64, 0x0#64), (0x1015e0#64, 0x807060504030201#64), (0x1015e8#64, 0x809#64), (0x1015f0#64, 0x0#64), (0x1015f8#64, 0x0#64), (0x101600#64, 0x101010101010101#64), (0x101608#64, 0x1#64), (0x101610#64, 0x0#64), (0x101618#64, 0x0#64), (0x101620#64, 0x1#64), (0x101628#64, 0x0#64), (0x101630#64, 0x0#64)]
def localInput467 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffd78#64)).set .x6 (.c 0x101588#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x1808090300060808#64)).set .x31 (.c 0x1#64), literalMem localInputWords467, []⟩

shrincs_block signLocal467 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput467

def sgGlobalWords467 : List (Word × Word) :=
  literalWords signLocal467.res.st.mem ++ sgGlobalWords466
def sgGlobal467 : SymState :=
  { signLocal467.res.st with mem := literalMem sgGlobalWords467 }

theorem local_agrees467 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords467 sgGlobalWords466 = true := by decide +kernel

theorem sparse_step467 (s : MachineState) :
    Steps signDecoderImage (sgGlobal466.toState s 0x1058#64)
      128 128 (sgGlobal467.toState s 0x1060#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0x1060#64 128
    localInput467 sgGlobal466 signLocal467.res localInputWords467 sgGlobalWords466
    (literalWords signLocal467.res.st.mem) signLocal467 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees467 s

def localInputWords468 : List (Word × Word) := [(0x101638#64, 0x0#64), (0x101640#64, 0x1e19140f0a060301#64), (0x101648#64, 0x2221#64), (0x101650#64, 0x0#64), (0x101658#64, 0x0#64), (0x101660#64, 0x505050504030201#64), (0x101668#64, 0x304#64), (0x101670#64, 0x0#64), (0x101678#64, 0x0#64), (0x101680#64, 0x101010101#64), (0x101688#64, 0x0#64), (0x101690#64, 0x0#64), (0x101698#64, 0x0#64), (0x1016a0#64, 0x1#64), (0x1016a8#64, 0x0#64), (0x1016b0#64, 0x0#64), (0x1016b8#64, 0x0#64), (0x1016c0#64, 0x707060504030201#64), (0x1016c8#64, 0x607#64), (0x1016d0#64, 0x0#64), (0x1016d8#64, 0x0#64)]
def localInput468 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffe20#64)).set .x6 (.c 0x101630#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords468, []⟩

shrincs_block signLocal468 :=
  pathRun {} signDecoderImage signReturn 128 0x1060#64 localInput468

def sgGlobalWords468 : List (Word × Word) :=
  literalWords signLocal468.res.st.mem ++ sgGlobalWords467
def sgGlobal468 : SymState :=
  { signLocal468.res.st with mem := literalMem sgGlobalWords468 }

theorem local_agrees468 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords468 sgGlobalWords467 = true := by decide +kernel

theorem sparse_step468 (s : MachineState) :
    Steps signDecoderImage (sgGlobal467.toState s 0x1060#64)
      128 128 (sgGlobal468.toState s 0x1068#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1060#64 0x1068#64 128
    localInput468 sgGlobal467 signLocal468.res localInputWords468 sgGlobalWords467
    (literalWords signLocal468.res.st.mem) signLocal468 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees468 s

def localInputWords469 : List (Word × Word) := [(0x1016e0#64, 0x1010101010101#64), (0x1016e8#64, 0x0#64), (0x1016f0#64, 0x0#64), (0x1016f8#64, 0x0#64), (0x101700#64, 0x1#64), (0x101708#64, 0x0#64), (0x101710#64, 0x0#64), (0x101718#64, 0x0#64), (0x101720#64, 0x807060504030201#64), (0x101728#64, 0xf0f0e0d0c0b0a09#64), (0x101730#64, 0xe0f0f0f0f#64), (0x101738#64, 0x0#64), (0x101740#64, 0x101010101010101#64), (0x101748#64, 0x101010101010101#64), (0x101750#64, 0x1010101#64), (0x101758#64, 0x0#64), (0x101760#64, 0x1#64), (0x101768#64, 0x0#64), (0x101770#64, 0x0#64), (0x101778#64, 0x0#64), (0x101780#64, 0x605040006080900#64)]
def localInput469 : SymState :=
  ⟨((((literalRegs 0xffe7f0#64).set .x5 (.c 0xfffec8#64)).set .x6 (.c 0x1016e0#64)).set .x7 (.c 0x101810#64)).set .x31 (.c 0x1#64), literalMem localInputWords469, []⟩

shrincs_block signLocal469 :=
  pathRun {} signDecoderImage signReturn 128 0x1068#64 localInput469

def sgGlobalWords469 : List (Word × Word) :=
  literalWords signLocal469.res.st.mem ++ sgGlobalWords468
def sgGlobal469 : SymState :=
  { signLocal469.res.st with mem := literalMem sgGlobalWords469 }

theorem local_agrees469 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords469 sgGlobalWords468 = true := by decide +kernel

theorem sparse_step469 (s : MachineState) :
    Steps signDecoderImage (sgGlobal468.toState s 0x1068#64)
      128 128 (sgGlobal469.toState s 0x1058#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1068#64 0x1058#64 128
    localInput469 sgGlobal468 signLocal469.res localInputWords469 sgGlobalWords468
    (literalWords signLocal469.res.st.mem) signLocal469 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees469 s

def localInputWords470 : List (Word × Word) := [(0x101788#64, 0x404040006080807#64), (0x101790#64, 0x404000608080706#64), (0x101798#64, 0x404000508080606#64), (0x1017a0#64, 0x809040008070604#64), (0x1017a8#64, 0x808070605040006#64), (0x1017b0#64, 0x808070604040006#64), (0x1017b8#64, 0x808060604040006#64), (0x1017c0#64, 0x807060404040005#64), (0x1017c8#64, 0x504000608090400#64), (0x1017d0#64, 0x404000608080706#64), (0x1017d8#64, 0x400060808070604#64), (0x1017e0#64, 0x400050808060604#64), (0x1017e8#64, 0x904040008070604#64), (0x1017f0#64, 0x807060504000608#64), (0x1017f8#64, 0x807060404000608#64), (0x101800#64, 0x806060404000608#64), (0x101808#64, 0x807060404000508#64)]
def localInput470 : SymState :=
  ⟨(((((literalRegs 0xffe7f0#64).set .x5 (.c 0xffff78#64)).set .x6 (.c 0x101788#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x605040006080900#64)).set .x31 (.c 0x1#64), literalMem localInputWords470, []⟩

shrincs_block signLocal470 :=
  pathRun {} signDecoderImage signReturn 128 0x1058#64 localInput470

def sgGlobalWords470 : List (Word × Word) :=
  literalWords signLocal470.res.st.mem ++ sgGlobalWords469
def sgGlobal470 : SymState :=
  { signLocal470.res.st with mem := literalMem sgGlobalWords470 }

theorem local_agrees470 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords470 sgGlobalWords469 = true := by decide +kernel

theorem sparse_step470 (s : MachineState) :
    Steps signDecoderImage (sgGlobal469.toState s 0x1058#64)
      111 111 (sgGlobal470.toState s 0xffffffffffffdf54#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1058#64 0xffffffffffffdf54#64 128
    localInput470 sgGlobal469 signLocal470.res localInputWords470 sgGlobalWords469
    (literalWords signLocal470.res.st.mem) signLocal470 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees470 s

theorem sign_sparse_steps_470 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      60271 60271 (sgGlobal470.toState s 0xffffffffffffdf54#64) := by
  have previous := sign_sparse_steps_447 s
  have h448 := sparse_step448 s
  have h449 := sparse_step449 s
  have h450 := sparse_step450 s
  have h451 := sparse_step451 s
  have h452 := sparse_step452 s
  have h453 := sparse_step453 s
  have h454 := sparse_step454 s
  have h455 := sparse_step455 s
  have h456 := sparse_step456 s
  have h457 := sparse_step457 s
  have h458 := sparse_step458 s
  have h459 := sparse_step459 s
  have h460 := sparse_step460 s
  have h461 := sparse_step461 s
  have h462 := sparse_step462 s
  have h463 := sparse_step463 s
  have h464 := sparse_step464 s
  have h465 := sparse_step465 s
  have h466 := sparse_step466 s
  have h467 := sparse_step467 s
  have h468 := sparse_step468 s
  have h469 := sparse_step469 s
  have h470 := sparse_step470 s
  exact (previous.trans (h448.trans (h449.trans (h450.trans (h451.trans (h452.trans (h453.trans (h454.trans (h455.trans (h456.trans (h457.trans (h458.trans (h459.trans (h460.trans (h461.trans (h462.trans (h463.trans (h464.trans (h465.trans (h466.trans (h467.trans (h468.trans (h469.trans h470)))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
