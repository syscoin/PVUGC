import SparseSign07

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords224 : List (Word × Word) := [(0x100c98#64, 0x1#64), (0x100ca0#64, 0x0#64), (0x100ca8#64, 0x0#64), (0xfffa90#64, 0xa007000000000101#64)]
def localInput224 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa92#64)).set .x6 (.c 0x100c9a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords224, []⟩

shrincs_block signLocal224 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput224

def sgGlobalWords224 : List (Word × Word) :=
  literalWords signLocal224.res.st.mem ++ sgGlobalWords223
def sgGlobal224 : SymState :=
  { signLocal224.res.st with mem := literalMem sgGlobalWords224 }

theorem local_agrees224 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords224 sgGlobalWords223 = true := by decide +kernel

theorem sparse_step224 (s : MachineState) :
    Steps signDecoderImage (sgGlobal223.toState s 0x1020#64)
      128 128 (sgGlobal224.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput224 sgGlobal223 signLocal224.res localInputWords224 sgGlobalWords223
    (literalWords signLocal224.res.st.mem) signLocal224 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees224 s

def localInputWords225 : List (Word × Word) := [(0x100ca8#64, 0x0#64), (0x100cb0#64, 0x0#64), (0xfffa90#64, 0xa007000000000101#64)]
def localInput225 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa94#64)).set .x6 (.c 0x100ca9#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords225, []⟩

shrincs_block signLocal225 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput225

def sgGlobalWords225 : List (Word × Word) :=
  literalWords signLocal225.res.st.mem ++ sgGlobalWords224
def sgGlobal225 : SymState :=
  { signLocal225.res.st with mem := literalMem sgGlobalWords225 }

theorem local_agrees225 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords225 sgGlobalWords224 = true := by decide +kernel

theorem sparse_step225 (s : MachineState) :
    Steps signDecoderImage (sgGlobal224.toState s 0x1020#64)
      128 128 (sgGlobal225.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput225 sgGlobal224 signLocal225.res localInputWords225 sgGlobalWords224
    (literalWords signLocal225.res.st.mem) signLocal225 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees225 s

def localInputWords226 : List (Word × Word) := [(0x100cb8#64, 0x0#64), (0x100cc0#64, 0x0#64), (0xfffa90#64, 0xa007000000000101#64), (0xfffa98#64, 0x690304f3b0070f18#64)]
def localInput226 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa96#64)).set .x6 (.c 0x100cb8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords226, []⟩

shrincs_block signLocal226 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput226

def sgGlobalWords226 : List (Word × Word) :=
  literalWords signLocal226.res.st.mem ++ sgGlobalWords225
def sgGlobal226 : SymState :=
  { signLocal226.res.st with mem := literalMem sgGlobalWords226 }

theorem local_agrees226 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords226 sgGlobalWords225 = true := by decide +kernel

theorem sparse_step226 (s : MachineState) :
    Steps signDecoderImage (sgGlobal225.toState s 0x1020#64)
      128 128 (sgGlobal226.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput226 sgGlobal225 signLocal226.res localInputWords226 sgGlobalWords225
    (literalWords signLocal226.res.st.mem) signLocal226 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees226 s

def localInputWords227 : List (Word × Word) := [(0x100cc0#64, 0xf18a0#64), (0x100cc8#64, 0x0#64), (0x100cd0#64, 0x0#64), (0xfffa98#64, 0x690304f3b0070f18#64), (0xfffaa0#64, 0x9015b7c063f011a#64)]
def localInput227 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffa9a#64)).set .x6 (.c 0x100cc7#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords227, []⟩

shrincs_block signLocal227 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput227

def sgGlobalWords227 : List (Word × Word) :=
  literalWords signLocal227.res.st.mem ++ sgGlobalWords226
def sgGlobal227 : SymState :=
  { signLocal227.res.st with mem := literalMem sgGlobalWords227 }

theorem local_agrees227 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords227 sgGlobalWords226 = true := by decide +kernel

theorem sparse_step227 (s : MachineState) :
    Steps signDecoderImage (sgGlobal226.toState s 0x1040#64)
      128 128 (sgGlobal227.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput227 sgGlobal226 signLocal227.res localInputWords227 sgGlobalWords226
    (literalWords signLocal227.res.st.mem) signLocal227 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees227 s

def localInputWords228 : List (Word × Word) := [(0x100cd0#64, 0x1a69#64), (0x100cd8#64, 0x0#64), (0x100ce0#64, 0x0#64), (0xfffaa0#64, 0x9015b7c063f011a#64)]
def localInput228 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaa1#64)).set .x6 (.c 0x100cd5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords228, []⟩

shrincs_block signLocal228 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput228

def sgGlobalWords228 : List (Word × Word) :=
  literalWords signLocal228.res.st.mem ++ sgGlobalWords227
def sgGlobal228 : SymState :=
  { signLocal228.res.st with mem := literalMem sgGlobalWords228 }

theorem local_agrees228 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords228 sgGlobalWords227 = true := by decide +kernel

theorem sparse_step228 (s : MachineState) :
    Steps signDecoderImage (sgGlobal227.toState s 0x1038#64)
      128 128 (sgGlobal228.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput228 sgGlobal227 signLocal228.res localInputWords228 sgGlobalWords227
    (literalWords signLocal228.res.st.mem) signLocal228 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees228 s

def localInputWords229 : List (Word × Word) := [(0x100ce0#64, 0x5b7c00#64), (0x100ce8#64, 0x0#64), (0x100cf0#64, 0x0#64), (0xfffaa0#64, 0x9015b7c063f011a#64), (0xfffaa8#64, 0x75b7c062ffe060e#64)]
def localInput229 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaa6#64)).set .x6 (.c 0x100ce3#64)).set .x7 (.c 0x101810#64)).set .x29 (.c 0x5b#64)).set .x30 (.c 0x5#64)).set .x31 (.c 0x1#64), literalMem localInputWords229, []⟩

shrincs_block signLocal229 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput229

def sgGlobalWords229 : List (Word × Word) :=
  literalWords signLocal229.res.st.mem ++ sgGlobalWords228
def sgGlobal229 : SymState :=
  { signLocal229.res.st with mem := literalMem sgGlobalWords229 }

theorem local_agrees229 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords229 sgGlobalWords228 = true := by decide +kernel

theorem sparse_step229 (s : MachineState) :
    Steps signDecoderImage (sgGlobal228.toState s 0x1040#64)
      128 128 (sgGlobal229.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput229 sgGlobal228 signLocal229.res localInputWords229 sgGlobalWords228
    (literalWords signLocal229.res.st.mem) signLocal229 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees229 s

def localInputWords230 : List (Word × Word) := [(0x100cf0#64, 0x0#64), (0x100cf8#64, 0x0#64), (0xfffaa8#64, 0x75b7c062ffe060e#64)]
def localInput230 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaaa#64)).set .x6 (.c 0x100cf1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x6#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords230, []⟩

shrincs_block signLocal230 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput230

def sgGlobalWords230 : List (Word × Word) :=
  literalWords signLocal230.res.st.mem ++ sgGlobalWords229
def sgGlobal230 : SymState :=
  { signLocal230.res.st with mem := literalMem sgGlobalWords230 }

theorem local_agrees230 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords230 sgGlobalWords229 = true := by decide +kernel

theorem sparse_step230 (s : MachineState) :
    Steps signDecoderImage (sgGlobal229.toState s 0x1030#64)
      128 128 (sgGlobal230.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput230 sgGlobal229 signLocal230.res localInputWords230 sgGlobalWords229
    (literalWords signLocal230.res.st.mem) signLocal230 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees230 s

def localInputWords231 : List (Word × Word) := [(0x100d00#64, 0x0#64), (0x100d08#64, 0x0#64), (0xfffaa8#64, 0x75b7c062ffe060e#64), (0xfffab0#64, 0x3011a30071e7ea0#64)]
def localInput231 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffaaf#64)).set .x6 (.c 0x100d00#64)).set .x7 (.c 0x101810#64), literalMem localInputWords231, []⟩

shrincs_block signLocal231 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput231

def sgGlobalWords231 : List (Word × Word) :=
  literalWords signLocal231.res.st.mem ++ sgGlobalWords230
def sgGlobal231 : SymState :=
  { signLocal231.res.st with mem := literalMem sgGlobalWords231 }

theorem local_agrees231 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords231 sgGlobalWords230 = true := by decide +kernel

theorem sparse_step231 (s : MachineState) :
    Steps signDecoderImage (sgGlobal230.toState s 0x1040#64)
      128 128 (sgGlobal231.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput231 sgGlobal230 signLocal231.res localInputWords231 sgGlobalWords230
    (literalWords signLocal231.res.st.mem) signLocal231 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees231 s

def localInputWords232 : List (Word × Word) := [(0x100d08#64, 0x11a30#64), (0x100d10#64, 0x0#64), (0x100d18#64, 0x0#64), (0xfffab0#64, 0x3011a30071e7ea0#64), (0xfffab8#64, 0x15b6406ff0105e1#64)]
def localInput232 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffab7#64)).set .x6 (.c 0x100d0d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords232, []⟩

shrincs_block signLocal232 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput232

def sgGlobalWords232 : List (Word × Word) :=
  literalWords signLocal232.res.st.mem ++ sgGlobalWords231
def sgGlobal232 : SymState :=
  { signLocal232.res.st with mem := literalMem sgGlobalWords232 }

theorem local_agrees232 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords232 sgGlobalWords231 = true := by decide +kernel

theorem sparse_step232 (s : MachineState) :
    Steps signDecoderImage (sgGlobal231.toState s 0x1030#64)
      128 128 (sgGlobal232.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput232 sgGlobal231 signLocal232.res localInputWords232 sgGlobalWords231
    (literalWords signLocal232.res.st.mem) signLocal232 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees232 s

def localInputWords233 : List (Word × Word) := [(0x100d18#64, 0xff#64), (0x100d20#64, 0x0#64), (0x100d28#64, 0x0#64), (0xfffab8#64, 0x15b6406ff0105e1#64), (0xfffac0#64, 0x5b84061ffc060e0b#64)]
def localInput233 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffabc#64)).set .x6 (.c 0x100d1c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords233, []⟩

shrincs_block signLocal233 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput233

def sgGlobalWords233 : List (Word × Word) :=
  literalWords signLocal233.res.st.mem ++ sgGlobalWords232
def sgGlobal233 : SymState :=
  { signLocal233.res.st with mem := literalMem sgGlobalWords233 }

theorem local_agrees233 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords233 sgGlobalWords232 = true := by decide +kernel

theorem sparse_step233 (s : MachineState) :
    Steps signDecoderImage (sgGlobal232.toState s 0x1038#64)
      128 128 (sgGlobal233.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput233 sgGlobal232 signLocal233.res localInputWords233 sgGlobalWords232
    (literalWords signLocal233.res.st.mem) signLocal233 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees233 s

def localInputWords234 : List (Word × Word) := [(0x100d28#64, 0xb#64), (0x100d30#64, 0x0#64), (0xfffac0#64, 0x5b84061ffc060e0b#64)]
def localInput234 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffac1#64)).set .x6 (.c 0x100d2a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords234, []⟩

shrincs_block signLocal234 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput234

def sgGlobalWords234 : List (Word × Word) :=
  literalWords signLocal234.res.st.mem ++ sgGlobalWords233
def sgGlobal234 : SymState :=
  { signLocal234.res.st with mem := literalMem sgGlobalWords234 }

theorem local_agrees234 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords234 sgGlobalWords233 = true := by decide +kernel

theorem sparse_step234 (s : MachineState) :
    Steps signDecoderImage (sgGlobal233.toState s 0x1040#64)
      128 128 (sgGlobal234.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput234 sgGlobal233 signLocal234.res localInputWords234 sgGlobalWords233
    (literalWords signLocal234.res.st.mem) signLocal234 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees234 s

def localInputWords235 : List (Word × Word) := [(0x100d38#64, 0x0#64), (0x100d40#64, 0x0#64), (0xfffac0#64, 0x5b84061ffc060e0b#64), (0xfffac8#64, 0x3c48003212c2007#64)]
def localInput235 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffac6#64)).set .x6 (.c 0x100d38#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x6#64)).set .x30 (.c 0x8#64), literalMem localInputWords235, []⟩

shrincs_block signLocal235 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput235

def sgGlobalWords235 : List (Word × Word) :=
  literalWords signLocal235.res.st.mem ++ sgGlobalWords234
def sgGlobal235 : SymState :=
  { signLocal235.res.st with mem := literalMem sgGlobalWords235 }

theorem local_agrees235 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords235 sgGlobalWords234 = true := by decide +kernel

theorem sparse_step235 (s : MachineState) :
    Steps signDecoderImage (sgGlobal234.toState s 0x1020#64)
      128 128 (sgGlobal235.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput235 sgGlobal234 signLocal235.res localInputWords235 sgGlobalWords234
    (literalWords signLocal235.res.st.mem) signLocal235 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees235 s

def localInputWords236 : List (Word × Word) := [(0x100d40#64, 0x212c20#64), (0x100d48#64, 0x0#64), (0x100d50#64, 0x0#64), (0xfffac8#64, 0x3c48003212c2007#64), (0xfffad0#64, 0x5b440601ff030418#64)]
def localInput236 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffacc#64)).set .x6 (.c 0x100d46#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords236, []⟩

shrincs_block signLocal236 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput236

def sgGlobalWords236 : List (Word × Word) :=
  literalWords signLocal236.res.st.mem ++ sgGlobalWords235
def sgGlobal236 : SymState :=
  { signLocal236.res.st with mem := literalMem sgGlobalWords236 }

theorem local_agrees236 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords236 sgGlobalWords235 = true := by decide +kernel

theorem sparse_step236 (s : MachineState) :
    Steps signDecoderImage (sgGlobal235.toState s 0x1030#64)
      128 128 (sgGlobal236.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput236 sgGlobal235 signLocal236.res localInputWords236 sgGlobalWords235
    (literalWords signLocal236.res.st.mem) signLocal236 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees236 s

def localInputWords237 : List (Word × Word) := [(0x100d50#64, 0x418#64), (0x100d58#64, 0x0#64), (0x100d60#64, 0x0#64), (0xfffad0#64, 0x5b440601ff030418#64)]
def localInput237 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffad2#64)).set .x6 (.c 0x100d54#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords237, []⟩

shrincs_block signLocal237 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput237

def sgGlobalWords237 : List (Word × Word) :=
  literalWords signLocal237.res.st.mem ++ sgGlobalWords236
def sgGlobal237 : SymState :=
  { signLocal237.res.st with mem := literalMem sgGlobalWords237 }

theorem local_agrees237 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords237 sgGlobalWords236 = true := by decide +kernel

theorem sparse_step237 (s : MachineState) :
    Steps signDecoderImage (sgGlobal236.toState s 0x1030#64)
      128 128 (sgGlobal237.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput237 sgGlobal236 signLocal237.res localInputWords237 sgGlobalWords236
    (literalWords signLocal237.res.st.mem) signLocal237 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees237 s

def localInputWords238 : List (Word × Word) := [(0x100d60#64, 0x4400#64), (0x100d68#64, 0x0#64), (0x100d70#64, 0x0#64), (0xfffad8#64, 0xc4060ff8060e0c01#64)]
def localInput238 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffad8#64)).set .x6 (.c 0x100d62#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x5b#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords238, []⟩

shrincs_block signLocal238 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput238

def sgGlobalWords238 : List (Word × Word) :=
  literalWords signLocal238.res.st.mem ++ sgGlobalWords237
def sgGlobal238 : SymState :=
  { signLocal238.res.st with mem := literalMem sgGlobalWords238 }

theorem local_agrees238 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords238 sgGlobalWords237 = true := by decide +kernel

theorem sparse_step238 (s : MachineState) :
    Steps signDecoderImage (sgGlobal237.toState s 0x1030#64)
      128 128 (sgGlobal238.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput238 sgGlobal237 signLocal238.res localInputWords238 sgGlobalWords237
    (literalWords signLocal238.res.st.mem) signLocal238 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees238 s

def localInputWords239 : List (Word × Word) := [(0x100d70#64, 0x0#64), (0x100d78#64, 0x0#64), (0xfffad8#64, 0xc4060ff8060e0c01#64), (0xfffae0#64, 0x2460032b2e20075b#64)]
def localInput239 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffadb#64)).set .x6 (.c 0x100d71#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords239, []⟩

shrincs_block signLocal239 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput239

def sgGlobalWords239 : List (Word × Word) :=
  literalWords signLocal239.res.st.mem ++ sgGlobalWords238
def sgGlobal239 : SymState :=
  { signLocal239.res.st with mem := literalMem sgGlobalWords239 }

theorem local_agrees239 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords239 sgGlobalWords238 = true := by decide +kernel

theorem sparse_step239 (s : MachineState) :
    Steps signDecoderImage (sgGlobal238.toState s 0x1020#64)
      128 128 (sgGlobal239.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput239 sgGlobal238 signLocal239.res localInputWords239 sgGlobalWords238
    (literalWords signLocal239.res.st.mem) signLocal239 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees239 s

def localInputWords240 : List (Word × Word) := [(0x100d78#64, 0x5bc400#64), (0x100d80#64, 0x0#64), (0x100d88#64, 0x0#64), (0xfffae0#64, 0x2460032b2e20075b#64)]
def localInput240 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffae1#64)).set .x6 (.c 0x100d7f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords240, []⟩

shrincs_block signLocal240 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput240

def sgGlobalWords240 : List (Word × Word) :=
  literalWords signLocal240.res.st.mem ++ sgGlobalWords239
def sgGlobal240 : SymState :=
  { signLocal240.res.st with mem := literalMem sgGlobalWords240 }

theorem local_agrees240 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords240 sgGlobalWords239 = true := by decide +kernel

theorem sparse_step240 (s : MachineState) :
    Steps signDecoderImage (sgGlobal239.toState s 0x1030#64)
      128 128 (sgGlobal240.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput240 sgGlobal239 signLocal240.res localInputWords240 sgGlobalWords239
    (literalWords signLocal240.res.st.mem) signLocal240 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees240 s

def localInputWords241 : List (Word × Word) := [(0x100d88#64, 0x2460#64), (0x100d90#64, 0x0#64), (0x100d98#64, 0x0#64), (0xfffae8#64, 0x15cbc060f01c201#64)]
def localInput241 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffae8#64)).set .x6 (.c 0x100d8d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords241, []⟩

shrincs_block signLocal241 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput241

def sgGlobalWords241 : List (Word × Word) :=
  literalWords signLocal241.res.st.mem ++ sgGlobalWords240
def sgGlobal241 : SymState :=
  { signLocal241.res.st with mem := literalMem sgGlobalWords241 }

theorem local_agrees241 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords241 sgGlobalWords240 = true := by decide +kernel

theorem sparse_step241 (s : MachineState) :
    Steps signDecoderImage (sgGlobal240.toState s 0x1020#64)
      128 128 (sgGlobal241.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput241 sgGlobal240 signLocal241.res localInputWords241 sgGlobalWords240
    (literalWords signLocal241.res.st.mem) signLocal241 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees241 s

def localInputWords242 : List (Word × Word) := [(0x100d98#64, 0xf#64), (0x100da0#64, 0x0#64), (0x100da8#64, 0x0#64), (0xfffae8#64, 0x15cbc060f01c201#64), (0xfffaf0#64, 0xfffffffff006fe07#64)]
def localInput242 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaec#64)).set .x6 (.c 0x100d9c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords242, []⟩

shrincs_block signLocal242 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput242

def sgGlobalWords242 : List (Word × Word) :=
  literalWords signLocal242.res.st.mem ++ sgGlobalWords241
def sgGlobal242 : SymState :=
  { signLocal242.res.st with mem := literalMem sgGlobalWords242 }

theorem local_agrees242 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords242 sgGlobalWords241 = true := by decide +kernel

theorem sparse_step242 (s : MachineState) :
    Steps signDecoderImage (sgGlobal241.toState s 0x1038#64)
      128 128 (sgGlobal242.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1040#64 128
    localInput242 sgGlobal241 signLocal242.res localInputWords242 sgGlobalWords241
    (literalWords signLocal242.res.st.mem) signLocal242 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees242 s

def localInputWords243 : List (Word × Word) := [(0x100da8#64, 0x7#64), (0x100db0#64, 0x0#64), (0xfffaf0#64, 0xfffffffff006fe07#64), (0xfffaf8#64, 0x2f5420075cc406ff#64)]
def localInput243 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaf1#64)).set .x6 (.c 0x100daa#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords243, []⟩

shrincs_block signLocal243 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput243

def sgGlobalWords243 : List (Word × Word) :=
  literalWords signLocal243.res.st.mem ++ sgGlobalWords242
def sgGlobal243 : SymState :=
  { signLocal243.res.st with mem := literalMem sgGlobalWords243 }

theorem local_agrees243 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords243 sgGlobalWords242 = true := by decide +kernel

theorem sparse_step243 (s : MachineState) :
    Steps signDecoderImage (sgGlobal242.toState s 0x1040#64)
      128 128 (sgGlobal243.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput243 sgGlobal242 signLocal243.res localInputWords243 sgGlobalWords242
    (literalWords signLocal243.res.st.mem) signLocal243 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees243 s

def localInputWords244 : List (Word × Word) := [(0x100db8#64, 0x0#64), (0x100dc0#64, 0x0#64), (0xfffaf8#64, 0x2f5420075cc406ff#64)]
def localInput244 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffaf9#64)).set .x6 (.c 0x100db8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0xff#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords244, []⟩

shrincs_block signLocal244 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput244

def sgGlobalWords244 : List (Word × Word) :=
  literalWords signLocal244.res.st.mem ++ sgGlobalWords243
def sgGlobal244 : SymState :=
  { signLocal244.res.st with mem := literalMem sgGlobalWords244 }

theorem local_agrees244 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords244 sgGlobalWords243 = true := by decide +kernel

theorem sparse_step244 (s : MachineState) :
    Steps signDecoderImage (sgGlobal243.toState s 0x1038#64)
      128 128 (sgGlobal244.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput244 sgGlobal243 signLocal244.res localInputWords244 sgGlobalWords243
    (literalWords signLocal244.res.st.mem) signLocal244 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees244 s

def localInputWords245 : List (Word × Word) := [(0x100dc0#64, 0x2f5420#64), (0x100dc8#64, 0x0#64), (0x100dd0#64, 0x0#64), (0xfffb00#64, 0xd306002201033003#64)]
def localInput245 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb00#64)).set .x6 (.c 0x100dc5#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords245, []⟩

shrincs_block signLocal245 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput245

def sgGlobalWords245 : List (Word × Word) :=
  literalWords signLocal245.res.st.mem ++ sgGlobalWords244
def sgGlobal245 : SymState :=
  { signLocal245.res.st with mem := literalMem sgGlobalWords245 }

theorem local_agrees245 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords245 sgGlobalWords244 = true := by decide +kernel

theorem sparse_step245 (s : MachineState) :
    Steps signDecoderImage (sgGlobal244.toState s 0x1030#64)
      128 128 (sgGlobal245.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput245 sgGlobal244 signLocal245.res localInputWords245 sgGlobalWords244
    (literalWords signLocal245.res.st.mem) signLocal245 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees245 s

def localInputWords246 : List (Word × Word) := [(0x100dd0#64, 0x22#64), (0x100dd8#64, 0x0#64), (0x100de0#64, 0x0#64), (0xfffb00#64, 0xd306002201033003#64)]
def localInput246 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb05#64)).set .x6 (.c 0x100dd4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords246, []⟩

shrincs_block signLocal246 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput246

def sgGlobalWords246 : List (Word × Word) :=
  literalWords signLocal246.res.st.mem ++ sgGlobalWords245
def sgGlobal246 : SymState :=
  { signLocal246.res.st with mem := literalMem sgGlobalWords246 }

theorem local_agrees246 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords246 sgGlobalWords245 = true := by decide +kernel

theorem sparse_step246 (s : MachineState) :
    Steps signDecoderImage (sgGlobal245.toState s 0x1038#64)
      128 128 (sgGlobal246.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1028#64 128
    localInput246 sgGlobal245 signLocal246.res localInputWords246 sgGlobalWords245
    (literalWords signLocal246.res.st.mem) signLocal246 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees246 s

def localInputWords247 : List (Word × Word) := [(0x100de0#64, 0xd300#64), (0x100de8#64, 0x0#64), (0x100df0#64, 0x0#64), (0xfffb08#64, 0x5cd406050203015c#64)]
def localInput247 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb08#64)).set .x6 (.c 0x100de2#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords247, []⟩

shrincs_block signLocal247 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput247

def sgGlobalWords247 : List (Word × Word) :=
  literalWords signLocal247.res.st.mem ++ sgGlobalWords246
def sgGlobal247 : SymState :=
  { signLocal247.res.st with mem := literalMem sgGlobalWords247 }

theorem local_agrees247 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords247 sgGlobalWords246 = true := by decide +kernel

theorem sparse_step247 (s : MachineState) :
    Steps signDecoderImage (sgGlobal246.toState s 0x1028#64)
      128 128 (sgGlobal247.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1040#64 128
    localInput247 sgGlobal246 signLocal247.res localInputWords247 sgGlobalWords246
    (literalWords signLocal247.res.st.mem) signLocal247 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees247 s

def localInputWords248 : List (Word × Word) := [(0x100df0#64, 0x0#64), (0x100df8#64, 0x0#64), (0xfffb08#64, 0x5cd406050203015c#64)]
def localInput248 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb0c#64)).set .x6 (.c 0x100df1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x30 (.c 0x7#64), literalMem localInputWords248, []⟩

shrincs_block signLocal248 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput248

def sgGlobalWords248 : List (Word × Word) :=
  literalWords signLocal248.res.st.mem ++ sgGlobalWords247
def sgGlobal248 : SymState :=
  { signLocal248.res.st with mem := literalMem sgGlobalWords248 }

theorem local_agrees248 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords248 sgGlobalWords247 = true := by decide +kernel

theorem sparse_step248 (s : MachineState) :
    Steps signDecoderImage (sgGlobal247.toState s 0x1040#64)
      128 128 (sgGlobal248.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput248 sgGlobal247 signLocal248.res localInputWords248 sgGlobalWords247
    (literalWords signLocal248.res.st.mem) signLocal248 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees248 s

def localInputWords249 : List (Word × Word) := [(0x100e00#64, 0x0#64), (0x100e08#64, 0x0#64), (0xfffb10#64, 0x0#64)]
def localInput249 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb10#64)).set .x6 (.c 0x100e00#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords249, []⟩

shrincs_block signLocal249 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput249

def sgGlobalWords249 : List (Word × Word) :=
  literalWords signLocal249.res.st.mem ++ sgGlobalWords248
def sgGlobal249 : SymState :=
  { signLocal249.res.st with mem := literalMem sgGlobalWords249 }

theorem local_agrees249 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords249 sgGlobalWords248 = true := by decide +kernel

theorem sparse_step249 (s : MachineState) :
    Steps signDecoderImage (sgGlobal248.toState s 0x1038#64)
      128 128 (sgGlobal249.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput249 sgGlobal248 signLocal249.res localInputWords249 sgGlobalWords248
    (literalWords signLocal249.res.st.mem) signLocal249 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees249 s

def localInputWords250 : List (Word × Word) := [(0x100e08#64, 0x0#64), (0x100e10#64, 0x0#64), (0x100e18#64, 0x0#64), (0xfffb10#64, 0x0#64)]
def localInput250 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb12#64)).set .x6 (.c 0x100e0f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords250, []⟩

shrincs_block signLocal250 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput250

def sgGlobalWords250 : List (Word × Word) :=
  literalWords signLocal250.res.st.mem ++ sgGlobalWords249
def sgGlobal250 : SymState :=
  { signLocal250.res.st with mem := literalMem sgGlobalWords250 }

theorem local_agrees250 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords250 sgGlobalWords249 = true := by decide +kernel

theorem sparse_step250 (s : MachineState) :
    Steps signDecoderImage (sgGlobal249.toState s 0x1038#64)
      128 128 (sgGlobal250.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput250 sgGlobal249 signLocal250.res localInputWords250 sgGlobalWords249
    (literalWords signLocal250.res.st.mem) signLocal250 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees250 s

def localInputWords251 : List (Word × Word) := [(0x100e18#64, 0x0#64), (0x100e20#64, 0x0#64), (0x100e28#64, 0x0#64), (0xfffb10#64, 0x0#64)]
def localInput251 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb14#64)).set .x6 (.c 0x100e1e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords251, []⟩

shrincs_block signLocal251 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput251

def sgGlobalWords251 : List (Word × Word) :=
  literalWords signLocal251.res.st.mem ++ sgGlobalWords250
def sgGlobal251 : SymState :=
  { signLocal251.res.st with mem := literalMem sgGlobalWords251 }

theorem local_agrees251 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords251 sgGlobalWords250 = true := by decide +kernel

theorem sparse_step251 (s : MachineState) :
    Steps signDecoderImage (sgGlobal250.toState s 0x1038#64)
      128 128 (sgGlobal251.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput251 sgGlobal250 signLocal251.res localInputWords251 sgGlobalWords250
    (literalWords signLocal251.res.st.mem) signLocal251 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees251 s

def localInputWords252 : List (Word × Word) := [(0x100e28#64, 0x0#64), (0x100e30#64, 0x0#64), (0x100e38#64, 0x0#64), (0xfffb10#64, 0x0#64)]
def localInput252 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb16#64)).set .x6 (.c 0x100e2d#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords252, []⟩

shrincs_block signLocal252 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput252

def sgGlobalWords252 : List (Word × Word) :=
  literalWords signLocal252.res.st.mem ++ sgGlobalWords251
def sgGlobal252 : SymState :=
  { signLocal252.res.st with mem := literalMem sgGlobalWords252 }

theorem local_agrees252 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords252 sgGlobalWords251 = true := by decide +kernel

theorem sparse_step252 (s : MachineState) :
    Steps signDecoderImage (sgGlobal251.toState s 0x1038#64)
      128 128 (sgGlobal252.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput252 sgGlobal251 signLocal252.res localInputWords252 sgGlobalWords251
    (literalWords signLocal252.res.st.mem) signLocal252 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees252 s

def localInputWords253 : List (Word × Word) := [(0x100e38#64, 0x0#64), (0x100e40#64, 0x0#64), (0x100e48#64, 0x0#64), (0xfffb18#64, 0x0#64)]
def localInput253 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb18#64)).set .x6 (.c 0x100e3c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords253, []⟩

shrincs_block signLocal253 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput253

def sgGlobalWords253 : List (Word × Word) :=
  literalWords signLocal253.res.st.mem ++ sgGlobalWords252
def sgGlobal253 : SymState :=
  { signLocal253.res.st with mem := literalMem sgGlobalWords253 }

theorem local_agrees253 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords253 sgGlobalWords252 = true := by decide +kernel

theorem sparse_step253 (s : MachineState) :
    Steps signDecoderImage (sgGlobal252.toState s 0x1038#64)
      128 128 (sgGlobal253.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput253 sgGlobal252 signLocal253.res localInputWords253 sgGlobalWords252
    (literalWords signLocal253.res.st.mem) signLocal253 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees253 s

def localInputWords254 : List (Word × Word) := [(0x100e48#64, 0x0#64), (0x100e50#64, 0x0#64), (0x100e58#64, 0x0#64), (0xfffb18#64, 0x0#64)]
def localInput254 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb1a#64)).set .x6 (.c 0x100e4b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords254, []⟩

shrincs_block signLocal254 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput254

def sgGlobalWords254 : List (Word × Word) :=
  literalWords signLocal254.res.st.mem ++ sgGlobalWords253
def sgGlobal254 : SymState :=
  { signLocal254.res.st with mem := literalMem sgGlobalWords254 }

theorem local_agrees254 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords254 sgGlobalWords253 = true := by decide +kernel

theorem sparse_step254 (s : MachineState) :
    Steps signDecoderImage (sgGlobal253.toState s 0x1038#64)
      128 128 (sgGlobal254.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput254 sgGlobal253 signLocal254.res localInputWords254 sgGlobalWords253
    (literalWords signLocal254.res.st.mem) signLocal254 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees254 s

def localInputWords255 : List (Word × Word) := [(0x100e58#64, 0x0#64), (0x100e60#64, 0x0#64), (0x100e68#64, 0x0#64), (0xfffb18#64, 0x0#64)]
def localInput255 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffb1c#64)).set .x6 (.c 0x100e5a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords255, []⟩

shrincs_block signLocal255 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput255

def sgGlobalWords255 : List (Word × Word) :=
  literalWords signLocal255.res.st.mem ++ sgGlobalWords254
def sgGlobal255 : SymState :=
  { signLocal255.res.st with mem := literalMem sgGlobalWords255 }

theorem local_agrees255 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords255 sgGlobalWords254 = true := by decide +kernel

theorem sparse_step255 (s : MachineState) :
    Steps signDecoderImage (sgGlobal254.toState s 0x1038#64)
      128 128 (sgGlobal255.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput255 sgGlobal254 signLocal255.res localInputWords255 sgGlobalWords254
    (literalWords signLocal255.res.st.mem) signLocal255 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees255 s

theorem sign_sparse_steps_255 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      32768 32768 (sgGlobal255.toState s 0x1038#64) := by
  have previous := sign_sparse_steps_223 s
  have h224 := sparse_step224 s
  have h225 := sparse_step225 s
  have h226 := sparse_step226 s
  have h227 := sparse_step227 s
  have h228 := sparse_step228 s
  have h229 := sparse_step229 s
  have h230 := sparse_step230 s
  have h231 := sparse_step231 s
  have h232 := sparse_step232 s
  have h233 := sparse_step233 s
  have h234 := sparse_step234 s
  have h235 := sparse_step235 s
  have h236 := sparse_step236 s
  have h237 := sparse_step237 s
  have h238 := sparse_step238 s
  have h239 := sparse_step239 s
  have h240 := sparse_step240 s
  have h241 := sparse_step241 s
  have h242 := sparse_step242 s
  have h243 := sparse_step243 s
  have h244 := sparse_step244 s
  have h245 := sparse_step245 s
  have h246 := sparse_step246 s
  have h247 := sparse_step247 s
  have h248 := sparse_step248 s
  have h249 := sparse_step249 s
  have h250 := sparse_step250 s
  have h251 := sparse_step251 s
  have h252 := sparse_step252 s
  have h253 := sparse_step253 s
  have h254 := sparse_step254 s
  have h255 := sparse_step255 s
  exact (previous.trans (h224.trans (h225.trans (h226.trans (h227.trans (h228.trans (h229.trans (h230.trans (h231.trans (h232.trans (h233.trans (h234.trans (h235.trans (h236.trans (h237.trans (h238.trans (h239.trans (h240.trans (h241.trans (h242.trans (h243.trans (h244.trans (h245.trans (h246.trans (h247.trans (h248.trans (h249.trans (h250.trans (h251.trans (h252.trans (h253.trans (h254.trans h255))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
