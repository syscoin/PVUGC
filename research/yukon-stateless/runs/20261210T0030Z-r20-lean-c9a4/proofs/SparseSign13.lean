import SparseSign12

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords384 : List (Word × Word) := [(0x101560#64, 0x8#64), (0x101568#64, 0x0#64), (0xfffe58#64, 0x808f70908090306#64), (0xfffe60#64, 0x808f70c08090306#64), (0xfffe68#64, 0x808f70f08090306#64)]
def localInput384 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe5f#64)).set .x6 (.c 0x101561#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf7#64)).set .x29 (.c 0x8#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords384, []⟩

shrincs_block signLocal384 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput384

def sgGlobalWords384 : List (Word × Word) :=
  literalWords signLocal384.res.st.mem ++ sgGlobalWords383
def sgGlobal384 : SymState :=
  { signLocal384.res.st with mem := literalMem sgGlobalWords384 }

theorem local_agrees384 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords384 sgGlobalWords383 = true := by decide +kernel

theorem sparse_step384 (s : MachineState) :
    Steps signDecoderImage (sgGlobal383.toState s 0x1038#64)
      128 128 (sgGlobal384.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput384 sgGlobal383 signLocal384.res localInputWords384 sgGlobalWords383
    (literalWords signLocal384.res.st.mem) signLocal384 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees384 s

def localInputWords385 : List (Word × Word) := [(0x101568#64, 0x300060808#64), (0x101570#64, 0x0#64), (0x101578#64, 0x0#64), (0xfffe68#64, 0x808f70f08090306#64), (0xfffe70#64, 0x808f71208090306#64)]
def localInput385 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe6b#64)).set .x6 (.c 0x10156d#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0x9#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords385, []⟩

shrincs_block signLocal385 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput385

def sgGlobalWords385 : List (Word × Word) :=
  literalWords signLocal385.res.st.mem ++ sgGlobalWords384
def sgGlobal385 : SymState :=
  { signLocal385.res.st with mem := literalMem sgGlobalWords385 }

theorem local_agrees385 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords385 sgGlobalWords384 = true := by decide +kernel

theorem sparse_step385 (s : MachineState) :
    Steps signDecoderImage (sgGlobal384.toState s 0x1030#64)
      128 128 (sgGlobal385.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput385 sgGlobal384 signLocal385.res localInputWords385 sgGlobalWords384
    (literalWords signLocal385.res.st.mem) signLocal385 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees385 s

def localInputWords386 : List (Word × Word) := [(0x101578#64, 0x808#64), (0x101580#64, 0x0#64), (0xfffe78#64, 0x808f71508090306#64), (0xfffe80#64, 0x808f71808090306#64)]
def localInput386 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe78#64)).set .x6 (.c 0x10157a#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7b#64)).set .x29 (.c 0x8#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords386, []⟩

shrincs_block signLocal386 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput386

def sgGlobalWords386 : List (Word × Word) :=
  literalWords signLocal386.res.st.mem ++ sgGlobalWords385
def sgGlobal386 : SymState :=
  { signLocal386.res.st with mem := literalMem sgGlobalWords386 }

theorem local_agrees386 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords386 sgGlobalWords385 = true := by decide +kernel

theorem sparse_step386 (s : MachineState) :
    Steps signDecoderImage (sgGlobal385.toState s 0x1038#64)
      128 128 (sgGlobal386.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput386 sgGlobal385 signLocal386.res localInputWords386 sgGlobalWords385
    (literalWords signLocal386.res.st.mem) signLocal386 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees386 s

def localInputWords387 : List (Word × Word) := [(0x101580#64, 0x90300060808#64), (0x101588#64, 0x0#64), (0x101590#64, 0x0#64), (0xfffe80#64, 0x808f71808090306#64), (0xfffe88#64, 0x808f71b08090306#64), (0xfffe90#64, 0x808f71e08090306#64)]
def localInput387 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe84#64)).set .x6 (.c 0x101586#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x29 (.c 0x8#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords387, []⟩

shrincs_block signLocal387 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput387

def sgGlobalWords387 : List (Word × Word) :=
  literalWords signLocal387.res.st.mem ++ sgGlobalWords386
def sgGlobal387 : SymState :=
  { signLocal387.res.st with mem := literalMem sgGlobalWords387 }

theorem local_agrees387 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords387 sgGlobalWords386 = true := by decide +kernel

theorem sparse_step387 (s : MachineState) :
    Steps signDecoderImage (sgGlobal386.toState s 0x1030#64)
      128 128 (sgGlobal387.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput387 sgGlobal386 signLocal387.res localInputWords387 sgGlobalWords386
    (literalWords signLocal387.res.st.mem) signLocal387 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees387 s

def localInputWords388 : List (Word × Word) := [(0x101590#64, 0x60808#64), (0x101598#64, 0x0#64), (0xfffe90#64, 0x808f71e08090306#64), (0xfffe98#64, 0x808f72108090306#64)]
def localInput388 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe91#64)).set .x6 (.c 0x101593#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3d#64)).set .x29 (.c 0x6#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords388, []⟩

shrincs_block signLocal388 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput388

def sgGlobalWords388 : List (Word × Word) :=
  literalWords signLocal388.res.st.mem ++ sgGlobalWords387
def sgGlobal388 : SymState :=
  { signLocal388.res.st with mem := literalMem sgGlobalWords388 }

theorem local_agrees388 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords388 sgGlobalWords387 = true := by decide +kernel

theorem sparse_step388 (s : MachineState) :
    Steps signDecoderImage (sgGlobal387.toState s 0x1038#64)
      128 128 (sgGlobal388.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput388 sgGlobal387 signLocal388.res localInputWords388 sgGlobalWords387
    (literalWords signLocal388.res.st.mem) signLocal388 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees388 s

def localInputWords389 : List (Word × Word) := [(0x101598#64, 0x8090300060808#64), (0x1015a0#64, 0x0#64), (0x1015a8#64, 0x0#64), (0xfffe98#64, 0x808f72108090306#64), (0xfffea0#64, 0x808f72408090306#64), (0xfffea8#64, 0x808f72708090306#64)]
def localInput389 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffe9d#64)).set .x6 (.c 0x10159f#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1#64)).set .x29 (.c 0x21#64)).set .x30 (.c 0x1#64)).set .x31 (.c 0x1#64), literalMem localInputWords389, []⟩

shrincs_block signLocal389 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput389

def sgGlobalWords389 : List (Word × Word) :=
  literalWords signLocal389.res.st.mem ++ sgGlobalWords388
def sgGlobal389 : SymState :=
  { signLocal389.res.st with mem := literalMem sgGlobalWords389 }

theorem local_agrees389 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords389 sgGlobalWords388 = true := by decide +kernel

theorem sparse_step389 (s : MachineState) :
    Steps signDecoderImage (sgGlobal388.toState s 0x1030#64)
      128 128 (sgGlobal389.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput389 sgGlobal388 signLocal389.res localInputWords389 sgGlobalWords388
    (literalWords signLocal389.res.st.mem) signLocal389 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees389 s

def localInputWords390 : List (Word × Word) := [(0x1015a8#64, 0x60808#64), (0x1015b0#64, 0x0#64), (0xfffea8#64, 0x808f72708090306#64), (0xfffeb0#64, 0xe09f72a08090306#64)]
def localInput390 : SymState :=
  ⟨(((((literalRegs 0xfff690#64).set .x5 (.c 0xfffea9#64)).set .x6 (.c 0x1015ac#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x30 (.c 0x4#64), literalMem localInputWords390, []⟩

shrincs_block signLocal390 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput390

def sgGlobalWords390 : List (Word × Word) :=
  literalWords signLocal390.res.st.mem ++ sgGlobalWords389
def sgGlobal390 : SymState :=
  { signLocal390.res.st with mem := literalMem sgGlobalWords390 }

theorem local_agrees390 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords390 sgGlobalWords389 = true := by decide +kernel

theorem sparse_step390 (s : MachineState) :
    Steps signDecoderImage (sgGlobal389.toState s 0x1040#64)
      128 128 (sgGlobal390.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1020#64 128
    localInput390 sgGlobal389 signLocal390.res localInputWords390 sgGlobalWords389
    (literalWords signLocal390.res.st.mem) signLocal390 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees390 s

def localInputWords391 : List (Word × Word) := [(0x1015b8#64, 0x0#64), (0x1015c0#64, 0x0#64), (0xfffeb0#64, 0xe09f72a08090306#64), (0xfffeb8#64, 0x301ff2d0b140313#64), (0xfffec0#64, 0x2a03231c150f0a06#64)]
def localInput391 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffeb6#64)).set .x6 (.c 0x1015b8#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf7#64)).set .x29 (.c 0x2a#64)).set .x30 (.c 0x8#64)).set .x31 (.c 0x1#64), literalMem localInputWords391, []⟩

shrincs_block signLocal391 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput391

def sgGlobalWords391 : List (Word × Word) :=
  literalWords signLocal391.res.st.mem ++ sgGlobalWords390
def sgGlobal391 : SymState :=
  { signLocal391.res.st with mem := literalMem sgGlobalWords391 }

theorem local_agrees391 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords391 sgGlobalWords390 = true := by decide +kernel

theorem sparse_step391 (s : MachineState) :
    Steps signDecoderImage (sgGlobal390.toState s 0x1020#64)
      128 128 (sgGlobal391.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1038#64 128
    localInput391 sgGlobal390 signLocal391.res localInputWords391 sgGlobalWords390
    (literalWords signLocal391.res.st.mem) signLocal391 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees391 s

def localInputWords392 : List (Word × Word) := [(0x1015c0#64, 0xf0a060301#64), (0x1015c8#64, 0x0#64), (0x1015d0#64, 0x0#64), (0xfffec0#64, 0x2a03231c150f0a06#64), (0xfffec8#64, 0x4030201ff00002f#64)]
def localInput392 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffec3#64)).set .x6 (.c 0x1015c5#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0xf#64)).set .x29 (.c 0xf#64)).set .x30 (.c 0x4#64)).set .x31 (.c 0x1#64), literalMem localInputWords392, []⟩

shrincs_block signLocal392 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput392

def sgGlobalWords392 : List (Word × Word) :=
  literalWords signLocal392.res.st.mem ++ sgGlobalWords391
def sgGlobal392 : SymState :=
  { signLocal392.res.st with mem := literalMem sgGlobalWords392 }

theorem local_agrees392 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords392 sgGlobalWords391 = true := by decide +kernel

theorem sparse_step392 (s : MachineState) :
    Steps signDecoderImage (sgGlobal391.toState s 0x1038#64)
      128 128 (sgGlobal392.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput392 sgGlobal391 signLocal392.res localInputWords392 sgGlobalWords391
    (literalWords signLocal392.res.st.mem) signLocal392 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees392 s

def localInputWords393 : List (Word × Word) := [(0x1015d0#64, 0x0#64), (0x1015d8#64, 0x0#64), (0x1015e0#64, 0x0#64), (0xfffec8#64, 0x4030201ff00002f#64)]
def localInput393 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffeca#64)).set .x6 (.c 0x1015d2#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords393, []⟩

shrincs_block signLocal393 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput393

def sgGlobalWords393 : List (Word × Word) :=
  literalWords signLocal393.res.st.mem ++ sgGlobalWords392
def sgGlobal393 : SymState :=
  { signLocal393.res.st with mem := literalMem sgGlobalWords393 }

theorem local_agrees393 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords393 sgGlobalWords392 = true := by decide +kernel

theorem sparse_step393 (s : MachineState) :
    Steps signDecoderImage (sgGlobal392.toState s 0x1030#64)
      128 128 (sgGlobal393.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput393 sgGlobal392 signLocal393.res localInputWords393 sgGlobalWords392
    (literalWords signLocal393.res.st.mem) signLocal393 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees393 s

def localInputWords394 : List (Word × Word) := [(0x1015e0#64, 0x1#64), (0x1015e8#64, 0x0#64), (0xfffec8#64, 0x4030201ff00002f#64), (0xfffed0#64, 0x8090308070605#64)]
def localInput394 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffecd#64)).set .x6 (.c 0x1015e1#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords394, []⟩

shrincs_block signLocal394 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput394

def sgGlobalWords394 : List (Word × Word) :=
  literalWords signLocal394.res.st.mem ++ sgGlobalWords393
def sgGlobal394 : SymState :=
  { signLocal394.res.st with mem := literalMem sgGlobalWords394 }

theorem local_agrees394 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords394 sgGlobalWords393 = true := by decide +kernel

theorem sparse_step394 (s : MachineState) :
    Steps signDecoderImage (sgGlobal393.toState s 0x1020#64)
      128 128 (sgGlobal394.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1030#64 128
    localInput394 sgGlobal393 signLocal394.res localInputWords394 sgGlobalWords393
    (literalWords signLocal394.res.st.mem) signLocal394 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees394 s

def localInputWords395 : List (Word × Word) := [(0x1015e8#64, 0x809#64), (0x1015f0#64, 0x0#64), (0x1015f8#64, 0x0#64), (0xfffed0#64, 0x8090308070605#64), (0xfffed8#64, 0x10101010101ff00#64)]
def localInput395 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffed7#64)).set .x6 (.c 0x1015ee#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords395, []⟩

shrincs_block signLocal395 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput395

def sgGlobalWords395 : List (Word × Word) :=
  literalWords signLocal395.res.st.mem ++ sgGlobalWords394
def sgGlobal395 : SymState :=
  { signLocal395.res.st with mem := literalMem sgGlobalWords395 }

theorem local_agrees395 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords395 sgGlobalWords394 = true := by decide +kernel

theorem sparse_step395 (s : MachineState) :
    Steps signDecoderImage (sgGlobal394.toState s 0x1030#64)
      128 128 (sgGlobal395.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput395 sgGlobal394 signLocal395.res localInputWords395 sgGlobalWords394
    (literalWords signLocal395.res.st.mem) signLocal395 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees395 s

def localInputWords396 : List (Word × Word) := [(0x1015f8#64, 0x0#64), (0x101600#64, 0x0#64), (0x101608#64, 0x0#64), (0xfffed8#64, 0x10101010101ff00#64), (0xfffee0#64, 0x101000001010101#64)]
def localInput396 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffed9#64)).set .x6 (.c 0x1015fd#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x3#64), literalMem localInputWords396, []⟩

shrincs_block signLocal396 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput396

def sgGlobalWords396 : List (Word × Word) :=
  literalWords signLocal396.res.st.mem ++ sgGlobalWords395
def sgGlobal396 : SymState :=
  { signLocal396.res.st with mem := literalMem sgGlobalWords396 }

theorem local_agrees396 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords396 sgGlobalWords395 = true := by decide +kernel

theorem sparse_step396 (s : MachineState) :
    Steps signDecoderImage (sgGlobal395.toState s 0x1030#64)
      128 128 (sgGlobal396.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput396 sgGlobal395 signLocal396.res localInputWords396 sgGlobalWords395
    (literalWords signLocal396.res.st.mem) signLocal396 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees396 s

def localInputWords397 : List (Word × Word) := [(0x101608#64, 0x1#64), (0x101610#64, 0x0#64), (0x101618#64, 0x0#64), (0xfffee0#64, 0x101000001010101#64)]
def localInput397 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffee4#64)).set .x6 (.c 0x10160a#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords397, []⟩

shrincs_block signLocal397 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput397

def sgGlobalWords397 : List (Word × Word) :=
  literalWords signLocal397.res.st.mem ++ sgGlobalWords396
def sgGlobal397 : SymState :=
  { signLocal397.res.st with mem := literalMem sgGlobalWords397 }

theorem local_agrees397 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords397 sgGlobalWords396 = true := by decide +kernel

theorem sparse_step397 (s : MachineState) :
    Steps signDecoderImage (sgGlobal396.toState s 0x1020#64)
      128 128 (sgGlobal397.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1020#64 128
    localInput397 sgGlobal396 signLocal397.res localInputWords397 sgGlobalWords396
    (literalWords signLocal397.res.st.mem) signLocal397 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees397 s

def localInputWords398 : List (Word × Word) := [(0x101618#64, 0x0#64), (0x101620#64, 0x0#64), (0xfffee0#64, 0x101000001010101#64), (0xfffee8#64, 0xa060301ff000000#64)]
def localInput398 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffee6#64)).set .x6 (.c 0x101619#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords398, []⟩

shrincs_block signLocal398 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput398

def sgGlobalWords398 : List (Word × Word) :=
  literalWords signLocal398.res.st.mem ++ sgGlobalWords397
def sgGlobal398 : SymState :=
  { signLocal398.res.st with mem := literalMem sgGlobalWords398 }

theorem local_agrees398 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords398 sgGlobalWords397 = true := by decide +kernel

theorem sparse_step398 (s : MachineState) :
    Steps signDecoderImage (sgGlobal397.toState s 0x1020#64)
      128 128 (sgGlobal398.toState s 0x1018#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1018#64 128
    localInput398 sgGlobal397 signLocal398.res localInputWords398 sgGlobalWords397
    (literalWords signLocal398.res.st.mem) signLocal398 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees398 s

def localInputWords399 : List (Word × Word) := [(0x101628#64, 0x0#64), (0x101630#64, 0x0#64), (0xfffee8#64, 0xa060301ff000000#64)]
def localInput399 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xfffee9#64)).set .x6 (.c 0x101628#64)).set .x7 (.c 0x101810#64), literalMem localInputWords399, []⟩

shrincs_block signLocal399 :=
  pathRun {} signDecoderImage signReturn 128 0x1018#64 localInput399

def sgGlobalWords399 : List (Word × Word) :=
  literalWords signLocal399.res.st.mem ++ sgGlobalWords398
def sgGlobal399 : SymState :=
  { signLocal399.res.st with mem := literalMem sgGlobalWords399 }

theorem local_agrees399 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords399 sgGlobalWords398 = true := by decide +kernel

theorem sparse_step399 (s : MachineState) :
    Steps signDecoderImage (sgGlobal398.toState s 0x1018#64)
      128 128 (sgGlobal399.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1018#64 0x1030#64 128
    localInput399 sgGlobal398 signLocal399.res localInputWords399 sgGlobalWords398
    (literalWords signLocal399.res.st.mem) signLocal399 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees399 s

def localInputWords400 : List (Word × Word) := [(0x101630#64, 0x0#64), (0x101638#64, 0x0#64), (0x101640#64, 0x0#64), (0xfffee8#64, 0xa060301ff000000#64), (0xfffef0#64, 0x2221031e19140f#64)]
def localInput400 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffeea#64)).set .x6 (.c 0x101637#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords400, []⟩

shrincs_block signLocal400 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput400

def sgGlobalWords400 : List (Word × Word) :=
  literalWords signLocal400.res.st.mem ++ sgGlobalWords399
def sgGlobal400 : SymState :=
  { signLocal400.res.st with mem := literalMem sgGlobalWords400 }

theorem local_agrees400 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords400 sgGlobalWords399 = true := by decide +kernel

theorem sparse_step400 (s : MachineState) :
    Steps signDecoderImage (sgGlobal399.toState s 0x1030#64)
      128 128 (sgGlobal400.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1020#64 128
    localInput400 sgGlobal399 signLocal400.res localInputWords400 sgGlobalWords399
    (literalWords signLocal400.res.st.mem) signLocal400 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees400 s

def localInputWords401 : List (Word × Word) := [(0x101640#64, 0xf0a060301#64), (0x101648#64, 0x0#64), (0x101650#64, 0x0#64), (0xfffef0#64, 0x2221031e19140f#64)]
def localInput401 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffef1#64)).set .x6 (.c 0x101645#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7#64)).set .x29 (.c 0xf#64)).set .x30 (.c 0x3#64)).set .x31 (.c 0x1#64), literalMem localInputWords401, []⟩

shrincs_block signLocal401 :=
  pathRun {} signDecoderImage signReturn 128 0x1020#64 localInput401

def sgGlobalWords401 : List (Word × Word) :=
  literalWords signLocal401.res.st.mem ++ sgGlobalWords400
def sgGlobal401 : SymState :=
  { signLocal401.res.st with mem := literalMem sgGlobalWords401 }

theorem local_agrees401 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords401 sgGlobalWords400 = true := by decide +kernel

theorem sparse_step401 (s : MachineState) :
    Steps signDecoderImage (sgGlobal400.toState s 0x1020#64)
      128 128 (sgGlobal401.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1020#64 0x1040#64 128
    localInput401 sgGlobal400 signLocal401.res localInputWords401 sgGlobalWords400
    (literalWords signLocal401.res.st.mem) signLocal401 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees401 s

def localInputWords402 : List (Word × Word) := [(0x101650#64, 0x0#64), (0x101658#64, 0x0#64), (0x101660#64, 0x0#64), (0xfffef8#64, 0x50504030201ff00#64)]
def localInput402 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xfffef8#64)).set .x6 (.c 0x101653#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords402, []⟩

shrincs_block signLocal402 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput402

def sgGlobalWords402 : List (Word × Word) :=
  literalWords signLocal402.res.st.mem ++ sgGlobalWords401
def sgGlobal402 : SymState :=
  { signLocal402.res.st with mem := literalMem sgGlobalWords402 }

theorem local_agrees402 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords402 sgGlobalWords401 = true := by decide +kernel

theorem sparse_step402 (s : MachineState) :
    Steps signDecoderImage (sgGlobal401.toState s 0x1040#64)
      128 128 (sgGlobal402.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1030#64 128
    localInput402 sgGlobal401 signLocal402.res localInputWords402 sgGlobalWords401
    (literalWords signLocal402.res.st.mem) signLocal402 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees402 s

def localInputWords403 : List (Word × Word) := [(0x101660#64, 0x1#64), (0x101668#64, 0x0#64), (0xfffef8#64, 0x50504030201ff00#64), (0xffff00#64, 0x1f00000304030505#64)]
def localInput403 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xfffefc#64)).set .x6 (.c 0x101661#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x7f#64)).set .x29 (.c 0x2#64)).set .x30 (.c 0x7#64)).set .x31 (.c 0x1#64), literalMem localInputWords403, []⟩

shrincs_block signLocal403 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput403

def sgGlobalWords403 : List (Word × Word) :=
  literalWords signLocal403.res.st.mem ++ sgGlobalWords402
def sgGlobal403 : SymState :=
  { signLocal403.res.st with mem := literalMem sgGlobalWords403 }

theorem local_agrees403 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords403 sgGlobalWords402 = true := by decide +kernel

theorem sparse_step403 (s : MachineState) :
    Steps signDecoderImage (sgGlobal402.toState s 0x1030#64)
      128 128 (sgGlobal403.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1040#64 128
    localInput403 sgGlobal402 signLocal403.res localInputWords403 sgGlobalWords402
    (literalWords signLocal403.res.st.mem) signLocal403 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees403 s

def localInputWords404 : List (Word × Word) := [(0x101668#64, 0x304#64), (0x101670#64, 0x0#64), (0x101678#64, 0x0#64), (0xffff00#64, 0x1f00000304030505#64)]
def localInput404 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff05#64)).set .x6 (.c 0x10166f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords404, []⟩

shrincs_block signLocal404 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput404

def sgGlobalWords404 : List (Word × Word) :=
  literalWords signLocal404.res.st.mem ++ sgGlobalWords403
def sgGlobal404 : SymState :=
  { signLocal404.res.st with mem := literalMem sgGlobalWords404 }

theorem local_agrees404 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords404 sgGlobalWords403 = true := by decide +kernel

theorem sparse_step404 (s : MachineState) :
    Steps signDecoderImage (sgGlobal403.toState s 0x1040#64)
      128 128 (sgGlobal404.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput404 sgGlobal403 signLocal404.res localInputWords404 sgGlobalWords403
    (literalWords signLocal404.res.st.mem) signLocal404 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees404 s

def localInputWords405 : List (Word × Word) := [(0x101678#64, 0x0#64), (0x101680#64, 0x0#64), (0x101688#64, 0x0#64), (0xffff00#64, 0x1f00000304030505#64), (0xffff08#64, 0x101010101#64)]
def localInput405 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff07#64)).set .x6 (.c 0x10167e#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x2#64), literalMem localInputWords405, []⟩

shrincs_block signLocal405 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput405

def sgGlobalWords405 : List (Word × Word) :=
  literalWords signLocal405.res.st.mem ++ sgGlobalWords404
def sgGlobal405 : SymState :=
  { signLocal405.res.st with mem := literalMem sgGlobalWords405 }

theorem local_agrees405 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords405 sgGlobalWords404 = true := by decide +kernel

theorem sparse_step405 (s : MachineState) :
    Steps signDecoderImage (sgGlobal404.toState s 0x1040#64)
      128 128 (sgGlobal405.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1038#64 128
    localInput405 sgGlobal404 signLocal405.res localInputWords405 sgGlobalWords404
    (literalWords signLocal405.res.st.mem) signLocal405 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees405 s

def localInputWords406 : List (Word × Word) := [(0x101688#64, 0x0#64), (0x101690#64, 0x0#64), (0x101698#64, 0x0#64), (0xffff08#64, 0x101010101#64)]
def localInput406 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff0e#64)).set .x6 (.c 0x10168c#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x5#64), literalMem localInputWords406, []⟩

shrincs_block signLocal406 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput406

def sgGlobalWords406 : List (Word × Word) :=
  literalWords signLocal406.res.st.mem ++ sgGlobalWords405
def sgGlobal406 : SymState :=
  { signLocal406.res.st with mem := literalMem sgGlobalWords406 }

theorem local_agrees406 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords406 sgGlobalWords405 = true := by decide +kernel

theorem sparse_step406 (s : MachineState) :
    Steps signDecoderImage (sgGlobal405.toState s 0x1038#64)
      128 128 (sgGlobal406.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput406 sgGlobal405 signLocal406.res localInputWords406 sgGlobalWords405
    (literalWords signLocal406.res.st.mem) signLocal406 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees406 s

def localInputWords407 : List (Word × Word) := [(0x101698#64, 0x0#64), (0x1016a0#64, 0x0#64), (0x1016a8#64, 0x0#64), (0xffff10#64, 0x201ff0000000101#64)]
def localInput407 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff10#64)).set .x6 (.c 0x10169b#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x6#64), literalMem localInputWords407, []⟩

shrincs_block signLocal407 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput407

def sgGlobalWords407 : List (Word × Word) :=
  literalWords signLocal407.res.st.mem ++ sgGlobalWords406
def sgGlobal407 : SymState :=
  { signLocal407.res.st with mem := literalMem sgGlobalWords407 }

theorem local_agrees407 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords407 sgGlobalWords406 = true := by decide +kernel

theorem sparse_step407 (s : MachineState) :
    Steps signDecoderImage (sgGlobal406.toState s 0x1038#64)
      128 128 (sgGlobal407.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1030#64 128
    localInput407 sgGlobal406 signLocal407.res localInputWords407 sgGlobalWords406
    (literalWords signLocal407.res.st.mem) signLocal407 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees407 s

def localInputWords408 : List (Word × Word) := [(0x1016a8#64, 0x0#64), (0x1016b0#64, 0x0#64), (0xffff10#64, 0x201ff0000000101#64)]
def localInput408 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff13#64)).set .x6 (.c 0x1016a9#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x7#64), literalMem localInputWords408, []⟩

shrincs_block signLocal408 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput408

def sgGlobalWords408 : List (Word × Word) :=
  literalWords signLocal408.res.st.mem ++ sgGlobalWords407
def sgGlobal408 : SymState :=
  { signLocal408.res.st with mem := literalMem sgGlobalWords408 }

theorem local_agrees408 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords408 sgGlobalWords407 = true := by decide +kernel

theorem sparse_step408 (s : MachineState) :
    Steps signDecoderImage (sgGlobal407.toState s 0x1030#64)
      128 128 (sgGlobal408.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1030#64 128
    localInput408 sgGlobal407 signLocal408.res localInputWords408 sgGlobalWords407
    (literalWords signLocal408.res.st.mem) signLocal408 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees408 s

def localInputWords409 : List (Word × Word) := [(0x1016b8#64, 0x0#64), (0x1016c0#64, 0x0#64), (0xffff10#64, 0x201ff0000000101#64), (0xffff18#64, 0x703070706050403#64)]
def localInput409 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff15#64)).set .x6 (.c 0x1016b8#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords409, []⟩

shrincs_block signLocal409 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput409

def sgGlobalWords409 : List (Word × Word) :=
  literalWords signLocal409.res.st.mem ++ sgGlobalWords408
def sgGlobal409 : SymState :=
  { signLocal409.res.st with mem := literalMem sgGlobalWords409 }

theorem local_agrees409 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords409 sgGlobalWords408 = true := by decide +kernel

theorem sparse_step409 (s : MachineState) :
    Steps signDecoderImage (sgGlobal408.toState s 0x1030#64)
      128 128 (sgGlobal409.toState s 0x1028#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1028#64 128
    localInput409 sgGlobal408 signLocal409.res localInputWords409 sgGlobalWords408
    (literalWords signLocal409.res.st.mem) signLocal409 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees409 s

def localInputWords410 : List (Word × Word) := [(0x1016c0#64, 0x60504030201#64), (0x1016c8#64, 0x0#64), (0x1016d0#64, 0x0#64), (0xffff18#64, 0x703070706050403#64), (0xffff20#64, 0x10101017f000006#64)]
def localInput410 : SymState :=
  ⟨((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff1c#64)).set .x6 (.c 0x1016c6#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x3#64)).set .x30 (.c 0x2#64)).set .x31 (.c 0x1#64), literalMem localInputWords410, []⟩

shrincs_block signLocal410 :=
  pathRun {} signDecoderImage signReturn 128 0x1028#64 localInput410

def sgGlobalWords410 : List (Word × Word) :=
  literalWords signLocal410.res.st.mem ++ sgGlobalWords409
def sgGlobal410 : SymState :=
  { signLocal410.res.st with mem := literalMem sgGlobalWords410 }

theorem local_agrees410 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords410 sgGlobalWords409 = true := by decide +kernel

theorem sparse_step410 (s : MachineState) :
    Steps signDecoderImage (sgGlobal409.toState s 0x1028#64)
      128 128 (sgGlobal410.toState s 0x1030#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1028#64 0x1030#64 128
    localInput410 sgGlobal409 signLocal410.res localInputWords410 sgGlobalWords409
    (literalWords signLocal410.res.st.mem) signLocal410 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees410 s

def localInputWords411 : List (Word × Word) := [(0x1016d0#64, 0x0#64), (0x1016d8#64, 0x0#64), (0x1016e0#64, 0x0#64), (0xffff20#64, 0x10101017f000006#64)]
def localInput411 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff22#64)).set .x6 (.c 0x1016d4#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x4#64), literalMem localInputWords411, []⟩

shrincs_block signLocal411 :=
  pathRun {} signDecoderImage signReturn 128 0x1030#64 localInput411

def sgGlobalWords411 : List (Word × Word) :=
  literalWords signLocal411.res.st.mem ++ sgGlobalWords410
def sgGlobal411 : SymState :=
  { signLocal411.res.st with mem := literalMem sgGlobalWords411 }

theorem local_agrees411 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords411 sgGlobalWords410 = true := by decide +kernel

theorem sparse_step411 (s : MachineState) :
    Steps signDecoderImage (sgGlobal410.toState s 0x1030#64)
      128 128 (sgGlobal411.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1030#64 0x1038#64 128
    localInput411 sgGlobal410 signLocal411.res localInputWords411 sgGlobalWords410
    (literalWords signLocal411.res.st.mem) signLocal411 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees411 s

def localInputWords412 : List (Word × Word) := [(0x1016e0#64, 0x10101#64), (0x1016e8#64, 0x0#64), (0x1016f0#64, 0x0#64), (0xffff20#64, 0x10101017f000006#64), (0xffff28#64, 0x101000000010101#64)]
def localInput412 : SymState :=
  ⟨(((((((literalRegs 0xfff690#64).set .x5 (.c 0xffff27#64)).set .x6 (.c 0x1016e3#64)).set .x7 (.c 0x101810#64)).set .x28 (.c 0x1f#64)).set .x29 (.c 0x1#64)).set .x30 (.c 0x6#64)).set .x31 (.c 0x1#64), literalMem localInputWords412, []⟩

shrincs_block signLocal412 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput412

def sgGlobalWords412 : List (Word × Word) :=
  literalWords signLocal412.res.st.mem ++ sgGlobalWords411
def sgGlobal412 : SymState :=
  { signLocal412.res.st with mem := literalMem sgGlobalWords412 }

theorem local_agrees412 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords412 sgGlobalWords411 = true := by decide +kernel

theorem sparse_step412 (s : MachineState) :
    Steps signDecoderImage (sgGlobal411.toState s 0x1038#64)
      128 128 (sgGlobal412.toState s 0x1038#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1038#64 128
    localInput412 sgGlobal411 signLocal412.res localInputWords412 sgGlobalWords411
    (literalWords signLocal412.res.st.mem) signLocal412 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees412 s

def localInputWords413 : List (Word × Word) := [(0x1016f0#64, 0x0#64), (0x1016f8#64, 0x0#64), (0xffff28#64, 0x101000000010101#64)]
def localInput413 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff2d#64)).set .x6 (.c 0x1016f1#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x8#64), literalMem localInputWords413, []⟩

shrincs_block signLocal413 :=
  pathRun {} signDecoderImage signReturn 128 0x1038#64 localInput413

def sgGlobalWords413 : List (Word × Word) :=
  literalWords signLocal413.res.st.mem ++ sgGlobalWords412
def sgGlobal413 : SymState :=
  { signLocal413.res.st with mem := literalMem sgGlobalWords413 }

theorem local_agrees413 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords413 sgGlobalWords412 = true := by decide +kernel

theorem sparse_step413 (s : MachineState) :
    Steps signDecoderImage (sgGlobal412.toState s 0x1038#64)
      128 128 (sgGlobal413.toState s 0x1010#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1038#64 0x1010#64 128
    localInput413 sgGlobal412 signLocal413.res localInputWords413 sgGlobalWords412
    (literalWords signLocal413.res.st.mem) signLocal413 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees413 s

def localInputWords414 : List (Word × Word) := [(0x101700#64, 0x0#64), (0x101708#64, 0x0#64), (0xffff28#64, 0x101000000010101#64), (0xffff30#64, 0x4030201ff000000#64)]
def localInput414 : SymState :=
  ⟨(((literalRegs 0xfff690#64).set .x5 (.c 0xffff2e#64)).set .x6 (.c 0x101700#64)).set .x7 (.c 0x101810#64), literalMem localInputWords414, []⟩

shrincs_block signLocal414 :=
  pathRun {} signDecoderImage signReturn 128 0x1010#64 localInput414

def sgGlobalWords414 : List (Word × Word) :=
  literalWords signLocal414.res.st.mem ++ sgGlobalWords413
def sgGlobal414 : SymState :=
  { signLocal414.res.st with mem := literalMem sgGlobalWords414 }

theorem local_agrees414 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords414 sgGlobalWords413 = true := by decide +kernel

theorem sparse_step414 (s : MachineState) :
    Steps signDecoderImage (sgGlobal413.toState s 0x1010#64)
      128 128 (sgGlobal414.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1010#64 0x1040#64 128
    localInput414 sgGlobal413 signLocal414.res localInputWords414 sgGlobalWords413
    (literalWords signLocal414.res.st.mem) signLocal414 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees414 s

def localInputWords415 : List (Word × Word) := [(0x101708#64, 0x0#64), (0x101710#64, 0x0#64), (0x101718#64, 0x0#64), (0xffff30#64, 0x4030201ff000000#64)]
def localInput415 : SymState :=
  ⟨((((literalRegs 0xfff690#64).set .x5 (.c 0xffff31#64)).set .x6 (.c 0x10170f#64)).set .x7 (.c 0x101810#64)).set .x30 (.c 0x1#64), literalMem localInputWords415, []⟩

shrincs_block signLocal415 :=
  pathRun {} signDecoderImage signReturn 128 0x1040#64 localInput415

def sgGlobalWords415 : List (Word × Word) :=
  literalWords signLocal415.res.st.mem ++ sgGlobalWords414
def sgGlobal415 : SymState :=
  { signLocal415.res.st with mem := literalMem sgGlobalWords415 }

theorem local_agrees415 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords415 sgGlobalWords414 = true := by decide +kernel

theorem sparse_step415 (s : MachineState) :
    Steps signDecoderImage (sgGlobal414.toState s 0x1040#64)
      128 128 (sgGlobal415.toState s 0x1040#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1040#64 0x1040#64 128
    localInput415 sgGlobal414 signLocal415.res localInputWords415 sgGlobalWords414
    (literalWords signLocal415.res.st.mem) signLocal415 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees415 s

theorem sign_sparse_steps_415 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      53248 53248 (sgGlobal415.toState s 0x1040#64) := by
  have previous := sign_sparse_steps_383 s
  have h384 := sparse_step384 s
  have h385 := sparse_step385 s
  have h386 := sparse_step386 s
  have h387 := sparse_step387 s
  have h388 := sparse_step388 s
  have h389 := sparse_step389 s
  have h390 := sparse_step390 s
  have h391 := sparse_step391 s
  have h392 := sparse_step392 s
  have h393 := sparse_step393 s
  have h394 := sparse_step394 s
  have h395 := sparse_step395 s
  have h396 := sparse_step396 s
  have h397 := sparse_step397 s
  have h398 := sparse_step398 s
  have h399 := sparse_step399 s
  have h400 := sparse_step400 s
  have h401 := sparse_step401 s
  have h402 := sparse_step402 s
  have h403 := sparse_step403 s
  have h404 := sparse_step404 s
  have h405 := sparse_step405 s
  have h406 := sparse_step406 s
  have h407 := sparse_step407 s
  have h408 := sparse_step408 s
  have h409 := sparse_step409 s
  have h410 := sparse_step410 s
  have h411 := sparse_step411 s
  have h412 := sparse_step412 s
  have h413 := sparse_step413 s
  have h414 := sparse_step414 s
  have h415 := sparse_step415 s
  exact (previous.trans (h384.trans (h385.trans (h386.trans (h387.trans (h388.trans (h389.trans (h390.trans (h391.trans (h392.trans (h393.trans (h394.trans (h395.trans (h396.trans (h397.trans (h398.trans (h399.trans (h400.trans (h401.trans (h402.trans (h403.trans (h404.trans (h405.trans (h406.trans (h407.trans (h408.trans (h409.trans (h410.trans (h411.trans (h412.trans (h413.trans (h414.trans h415))))))))))))))))))))))))))))))))

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
