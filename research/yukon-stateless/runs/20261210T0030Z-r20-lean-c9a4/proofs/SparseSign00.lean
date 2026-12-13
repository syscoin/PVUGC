import SparseSignProbe
import SparseTrace
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def sgGlobalWords0 : List (Word × Word) :=
  literalWords signLocal0.res.st.mem ++ signInitialWords

def sgGlobal0 : SymState :=
  { signLocal0.res.st with mem := literalMem sgGlobalWords0 }

theorem local_agrees0 :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords0 signInitialWords = true := by decide +kernel

theorem sign_sparse_steps_0 (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      128 128 (sgGlobal0.toState s 0x1020#64) := by
  exact sparse_path_steps signDecoderImage signReturn 0x1000#64 0x1020#64 128
    localInput0 signInitial signLocal0.res localInputWords0 signInitialWords
    (literalWords signLocal0.res.st.mem) signLocal0 rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees0 s

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
