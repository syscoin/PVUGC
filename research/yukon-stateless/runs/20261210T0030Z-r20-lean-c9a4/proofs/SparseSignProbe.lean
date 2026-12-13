import ShrincsGolfCandidate.M167_2832.Machine.RvTactic
import DecoderData
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

def localInputWords0 : List (Word × Word) := [(0x100000#64, 0x0#64), (0x100008#64, 0x0#64), (0xfff690#64, 0x101000b010102#64)]
def localInput0 : SymState := ⟨literalRegs 0xfff690#64, literalMem localInputWords0, []⟩
shrincs_block signLocal0 := pathRun {} signDecoderImage signReturn 128 0x1000#64 localInput0
theorem signLocal0_pc : signLocal0.res.pc = .c 0x1020#64 := by rfl
theorem signLocal0_steps (s : MachineState) :
    Steps signDecoderImage (localInput0.toState s 0x1000#64)
      128 128 (signLocal0.res.toState s) := by
  exact (pathRun_sound {} signDecoderImage signReturn s 128 0x1000#64
    localInput0 signLocal0.res signLocal0 (by simp [signLocal0.res])).1
end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
