import ShrincsGolfCandidate.R19.Relocation
import DecoderTrace

/-!
# The R19 entry jump followed by the relocated decoder

These theorems execute the actual entry instruction and the actual decoder
instruction list.  The caller supplies `CodeAt` in the full candidate image
and the initial/target loading-state equalities.  No full-program certificate
or equality of differently loaded initial states is assumed here.
-/

namespace ShrincsGolfCandidate.R19.DecoderPrefix

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2769.Machine.R19.Decoder

def keygenLoaderBase : Word := 0x235c#64
def signLoaderBase : Word := 0x40b0#64

theorem keygen_entry_decode :
    decodeInstruction 0x35c0106f#32 = some (.base (.JAL .x0 4956#21)) := by
  rfl

theorem sign_entry_decode :
    decodeInstruction 0x0b00306f#32 = some (.base (.JAL .x0 12464#21)) := by
  rfl

theorem keygen_loader_pc_independent : Relocation.allPcIndep keygenLoader = true := by
  decide +kernel

theorem sign_loader_pc_independent : Relocation.allPcIndep signLoader = true := by
  decide +kernel

theorem keygen_return_relocated :
    keygenReturn + (keygenLoaderBase - 0x1000#64) = 0x1004#64 := by
  decide +kernel

theorem sign_return_relocated :
    signReturn + (signLoaderBase - 0x1000#64) = 0x1004#64 := by
  decide +kernel

/-- A `jal x0` entry changes only the PC and charges exactly one cycle. -/
theorem entry_jump {image : Image} (s : MachineState) (offset : BitVec 21)
    (target : Word) (hpc : s.pc = 0x1000#64)
    (hf : fetch image s = some (.base (.JAL .x0 offset)))
    (hoff : 0x1000#64 + offset.signExtend 64 = target) :
    Steps image s 1 1 (s.setPC target) := by
  refine Steps.step hf ?_ (.refl _)
  change some (s.setPC (s.pc + offset.signExtend 64)) = some (s.setPC target)
  rw [hpc, hoff]

/-- Full 7490-instruction keygen prefix, including the entry jump. -/
theorem keygen_prefix (image : Image) (fallback : MachineState)
    (hcode : CodeAt image keygenLoaderBase keygenLoader)
    (hentry : fetch image (keygenInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x35c0106f#32) :
    Steps image (keygenInitial.toState fallback 0x1000#64) 7490 7490
      (keygenTarget.toState fallback 0x1004#64) := by
  have hdecoder := Relocation.Steps.relocate hcode keygen_loader_pc_independent
    (keygen_steps_restored fallback)
  have hdecoder' : Steps image (keygenInitial.toState fallback keygenLoaderBase)
      7489 7489 (keygenTarget.toState fallback 0x1004#64) := by
    simpa only [SymState.toState_pc, SymState.toState_setPC,
      show 0x1000#64 + (keygenLoaderBase - 0x1000#64) = keygenLoaderBase by decide,
      keygen_return_relocated] using hdecoder
  have hjump := entry_jump (keygenInitial.toState fallback 0x1000#64) 4956#21
    keygenLoaderBase rfl (hentry.trans keygen_entry_decode) (by decide)
  have hjump' : Steps image (keygenInitial.toState fallback 0x1000#64) 1 1
      (keygenInitial.toState fallback keygenLoaderBase) := by
    simpa only [SymState.toState_setPC] using hjump
  exact hjump'.trans hdecoder'

/-- Full 60272-instruction signing prefix from the exact standalone trace.
Keeping the trace certificate as an argument permits independent compilation
of this relocation proof while the much longer signing trace is checked. -/
theorem sign_prefix_of_trace (image : Image) (fallback : MachineState)
    (hcode : CodeAt image signLoaderBase signLoader)
    (hentry : fetch image (signInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x0b00306f#32)
    (htrace : Steps signDecoderImage (signInitial.toState fallback 0x1000#64)
      60271 60271 (signTarget.toState fallback signReturn)) :
    Steps image (signInitial.toState fallback 0x1000#64) 60272 60272
      (signTarget.toState fallback 0x1004#64) := by
  have hdecoder := Relocation.Steps.relocate hcode sign_loader_pc_independent htrace
  have hdecoder' : Steps image (signInitial.toState fallback signLoaderBase)
      60271 60271 (signTarget.toState fallback 0x1004#64) := by
    simpa only [SymState.toState_pc, SymState.toState_setPC,
      show 0x1000#64 + (signLoaderBase - 0x1000#64) = signLoaderBase by decide,
      sign_return_relocated] using hdecoder
  have hjump := entry_jump (signInitial.toState fallback 0x1000#64) 12464#21
    signLoaderBase rfl (hentry.trans sign_entry_decode) (by decide)
  have hjump' : Steps image (signInitial.toState fallback 0x1000#64) 1 1
      (signInitial.toState fallback signLoaderBase) := by
    simpa only [SymState.toState_setPC] using hjump
  exact hjump'.trans hdecoder'

end ShrincsGolfCandidate.R19.DecoderPrefix
