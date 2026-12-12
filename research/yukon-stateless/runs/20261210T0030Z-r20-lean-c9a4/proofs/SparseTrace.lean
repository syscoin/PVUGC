import ShrincsGolfCandidate.M167_2832.Machine.RvTactic
import LocalOverlay

/-! A small checked trace can run on a much larger literal memory checkpoint.
The local seed is checked against that checkpoint; the actual upstream Steps
proof then composes literal overlays while preserving arbitrary fallback state.
-/
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19

theorem sparse_path_steps (image : Image) (stop pc finish : Word) (fuel : Nat)
    (input global : SymState) (result : Result)
    (inputWords globalWords resultWords : List (Word × Word))
    (hrun : pathRun {} image stop fuel pc input = some result)
    (hpc : result.pc = .c finish)
    (hobl : result.st.obl = [])
    (hinput : input.mem = literalMem inputWords)
    (hglobal : global.mem = literalMem globalWords)
    (hresult : result.st.mem = literalMem resultWords)
    (hregs : input.regs = global.regs)
    (hiconst : ConstantRegs input.regs)
    (hrconst : ConstantRegs result.st.regs)
    (hcheck : FiniteMemory.agreesWith inputWords globalWords = true)
    (fallback : MachineState) :
    Steps image (global.toState fallback pc) result.steps result.cycles
      (({result.st with mem := literalMem (resultWords ++ globalWords)}).toState fallback finish) := by
  have hstart := local_state_identity_eval fallback pc pc input global inputWords globalWords
    (hlocal := hinput) (hglobal := hglobal) (hcheck := hcheck) (by
      intro r
      rw [← hregs]
      obtain ⟨v, hv⟩ := hiconst r
      rw [hv]
      rfl)
  have hend := local_state_comp fallback pc finish result.st global resultWords globalWords
    hrconst hresult hglobal
  have hsteps := (pathRun_sound {} image stop (global.toState fallback pc) fuel pc input result hrun
    (by rw [hobl]; simp)).1
  rw [hstart] at hsteps
  unfold Result.toState at hsteps
  rw [hpc] at hsteps
  change Steps image (global.toState fallback pc) result.steps result.cycles
    (result.st.toState (global.toState fallback pc) finish) at hsteps
  rw [hend] at hsteps
  exact hsteps

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
