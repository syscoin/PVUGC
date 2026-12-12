import ConcreteLoading

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory
open ShrincsGolfCandidate.M167_2832.Machine.Rv

theorem regs_writeBytes (s : MachineState) (b : Word) (bs : List Byte) :
    (s.writeBytesAsWords b bs).regs = s.regs := by
  induction bs using WellFounded.induction (measure List.length).wf generalizing s b with
  | h bs ih =>
    cases bs with
    | nil => rw [MachineState.writeBytesAsWords]
    | cons x xs =>
      rw [MachineState.writeBytesAsWords, ih ((x :: xs).drop 8) (by
        change ((x :: xs).drop 8).length < (x :: xs).length
        simp)]
      rfl

theorem writeBytes_as_overlay (s : MachineState) (b : Word) (bs : List Byte) :
    s.writeBytesAsWords b bs =
      { s with mem := overlay s.getMem (byteWords b bs) } := by
  apply MachineState.ext'
  · exact regs_writeBytes s b bs
  · exact getMem_writeBytes_eq_overlay s b bs
  · exact MachineState.code_writeBytesAsWords
  · exact MachineState.pc_writeBytesAsWords
  · exact MachineState.committed_writeBytesAsWords
  · exact MachineState.publicValues_writeBytesAsWords
  · exact MachineState.privateInput_writeBytesAsWords
  · exact MachineState.inputBufBase_writeBytesAsWords


end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
