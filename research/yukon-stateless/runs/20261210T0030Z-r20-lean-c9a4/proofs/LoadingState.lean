import LoadingStateCore

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory
open ShrincsGolfCandidate.M167_2832.Machine.Rv

theorem keygen_loading_state (sk : SecretKey) (data : List Byte) (sp : Word)
    (words : List (Word × Word))
    (hc : equalWithZero (byteWords sp data) words = true)
    (hw : words.all (fun kv => decide (80 ≤ kv.1.toNat)) = true) :
    (((initialMachine.writeBytesAsWords sp data).writeBytesAsWords 0#64 (bytes sk)).setReg .x2 sp) =
      (⟨literalRegs sp, literalMem words, []⟩ : SymState).toState (keygenInput sk) 0x1000#64 := by
  have hd := overlay_eq_of_zero_check (byteWords sp data) words hc
    (fun _ => 0#64) (fun _ _ _ => rfl)
  have hmem : overlay (overlay (fun _ => 0#64) (byteWords sp data))
        (byteWords 0#64 (bytes sk)) = overlay (keygenInput sk).getMem words := by
    rw [hd]
    rw [← overlay_commute_of_separated (fun _ => 0#64)
      (byteWords 0#64 (bytes sk)) words 80 (keygenInput_words_small sk) hw]
    congr 1
    exact (getMem_writeBytes_eq_overlay initialMachine 0#64 (bytes sk)).symm
  rw [writeBytes_as_overlay, writeBytes_as_overlay]
  apply MachineState.ext'
  · simp only [SymState.toState, keygenInput, regs_writeBytes]
    funext r
    cases r <;> rfl
  · change _ = memEval (keygenInput sk) (literalMem words)
    rw [funext (memEval_literal (keygenInput sk) words)]
    exact hmem
  · simp [SymState.toState, keygenInput]
  · simp [SymState.toState, keygenInput, initialMachine]
  · simp [SymState.toState, keygenInput]
  · simp [SymState.toState, keygenInput]
  · simp [SymState.toState, keygenInput]
  · simp [SymState.toState, keygenInput]

theorem sign_loading_state (sk : SecretKey) (msg : Message) (data : List Byte) (sp : Word)
    (words : List (Word × Word))
    (hc : equalWithZero (byteWords sp data) words = true)
    (hw : words.all (fun kv => decide (80 ≤ kv.1.toNat)) = true) :
    ((((initialMachine.writeBytesAsWords sp data).writeBytesAsWords 0#64 (bytes sk)).writeBytesAsWords
      48#64 (bytes msg)).setReg .x2 sp) =
      (⟨literalRegs sp, literalMem words, []⟩ : SymState).toState (signInput sk msg) 0x1000#64 := by
  have hd := overlay_eq_of_zero_check (byteWords sp data) words hc
    (fun _ => 0#64) (fun _ _ _ => rfl)
  have hmem : overlay (overlay (overlay (fun _ => 0#64) (byteWords sp data))
        (byteWords 0#64 (bytes sk))) (byteWords 48#64 (bytes msg)) =
      overlay (signInput sk msg).getMem words := by
    rw [hd]
    rw [← overlay_commute_of_separated (fun _ => 0#64)
      (byteWords 0#64 (bytes sk)) words 80 (keygenInput_words_small sk) hw]
    rw [← overlay_commute_of_separated (overlay (fun _ => 0#64) (byteWords 0#64 (bytes sk)))
      (byteWords 48#64 (bytes msg)) words 80 (signInput_message_words_small msg) hw]
    congr 1
    unfold signInput keygenInput
    rw [getMem_writeBytes_eq_overlay, getMem_writeBytes_eq_overlay]
    rfl
  rw [writeBytes_as_overlay, writeBytes_as_overlay, writeBytes_as_overlay]
  apply MachineState.ext'
  · simp only [SymState.toState, signInput, keygenInput, regs_writeBytes]
    funext r
    cases r <;> rfl
  · change _ = memEval (signInput sk msg) (literalMem words)
    rw [funext (memEval_literal (signInput sk msg) words)]
    exact hmem
  · simp [SymState.toState, signInput, keygenInput]
  · simp [SymState.toState, signInput, keygenInput, initialMachine]
  · simp [SymState.toState, signInput, keygenInput]
  · simp [SymState.toState, signInput, keygenInput]
  · simp [SymState.toState, signInput, keygenInput]
  · simp [SymState.toState, signInput, keygenInput]

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
