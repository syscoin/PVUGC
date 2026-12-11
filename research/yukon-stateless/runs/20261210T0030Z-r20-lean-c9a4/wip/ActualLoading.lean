import PackedMemoryChecks
import LoadingState

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv

theorem keygen_initialState (sub : Submission)
    (hd : (sub.image .keygen).data = keygenPackedData)
    (hl : sub.layout.secretKey = 0) (sk : SecretKey) :
    initialState sub .keygen sk = keygenInitial.toState (keygenInput sk) 0x1000#64 := by
  have hb : dataBase (sub.image .keygen) = 0xfffee0 := by
    rw [dataBase, hd, keygenPackedData_length]
    rfl
  change (((initialMachine.writeBytesAsWords
      (BitVec.ofNat 64 (dataBase (sub.image .keygen))) (sub.image .keygen).data).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.secretKey) (bytes sk)).setReg .x2
      (BitVec.ofNat 64 (dataBase (sub.image .keygen)))) = _
  rw [hb, hd, hl]
  exact keygen_loading_state sk keygenPackedData 0xfffee0#64 keygenInitialWords
    keygen_initial_memory_check keygen_initial_words_high

theorem sign_initialState (sub : Submission)
    (hd : (sub.image .sign).data = signPackedData)
    (hk : sub.layout.secretKey = 0) (hm : sub.layout.message = 48)
    (sk : SecretKey) (msg : Message) :
    initialState sub .sign (sk, msg) = signInitial.toState (signInput sk msg) 0x1000#64 := by
  have hb : dataBase (sub.image .sign) = 0xfff690 := by
    rw [dataBase, hd, signPackedData_length]
    rfl
  change ((((initialMachine.writeBytesAsWords
      (BitVec.ofNat 64 (dataBase (sub.image .sign))) (sub.image .sign).data).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.secretKey) (bytes sk)).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.message) (bytes msg)).setReg .x2
      (BitVec.ofNat 64 (dataBase (sub.image .sign)))) = _
  rw [hb, hd, hk, hm]
  exact sign_loading_state sk msg signPackedData 0xfff690#64 signInitialWords
    sign_initial_memory_check sign_initial_words_high

theorem keygen_raw_initialState (sub : Submission)
    (hd : (sub.image .keygen).data = keygenRawData)
    (hl : sub.layout.secretKey = 0) (sk : SecretKey) :
    initialState sub .keygen sk =
      (⟨literalRegs 0xfffd00#64, literalMem keygenTargetWords, []⟩ : SymState).toState
        (keygenInput sk) 0x1000#64 := by
  have hb : dataBase (sub.image .keygen) = 0xfffd00 := by
    rw [dataBase, hd, keygenRawData_length]
    rfl
  change (((initialMachine.writeBytesAsWords
      (BitVec.ofNat 64 (dataBase (sub.image .keygen))) (sub.image .keygen).data).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.secretKey) (bytes sk)).setReg .x2
      (BitVec.ofNat 64 (dataBase (sub.image .keygen)))) = _
  rw [hb, hd, hl]
  exact keygen_loading_state sk keygenRawData 0xfffd00#64 keygenTargetWords
    keygen_target_memory_check keygen_target_words_high

theorem sign_raw_initialState (sub : Submission)
    (hd : (sub.image .sign).data = signRawData)
    (hk : sub.layout.secretKey = 0) (hm : sub.layout.message = 48)
    (sk : SecretKey) (msg : Message) :
    initialState sub .sign (sk, msg) =
      (⟨literalRegs 0xffe7f0#64, literalMem signTargetWords, []⟩ : SymState).toState
        (signInput sk msg) 0x1000#64 := by
  have hb : dataBase (sub.image .sign) = 0xffe7f0 := by
    rw [dataBase, hd, signRawData_length]
    rfl
  change ((((initialMachine.writeBytesAsWords
      (BitVec.ofNat 64 (dataBase (sub.image .sign))) (sub.image .sign).data).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.secretKey) (bytes sk)).writeBytesAsWords
      (BitVec.ofNat 64 sub.layout.message) (bytes msg)).setReg .x2
      (BitVec.ofNat 64 (dataBase (sub.image .sign)))) = _
  rw [hb, hd, hk, hm]
  exact sign_loading_state sk msg signRawData 0xffe7f0#64 signTargetWords
    sign_target_memory_check sign_target_words_high

theorem keygen_after_first_state (sub : Submission)
    (hd : (sub.image .keygen).data = keygenRawData)
    (hl : sub.layout.secretKey = 0) (sk : SecretKey) :
    ((initialState sub .keygen sk).setReg .x15
      ((initialState sub .keygen sk).getReg .x2)).setPC 0x1004#64 =
      keygenTarget.toState (keygenInput sk) 0x1004#64 := by
  rw [keygen_raw_initialState sub hd hl sk]
  apply MachineState.ext' <;> try rfl
  funext r
  cases r <;> rfl

theorem sign_after_first_state (sub : Submission)
    (hd : (sub.image .sign).data = signRawData)
    (hk : sub.layout.secretKey = 0) (hm : sub.layout.message = 48)
    (sk : SecretKey) (msg : Message) :
    ((initialState sub .sign (sk, msg)).setReg .x15 0x1000000#64).setPC 0x1004#64 =
      signTarget.toState (signInput sk msg) 0x1004#64 := by
  rw [sign_raw_initialState sub hd hk hm sk msg]
  apply MachineState.ext' <;> try rfl
  funext r
  cases r <;> rfl

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
