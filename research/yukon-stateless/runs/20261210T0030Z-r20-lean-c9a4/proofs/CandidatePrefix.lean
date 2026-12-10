import CandidateImages
import ActualLoading
import ShrincsGolfCandidate.R19.Replay.KeygenTop
import ShrincsGolfCandidate.R19.Replay.SignTop

namespace ShrincsGolfCandidate.R19.Candidate

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2769.Machine.R19

theorem keygen_prefix (sk : SecretKey) :
    Steps keygenImage (initialState submission .keygen sk) 7490 7490
      (Replay.Machine.KeygenTopP.afterFirst
        (initialState Replay.Machine.submission69 .keygen sk)) := by
  have hi := Decoder.keygen_initialState submission rfl rfl sk
  have ht : Replay.Machine.KeygenTopP.afterFirst
      (initialState Replay.Machine.submission69 .keygen sk) =
      Decoder.keygenTarget.toState (Decoder.keygenInput sk) 0x1004#64 :=
    Decoder.keygen_after_first_state Replay.Machine.submission69 original_keygen_data rfl sk
  rw [hi, ht]
  exact DecoderPrefix.keygen_prefix keygenImage (Decoder.keygenInput sk)
    keygen_loader_at (keygen_entry _)

/-- The full signer prefix, once its separately compiled trace is supplied. -/
theorem sign_prefix (sk : SecretKey) (msg : Message)
    (htrace : Steps Decoder.signDecoderImage
      (Decoder.signInitial.toState (Decoder.signInput sk msg) 0x1000#64)
      60271 60271
      (Decoder.signTarget.toState (Decoder.signInput sk msg) Decoder.signReturn)) :
    Steps signImage (initialState submission .sign (sk, msg)) 60272 60272
      (Replay.Machine.SgTop.afterFirst
        (initialState Replay.Machine.submission69 .sign (sk, msg))) := by
  have hi := Decoder.sign_initialState submission rfl rfl rfl sk msg
  have ht : Replay.Machine.SgTop.afterFirst
      (initialState Replay.Machine.submission69 .sign (sk, msg)) =
      Decoder.signTarget.toState (Decoder.signInput sk msg) 0x1004#64 :=
    Decoder.sign_after_first_state Replay.Machine.submission69 original_sign_data rfl rfl sk msg
  rw [hi, ht]
  exact DecoderPrefix.sign_prefix_of_trace signImage (Decoder.signInput sk msg)
    sign_loader_at (sign_entry _) htrace

end ShrincsGolfCandidate.R19.Candidate
