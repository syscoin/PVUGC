import ShrincsGolfCandidate.R19.Replay.ImgSign
import ShrincsGolfCandidate.R19.DecoderPrefix
import ConcreteLoading

/-! The actual R19 images, including their compressed data payloads. -/
namespace ShrincsGolfCandidate.R19.Candidate

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2769.Machine
open ShrincsGolfCandidate.S2769.Machine.R19

set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option Elab.async false

def keygenImage : Image :=
  { ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenImage with data := Decoder.keygenPackedData }

def signImage : Image :=
  { ShrincsGolfCandidate.S2769.R19Replay.Machine.signImage with data := Decoder.signPackedData }

def images : Program → Image
  | .keygen => keygenImage
  | .sign => signImage
  | .verify => verifyImage

def submission : Submission :=
  { sizes := { signature := 2760 }, layout := layout69, image := images }

theorem keygen_code_eq : ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenImage.code = keygenImage.code := rfl
theorem sign_code_eq : ShrincsGolfCandidate.S2769.R19Replay.Machine.signImage.code = signImage.code := rfl
theorem verify_image_eq : images .verify = verifyImage := rfl

theorem original_keygen_data : ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenImage.data = Decoder.keygenRawData := by
  decide +kernel

theorem original_sign_data : ShrincsGolfCandidate.S2769.R19Replay.Machine.signImage.data = Decoder.signRawData := by
  decide +kernel

theorem keygen_loader_at :
    CodeAt keygenImage DecoderPrefix.keygenLoaderBase Decoder.keygenLoader := by
  apply CodeAt.of_append
    (pre := [0x35c0106f#32] ++ ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenCode.drop 1)
    (post := [])
  · simp only [List.append_nil]
    rfl
  · decide +kernel
  · decide +kernel

theorem sign_loader_at :
    CodeAt signImage DecoderPrefix.signLoaderBase Decoder.signLoader := by
  apply CodeAt.of_append
    (pre := [0x0b00306f#32] ++ ShrincsGolfCandidate.S2769.R19Replay.Machine.signCode.drop 1)
    (post := [])
  · simp only [List.append_nil]
    rfl
  · decide +kernel
  · decide +kernel

theorem keygen_entry (fallback : MachineState) :
    fetch keygenImage (Decoder.keygenInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x35c0106f#32 := by
  have hc : CodeAt keygenImage 0x1000#64 [0x35c0106f#32] := by
    apply CodeAt.of_append
      (pre := [])
      (post := ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenCode.drop 1 ++
        ShrincsGolfCandidate.S2769.R19Replay.Machine.keygenLoader)
    · rfl
    · decide
    · decide
  exact CodeAt.fetch hc _ (SymState.toState_pc _ _ _)

theorem sign_entry (fallback : MachineState) :
    fetch signImage (Decoder.signInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x0b00306f#32 := by
  have hc : CodeAt signImage 0x1000#64 [0x0b00306f#32] := by
    apply CodeAt.of_append
      (pre := [])
      (post := ShrincsGolfCandidate.S2769.R19Replay.Machine.signCode.drop 1 ++
        ShrincsGolfCandidate.S2769.R19Replay.Machine.signLoader)
    · rfl
    · decide
    · decide
  exact CodeAt.fetch hc _ (SymState.toState_pc _ _ _)

theorem keygen_bytes : keygenImage.byteSize = 5384 := by decide +kernel
theorem sign_bytes : signImage.byteSize = 15019 := by decide +kernel
theorem verify_bytes : verifyImage.byteSize = 7456 := by decide +kernel
theorem signature_bytes : submission.sizes.signature = 2760 := rfl
theorem admission : submission.Admission := by decide +kernel

end ShrincsGolfCandidate.R19.Candidate
