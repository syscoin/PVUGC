import ShrincsGolfCandidate.R19.Replay.ImgSign
import ShrincsGolfCandidate.R19.DecoderPrefix
import ConcreteLoading

/-! The actual R19 images, including their compressed data payloads. -/
namespace ShrincsGolfCandidate.R19.Candidate

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2769.Machine
open ShrincsGolfCandidate.S2769.Scheme

set_option maxRecDepth 200000
set_option maxHeartbeats 0

def keygenImage : Image :=
  { Replay.Machine.keygenImage with data := R19.Decoder.keygenPackedData }

def signImage : Image :=
  { Replay.Machine.signImage with data := R19.Decoder.signPackedData }

def images : Program → Image
  | .keygen => keygenImage
  | .sign => signImage
  | .verify => verifyImage

def submission : Submission :=
  { sizes := { signature := 2760 }, layout := layout69, image := images }

theorem keygen_code_eq : Replay.Machine.keygenImage.code = keygenImage.code := rfl
theorem sign_code_eq : Replay.Machine.signImage.code = signImage.code := rfl
theorem verify_image_eq : images .verify = verifyImage := rfl

theorem original_keygen_data : Replay.Machine.keygenImage.data = R19.Decoder.keygenRawData := by
  decide +kernel

theorem original_sign_data : Replay.Machine.signImage.data = R19.Decoder.signRawData := by
  decide +kernel

theorem keygen_loader_at :
    CodeAt keygenImage DecoderPrefix.keygenLoaderBase R19.Decoder.keygenLoader := by
  apply CodeAt.of_append
    (pre := [0x35c0106f#32] ++ Replay.Machine.keygenCode.drop 1)
    (post := [])
  · simp only [List.append_nil]
    rfl
  · decide +kernel
  · decide +kernel

theorem sign_loader_at :
    CodeAt signImage DecoderPrefix.signLoaderBase R19.Decoder.signLoader := by
  apply CodeAt.of_append
    (pre := [0x0b00306f#32] ++ Replay.Machine.signCode.drop 1)
    (post := [])
  · simp only [List.append_nil]
    rfl
  · decide +kernel
  · decide +kernel

theorem keygen_entry (fallback : MachineState) :
    fetch keygenImage (R19.Decoder.keygenInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x35c0106f#32 := rfl

theorem sign_entry (fallback : MachineState) :
    fetch signImage (R19.Decoder.signInitial.toState fallback 0x1000#64) =
      decodeInstruction 0x0b00306f#32 := rfl

theorem keygen_bytes : keygenImage.byteSize = 5384 := by decide +kernel
theorem sign_bytes : signImage.byteSize = 15019 := by decide +kernel
theorem verify_bytes : verifyImage.byteSize = 7456 := by decide +kernel
theorem signature_bytes : submission.sizes.signature = 2760 := rfl
theorem admission : submission.Admission := by decide +kernel

end ShrincsGolfCandidate.R19.Candidate
