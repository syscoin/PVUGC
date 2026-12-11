import ShrincsGolf
import Certificate

namespace ShrincsGolf.Challenge

def submission : ShrincsGolf.Submission := ShrincsGolfCandidate.R19.Candidate.submission

theorem signature_bytes : submission.sizes.signature = 2760 := rfl

theorem layout_offsets : submission.layout =
    { message := 48, secretKey := 0, publicKey := 32, signature := 80 } := rfl

theorem algorithm_bytes :
    (submission.image .keygen).byteSize + (submission.image .sign).byteSize +
    (submission.image .verify).byteSize = 27859 := by
  change ShrincsGolfCandidate.R19.Candidate.keygenImage.byteSize +
    ShrincsGolfCandidate.R19.Candidate.signImage.byteSize +
    ShrincsGolfCandidate.S2769.Machine.verifyImage.byteSize = 27859
  rw [ShrincsGolfCandidate.R19.Candidate.keygen_bytes,
    ShrincsGolfCandidate.R19.Candidate.sign_bytes,
    ShrincsGolfCandidate.R19.Candidate.verify_bytes]

theorem certificate : ShrincsGolf.Certificate submission 552000 :=
  ShrincsGolfCandidate.R19.Candidate.certificate

end ShrincsGolf.Challenge
